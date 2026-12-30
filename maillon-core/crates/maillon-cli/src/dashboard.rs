//! Serveur P1 Énergie autonome — commande `maillon-cli serve-dashboard`
//! (chantier 2).
//!
//! - port **8092** par défaut, totalement indépendant du dashboard P0 `:8091` ;
//! - sert la page `web/index.html` (P1 Énergie, 100 % autonome) et les
//!   fichiers statiques sous `/` ou `/web/...` ;
//! - sert les métriques JSON : `GET /api/metrics` (bundle isolated +
//!   village_bft + comparison) et `GET /metrics/<fichier>.json` ;
//! - endpoints de relance locale, qui exécutent réellement les scénarios :
//!   - `POST /api/run/isolated` : run `energy_microgrid` Site Isolé
//!     (synchrone, rapide) puis mise à jour de `metrics/energy-isolated.json`
//!     et `metrics/energy-both-modes.json` ;
//!   - `POST /api/run/bft` : run Village BFT réel (4 nœuds Malachite, ~1 min)
//!     lancé dans un thread de fond ; la réponse est immédiate (`started`)
//!     et la page interroge `GET /api/status` jusqu'à la fin ;
//!   - `GET /api/status` : drapeaux « en cours » + dernier run de chaque mode.
//!   - `GET /api/gemma/latest` : dernier rapport JSON du pont Gemma 4
//!     (`maillon-gemma-bridge`) lu dans `var/gemma-bridge` (option
//!     `--gemma-report-dir`, `--gemma-report` pour un fichier précis) ; absent
//!     ou invalide → `{"available": false, "reason": …}` en HTTP 200.
//! - écriture **atomique** des métriques (tmp + rename) : en cas d'échec du
//!   run, aucun fichier de métriques n'est touché ;
//! - un seul run à la fois (Site Isolé ou Village BFT) : requêtes concurrentes
//!   refusées avec HTTP 409, jamais d'interblocage ;
//! - dépendance serveur minimale : `tiny_http` (sans `log`, sans TLS).

use std::net::TcpListener;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::json;
use tiny_http::{Header, Method, Response, Server};

// ---------------------------------------------------------------------------
// Options
// ---------------------------------------------------------------------------

/// Exécution d'un scénario : retourne les métriques JSON ou une erreur claire.
pub type RunFn = Box<dyn Fn(&RunContext) -> Result<serde_json::Value, String> + Send + Sync>;

/// Contexte transmis à une exécution de scénario.
pub struct RunContext {
    /// Racine des données de runs (`<data_root>/energy-isolated`,
    /// `<data_root>/energy-bft`).
    pub data_root: PathBuf,
    /// Répertoire des métriques JSON à mettre à jour.
    pub metrics_dir: PathBuf,
    /// Nombre de validateurs BFT.
    pub nodes: usize,
    /// Objectif de blocs finalisés.
    pub target_blocks: u64,
}

/// Options du serveur P1 Énergie.
pub struct DashboardOptions {
    /// Interface d'écoute (`127.0.0.1` par défaut).
    pub bind: String,
    /// Port (`8092` par défaut, `0` = port éphémère pour les tests).
    pub port: u16,
    /// Répertoire de la page web (`maillon-core/web`).
    pub web_dir: PathBuf,
    /// Répertoire des métriques JSON (`maillon-core/metrics`).
    pub metrics_dir: PathBuf,
    /// Répertoire racine des runs (`maillon-core/var`).
    pub data_root: PathBuf,
    /// Répertoire des rapports du pont Gemma 4 (`maillon-core/var/gemma-bridge`).
    pub gemma_report_dir: PathBuf,
    /// Rapport Gemma précis (`--gemma-report` ; `None` = le plus récent
    /// `rapport*.json` du répertoire).
    pub gemma_report: Option<PathBuf>,
    /// Nombre de validateurs du run BFT (4).
    pub nodes: usize,
    /// Objectif de blocs finalisés du run BFT (48).
    pub target_blocks: u64,
    /// Exécuteur Site Isolé (`None` = exécution réelle ; sert de point
    /// d'injection pour les tests).
    pub isolated_runner: Option<RunFn>,
    /// Exécuteur Village BFT (`None` = exécution réelle ; point d'injection
    /// pour les tests — le vrai run BFT est marqué `#[ignore]`).
    pub bft_runner: Option<RunFn>,
}

/// Racine du workspace `maillon-core` (chemin de compilation du crate,
/// cf. `maillon_bft::e2e::workspace_root`).
pub fn workspace_root() -> PathBuf {
    maillon_bft::e2e::workspace_root()
}

/// Répertoire web par défaut : `maillon-core/web`.
pub fn default_web_dir() -> PathBuf {
    workspace_root().join("web")
}

/// Répertoire métriques par défaut : `maillon-core/metrics`.
pub fn default_metrics_dir() -> PathBuf {
    workspace_root().join("metrics")
}

/// Racine des runs par défaut : `maillon-core/var`.
pub fn default_data_root() -> PathBuf {
    workspace_root().join("var")
}

/// Répertoire des rapports du pont Gemma 4 par défaut :
/// `maillon-core/var/gemma-bridge`.
pub fn default_gemma_report_dir() -> PathBuf {
    workspace_root().join("var").join("gemma-bridge")
}

// ---------------------------------------------------------------------------
// Exécutions réelles (mêmes API que les commandes CLI)
// ---------------------------------------------------------------------------

fn real_isolated_run(ctx: &RunContext) -> Result<serde_json::Value, String> {
    let report = maillon_isolated::run_energy_microgrid(
        &ctx.data_root.join("energy-isolated"),
        maillon_isolated::ScenarioConfig::default(),
    )
    .map_err(|e| format!("run Site Isolé : {e}"))?;
    serde_json::to_value(&report.metrics).map_err(|e| format!("sérialisation métriques : {e}"))
}

fn real_bft_run(ctx: &RunContext) -> Result<serde_json::Value, String> {
    let report = maillon_bft::e2e::run_e2e(maillon_bft::e2e::E2eOptions {
        nodes: ctx.nodes,
        target_blocks: ctx.target_blocks,
        data_dir: ctx.data_root.join("energy-bft"),
    })
    .map_err(|e| format!("run Village BFT : {e}"))?;
    serde_json::to_value(&report.metrics).map_err(|e| format!("sérialisation métriques : {e}"))
}

// ---------------------------------------------------------------------------
// État partagé
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum RunKind {
    Isolated,
    Bft,
}

impl RunKind {
    fn nom(self) -> &'static str {
        match self {
            RunKind::Isolated => "Site Isolé",
            RunKind::Bft => "Village BFT",
        }
    }
}

/// Dernier run publié d'un mode (`ok`, `duration_ms`, `metrics`, `error`).
type DernierRun = serde_json::Value;

struct EtatRuns {
    /// `Some` tant qu'un run est en cours (un seul à la fois).
    en_cours: Option<RunKind>,
    /// Dernier run terminé par mode.
    derniers: [Option<DernierRun>; 2],
}

impl EtatRuns {
    fn new() -> Self {
        EtatRuns {
            en_cours: None,
            derniers: [None, None],
        }
    }
}

fn maintenant_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// État complet du serveur, partagé entre les workers.
struct ServeurEtat {
    options: DashboardOptions,
    runs: Mutex<EtatRuns>,
}

impl ServeurEtat {
    fn runner(&self, kind: RunKind) -> &Option<RunFn> {
        match kind {
            RunKind::Isolated => &self.options.isolated_runner,
            RunKind::Bft => &self.options.bft_runner,
        }
    }

    /// Exécution réelle (ou injectée pour les tests) d'un scénario.
    fn executer(&self, kind: RunKind) -> Result<serde_json::Value, String> {
        let ctx = RunContext {
            data_root: self.options.data_root.clone(),
            metrics_dir: self.options.metrics_dir.clone(),
            nodes: self.options.nodes,
            target_blocks: self.options.target_blocks,
        };
        match kind {
            RunKind::Isolated => match self.runner(kind) {
                Some(run) => run(&ctx),
                None => real_isolated_run(&ctx),
            },
            RunKind::Bft => match self.runner(kind) {
                Some(run) => run(&ctx),
                None => real_bft_run(&ctx),
            },
        }
    }

    /// Met à jour les fichiers de métriques après un run réussi :
    /// `<kind>.json` (écriture atomique tmp + rename) puis bundle
    /// both-modes si les deux JSON sont disponibles. Aucun fichier n'est
    /// touché en cas d'échec (l'appel n'a lieu qu'après un run `Ok`).
    fn mettre_a_jour_metriques(
        &self,
        kind: RunKind,
        metrics: &serde_json::Value,
    ) -> Result<(), String> {
        let nom = match kind {
            RunKind::Isolated => "energy-isolated.json",
            RunKind::Bft => "energy-bft.json",
        };
        ecrire_json_atomique(&self.options.metrics_dir.join(nom), metrics)?;
        // Bundle both-modes : recalculé à partir des deux JSON sur disque.
        let isolated = lire_json(&self.options.metrics_dir.join("energy-isolated.json"));
        let bft = lire_json(&self.options.metrics_dir.join("energy-bft.json"));
        if let (Some(isolated), Some(bft)) = (isolated, bft) {
            let bundle = maillon_bft::e2e::both_modes_report(&isolated, &bft);
            ecrire_json_atomique(
                &self.options.metrics_dir.join("energy-both-modes.json"),
                &bundle,
            )?;
        }
        Ok(())
    }

    /// Enregistre le résultat d'un run terminé et libère le créneau.
    fn terminer_run(&self, kind: RunKind, mut dernier: DernierRun) {
        if let Some(runs) = self.runs.lock().ok().as_mut() {
            if runs.en_cours == Some(kind) {
                runs.en_cours = None;
            }
            dernier["finished_at_ms"] = json!(maintenant_ms());
            runs.derniers[match kind {
                RunKind::Isolated => 0,
                RunKind::Bft => 1,
            }] = Some(dernier);
        }
    }

    fn demarrer_run(&self, kind: RunKind) -> bool {
        let mut runs = match self.runs.lock() {
            Ok(r) => r,
            Err(_) => return false,
        };
        if runs.en_cours.is_some() {
            return false;
        }
        runs.en_cours = Some(kind);
        true
    }

    /// Point d'entrée d'un run : exécute le scénario, met à jour les
    /// métriques et publie le résultat (comme le ferait la CLI).
    fn job_run(self: &Arc<Self>, kind: RunKind) -> DernierRun {
        let demarre = Instant::now();
        let mut dernier = match self.executer(kind) {
            Ok(metrics) => {
                let erreur_ecriture = self.mettre_a_jour_metriques(kind, &metrics);
                let duration_ms = demarre.elapsed().as_millis() as u64;
                match erreur_ecriture {
                    Ok(()) => json!({
                        "ok": true,
                        "mode": kind.nom(),
                        "duration_ms": duration_ms,
                        "metrics": metrics,
                        "error": serde_json::Value::Null,
                    }),
                    Err(e) => json!({
                        "ok": false,
                        "mode": kind.nom(),
                        "duration_ms": duration_ms,
                        "metrics": serde_json::Value::Null,
                        "error": format!("écriture des métriques : {e}"),
                    }),
                }
            }
            Err(e) => json!({
                "ok": false,
                "mode": kind.nom(),
                "duration_ms": demarre.elapsed().as_millis() as u64,
                "metrics": serde_json::Value::Null,
                "error": e,
            }),
        };
        dernier["duration_ms"] = json!(demarre.elapsed().as_millis() as u64);
        self.terminer_run(kind, dernier.clone());
        dernier
    }
}

// ---------------------------------------------------------------------------
// Helpers fichiers (JSON atomique)
// ---------------------------------------------------------------------------

fn lire_json(chemin: &Path) -> Option<serde_json::Value> {
    let contenu = std::fs::read_to_string(chemin).ok()?;
    serde_json::from_str(&contenu).ok()
}

/// Écriture atomique : fichier temporaire dans le même répertoire, puis
/// rename. En cas d'échec du run, cette fonction n'est jamais appelée —
/// les fichiers existants restent intacts.
fn ecrire_json_atomique(chemin: &Path, valeur: &serde_json::Value) -> Result<(), String> {
    let parent = chemin
        .parent()
        .ok_or_else(|| format!("répertoire parent absent : {}", chemin.display()))?;
    std::fs::create_dir_all(parent).map_err(|e| format!("création {parent:?} : {e}"))?;
    let tmp = chemin.with_extension("json.tmp");
    let contenu = serde_json::to_string_pretty(valeur).map_err(|e| e.to_string())?;
    std::fs::write(&tmp, contenu).map_err(|e| format!("écriture {} : {e}", tmp.display()))?;
    std::fs::rename(&tmp, chemin).map_err(|e| format!("rename {} : {e}", chemin.display()))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Réponses HTTP
// ---------------------------------------------------------------------------

fn en_tete(nom: &str, valeur: &str) -> Header {
    Header::from_bytes(nom.as_bytes(), valeur.as_bytes()).expect("en-tête valide")
}

fn repondre(request: tiny_http::Request, statut: u16, content_type: &str, corps: Vec<u8>) {
    let response = Response::from_data(corps)
        .with_status_code(statut)
        .with_header(en_tete("Content-Type", content_type))
        .with_header(en_tete("Cache-Control", "no-store"));
    let _ = request.respond(response);
}

fn repondre_json(request: tiny_http::Request, statut: u16, valeur: &serde_json::Value) {
    repondre(request, statut, "application/json; charset=utf-8", valeur.to_string().into_bytes());
}

fn repondre_fichier(request: tiny_http::Request, chemin: &Path, content_type: &str) {
    match std::fs::read(chemin) {
        Ok(contenu) => repondre(request, 200, content_type, contenu),
        Err(_) => repondre_json(
            request,
            404,
            &json!({"error": format!("fichier introuvable : {}", chemin.display())}),
        ),
    }
}

fn type_contenu(chemin: &Path) -> &'static str {
    match chemin.extension().and_then(|e| e.to_str()) {
        Some("html") | Some("htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js") | Some("mjs") => "text/javascript; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("txt") => "text/plain; charset=utf-8",
        Some("woff2") => "font/woff2",
        _ => "application/octet-stream",
    }
}

/// Chemin relatif sûr : refuse les composantes `..`, racines absolues et
/// tout caractère de traversée encodé.
fn chemin_sure(relatif: &str) -> Option<PathBuf> {
    if relatif.is_empty() {
        return None;
    }
    let decode = relatif.replace("%2e", ".").replace("%2E", ".").replace("%2f", "/").replace("%2F", "/");
    let p = Path::new(&decode);
    let mut sur = true;
    for composante in p.components() {
        match composante {
            Component::Normal(_) | Component::CurDir => {}
            _ => sur = false,
        }
    }
    if sur {
        Some(p.to_path_buf())
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Traitement des requêtes
// ---------------------------------------------------------------------------

fn servire_statique(etat: &ServeurEtat, request: tiny_http::Request, chemin: &str) {
    let relatif = chemin.trim_start_matches('/');
    // Le préfixe `/web/` est facultatif : `/style.css` et `/web/style.css`
    // pointent tous deux vers `<web_dir>/style.css`.
    let relatif = relatif.strip_prefix("web/").unwrap_or(relatif);
    match chemin_sure(relatif) {
        Some(rel) => {
            let mut cible = etat.options.web_dir.join(&rel);
            if cible.is_dir() {
                cible = cible.join("index.html");
            }
            repondre_fichier(request, &cible, type_contenu(&cible));
        }
        None => repondre_json(request, 400, &json!({"error": "chemin refusé"})),
    }
}

/// Bundle de métriques : `energy-both-modes.json` s'il existe, sinon calculé
/// à partir de `energy-isolated.json` + `energy-bft.json`, sinon erreur claire.
fn bundle_metriques(etat: &ServeurEtat) -> Result<serde_json::Value, String> {
    if let Some(bundle) = lire_json(&etat.options.metrics_dir.join("energy-both-modes.json")) {
        return Ok(bundle);
    }
    let isolated = lire_json(&etat.options.metrics_dir.join("energy-isolated.json"));
    let bft = lire_json(&etat.options.metrics_dir.join("energy-bft.json"));
    match (isolated, bft) {
        (Some(isolated), Some(bft)) => Ok(maillon_bft::e2e::both_modes_report(&isolated, &bft)),
        _ => Err(
            "aucune métrique disponible dans le répertoire de métriques du serveur \
             (energy-both-modes.json, ou energy-isolated.json + energy-bft.json)"
                .to_string(),
        ),
    }
}

fn servire_api_metrics(etat: &ServeurEtat, request: tiny_http::Request) {
    match bundle_metriques(etat) {
        Ok(bundle) => repondre_json(request, 200, &bundle),
        Err(e) => repondre_json(request, 503, &json!({"error": e})),
    }
}

fn servire_fichier_metrics(etat: &ServeurEtat, request: tiny_http::Request, nom: &str) {
    // Un seul segment, obligatoirement `.json`, jamais de traversée.
    match chemin_sure(nom) {
        Some(nom_sur) if nom_sur.extension().and_then(|e| e.to_str()) == Some("json") => {
            let cible = etat.options.metrics_dir.join(nom_sur);
            repondre_fichier(request, &cible, "application/json; charset=utf-8");
        }
        _ => repondre_json(request, 400, &json!({"error": "nom de fichier métriques refusé"})),
    }
}

// ---------------------------------------------------------------------------
// Run Gemma 4 — dernier rapport du pont `maillon-gemma-bridge`
// ---------------------------------------------------------------------------

/// Décode une composante de requête URL (percent-encoding, `+` → espace).
fn url_decode(valeur: &str) -> String {
    let octets = valeur.as_bytes();
    let hex = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let mut sorti = Vec::with_capacity(octets.len());
    let mut i = 0;
    while i < octets.len() {
        match octets[i] {
            b'%' if i + 2 < octets.len() => {
                if let (Some(h), Some(l)) = (hex(octets[i + 1]), hex(octets[i + 2])) {
                    sorti.push(h * 16 + l);
                    i += 3;
                } else {
                    sorti.push(octets[i]);
                    i += 1;
                }
            }
            b'+' => {
                sorti.push(b' ');
                i += 1;
            }
            b => {
                sorti.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&sorti).into_owned()
}

/// Valeur d'un paramètre de query (`?file=...`), ou `None`.
fn parametre_query(query: &str, cle: &str) -> Option<String> {
    query.split('&').find_map(|paire| {
        let (k, v) = paire.split_once('=')?;
        (k == cle).then(|| url_decode(v))
    })
}

/// Lit et valide un rapport Gemma : JSON objet. Toute anomalie renvoie
/// `(200, raison)` — disponible:false, jamais de panic ni de 500.
fn lire_rapport_gemma(
    chemin: &Path,
    nom_affiche: &str,
) -> Result<serde_json::Value, (u16, String)> {
    match std::fs::read_to_string(chemin) {
        Ok(contenu) => match serde_json::from_str::<serde_json::Value>(&contenu) {
            Ok(rapport) if rapport.is_object() => Ok(rapport),
            Ok(_) => Err((
                200,
                format!("le rapport Gemma {nom_affiche} n'est pas un objet JSON"),
            )),
            Err(e) => Err((
                200,
                format!("rapport Gemma {nom_affiche} illisible (JSON invalide : {e})"),
            )),
        },
        Err(e) => Err((
            200,
            format!("rapport Gemma {nom_affiche} non lisible : {e}"),
        )),
    }
}

/// Rapport Gemma le plus récent du répertoire : les fichiers `rapport*.json`
/// sont préférés (dont `rapport-reel-load.json`), triés par mtime ; à défaut
/// tout `*.json` du répertoire.
fn dernier_rapport_gemma(dir: &Path) -> Option<PathBuf> {
    let mut candidats: Vec<(SystemTime, PathBuf)> = Vec::new();
    for entree in std::fs::read_dir(dir).ok()? {
        let entree = entree.ok()?;
        let chemin = entree.path();
        if !chemin.is_file() {
            continue;
        }
        let nom = chemin.file_name()?.to_str()?;
        if !nom.to_ascii_lowercase().ends_with(".json") {
            continue;
        }
        let mtime = entree
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(UNIX_EPOCH);
        candidats.push((mtime, chemin));
    }
    let rapports: Vec<&(SystemTime, PathBuf)> = candidats
        .iter()
        .filter(|(_, p)| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.to_ascii_lowercase().starts_with("rapport"))
                .unwrap_or(false)
        })
        .collect();
    let pool: Vec<&(SystemTime, PathBuf)> = if rapports.is_empty() {
        candidats.iter().collect()
    } else {
        rapports
    };
    pool.iter()
        .max_by_key(|(mtime, _)| *mtime)
        .map(|(_, p)| p.clone())
}

/// Résout le rapport Gemma à servir : `?file=<nom>` (un seul segment `.json`
/// du répertoire, traversée refusée), sinon `--gemma-report`, sinon le plus
/// récent du répertoire configuré. `Ok((fichier, rapport))` ou
/// `Err((statut, raison))`.
fn rapport_gemma(
    etat: &ServeurEtat,
    query: Option<&str>,
) -> Result<(String, serde_json::Value), (u16, String)> {
    // Rapport explicitement demandé via `?file=` : un seul segment, `.json`,
    // jamais de traversée hors du répertoire des rapports.
    if let Some(query) = query {
        if let Some(nom) = parametre_query(query, "file") {
            let sur = chemin_sure(&nom).ok_or((
                400u16,
                "nom de rapport refusé (traversée de chemin)".to_string(),
            ))?;
            if sur.components().count() != 1
                || sur.extension().and_then(|e| e.to_str()) != Some("json")
            {
                return Err((
                    400,
                    "nom de rapport refusé : un seul fichier .json du répertoire est accepté"
                        .to_string(),
                ));
            }
            let nom_affiche = sur.to_string_lossy().into_owned();
            let chemin = etat.options.gemma_report_dir.join(&sur);
            let rapport = lire_rapport_gemma(&chemin, &nom_affiche)?;
            return Ok((nom_affiche, rapport));
        }
    }
    // Rapport fixé par `--gemma-report <FILE>`.
    if let Some(fixe) = &etat.options.gemma_report {
        let nom = fixe
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("rapport Gemma")
            .to_string();
        let rapport = lire_rapport_gemma(fixe, &nom)?;
        return Ok((nom, rapport));
    }
    // Sinon : dernier rapport du répertoire.
    let dernier = dernier_rapport_gemma(&etat.options.gemma_report_dir).ok_or_else(|| {
        (
            200u16,
            format!(
                "aucun rapport Gemma dans le répertoire {} (lancez le pont : \
                 cargo run --release -p maillon-gemma-bridge -- … --report var/gemma-bridge/rapport.json)",
                etat.options.gemma_report_dir.display()
            ),
        )
    })?;
    let nom = dernier
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("rapport.json")
        .to_string();
    let rapport = lire_rapport_gemma(&dernier, &nom)?;
    Ok((nom, rapport))
}

/// `GET /api/gemma/latest` : dernier rapport du pont Gemma 4 → `maillon-cli`.
/// Réponse claire `{"available": true, "file": …, "report": …}` ou
/// `{"available": false, "reason": …}` en HTTP 200 (jamais de 500, jamais de
/// secret : seul le contenu du rapport publié est renvoyé).
fn servire_api_gemma(etat: &ServeurEtat, request: tiny_http::Request, query: Option<&str>) {
    match rapport_gemma(etat, query) {
        Ok((fichier, rapport)) => repondre_json(
            request,
            200,
            &json!({"available": true, "file": fichier, "report": rapport}),
        ),
        Err((statut, raison)) => {
            repondre_json(request, statut, &json!({"available": false, "reason": raison}))
        }
    }
}

fn servire_api_status(etat: &ServeurEtat, request: tiny_http::Request) {
    let statut = match etat.runs.lock() {
        Ok(runs) => json!({
            "server": "maillon-cli serve-dashboard (P1 Énergie, :8092, indépendant du :8091)",
            "port": etat.options.port,
            "running": {
                "isolated": runs.en_cours == Some(RunKind::Isolated),
                "village_bft": runs.en_cours == Some(RunKind::Bft),
            },
            "last": {
                "isolated": runs.derniers[0],
                "village_bft": runs.derniers[1],
            },
        }),
        Err(_) => json!({"error": "état du serveur indisponible"}),
    };
    repondre_json(request, 200, &statut);
}

fn servire_run_isolated(etat: &Arc<ServeurEtat>, request: tiny_http::Request) {
    if !etat.demarrer_run(RunKind::Isolated) {
        repondre_json(
            request,
            409,
            &json!({
                "ok": false,
                "error": "un run est déjà en cours (Site Isolé ou Village BFT) — interrogez /api/status",
            }),
        );
        return;
    }
    // Run Site Isolé : court (quelques centaines de ms), exécuté ici même.
    let dernier = etat.job_run(RunKind::Isolated);
    repondre_json(request, 200, &dernier);
}

fn servire_run_bft(etat: &Arc<ServeurEtat>, request: tiny_http::Request) {
    if !etat.demarrer_run(RunKind::Bft) {
        repondre_json(
            request,
            409,
            &json!({
                "ok": false,
                "started": false,
                "error": "un run est déjà en cours (Site Isolé ou Village BFT) — interrogez /api/status",
            }),
        );
        return;
    }
    // Run Village BFT : long (~1 min, 4 nœuds réels) → thread de fond, la
    // page interroge /api/status. Aucun blocage du serveur HTTP.
    let etat_fond = Arc::clone(etat);
    std::thread::spawn(move || {
        let _ = etat_fond.job_run(RunKind::Bft);
    });
    repondre_json(
        request,
        200,
        &json!({
            "ok": true,
            "started": true,
            "mode": "village-bft",
            "message": "run Village BFT lancé en tâche de fond (4 nœuds Malachite réels) — interrogez /api/status",
        }),
    );
}

fn traiter(etat: &Arc<ServeurEtat>, mut request: tiny_http::Request) {
    let method = request.method().clone();
    let url = request.url();
    let (chemin, query) = match url.split_once('?') {
        Some((c, q)) => (c.to_string(), Some(q.to_string())),
        None => (url.to_string(), None),
    };
    // Corps consommé (POST sans contenu attendu) pour ne pas laisser la
    // connexion dans un état incohérent.
    if method == Method::Post {
        let mut vide = Vec::new();
        let _ = request.as_reader().read_to_end(&mut vide);
    }
    match (&method, chemin.as_str()) {
        (Method::Get | Method::Head, "/") => servire_statique(etat, request, "/index.html"),
        (Method::Get | Method::Head, "/api/metrics") => servire_api_metrics(etat, request),
        (Method::Get | Method::Head, "/api/status") => servire_api_status(etat, request),
        (Method::Get | Method::Head, "/api/gemma/latest") => {
            servire_api_gemma(etat, request, query.as_deref())
        }
        (Method::Get | Method::Head, c) if c.starts_with("/metrics/") => {
            servire_fichier_metrics(etat, request, &c["/metrics/".len()..])
        }
        (Method::Post, "/api/run/isolated") => servire_run_isolated(etat, request),
        (Method::Post, "/api/run/bft") => servire_run_bft(etat, request),
        (Method::Get | Method::Head, "/api/run/isolated" | "/api/run/bft") => repondre_json(
            request,
            405,
            &json!({"error": "méthode interdite : ces endpoints de relance sont en POST"}),
        ),
        (Method::Get | Method::Head, c) => servire_statique(etat, request, c),
        _ => repondre_json(request, 405, &json!({"error": "méthode interdite"})),
    }
}

// ---------------------------------------------------------------------------
// Serveur
// ---------------------------------------------------------------------------

/// Poignée du serveur démarré (port réel, arrêt propre).
pub struct ServerHandle {
    port: u16,
    running: Arc<AtomicBool>,
    workers: Vec<JoinHandle<()>>,
}

impl ServerHandle {
    /// Port réellement écouté (résolu, même avec `--port 0`).
    pub fn port(&self) -> u16 {
        self.port
    }

    /// URL réelle affichable (`http://127.0.0.1:<port>`).
    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// Arrêt propre : les workers s'arrêtent entre deux `recv_timeout` et les
    /// threads sont rejoints (les requêtes en cours se terminent).
    pub fn stop(mut self) {
        self.running.store(false, Ordering::SeqCst);
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

/// Démarre le serveur P1 Énergie (bind réel, workers HTTP, état partagé) et
/// renvoie une poignée. La CLI bloque ensuite sur `wait()` ; les tests
/// utilisent `port: 0` + `stop()`.
pub fn start_server(options: DashboardOptions) -> Result<ServerHandle, std::io::Error> {
    let listener = TcpListener::bind((options.bind.as_str(), options.port))?;
    let port = listener.local_addr()?.port();
    let server = Server::from_listener(listener, None)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let server = Arc::new(server);
    let etat = Arc::new(ServeurEtat {
        options,
        runs: Mutex::new(EtatRuns::new()),
    });
    let running = Arc::new(AtomicBool::new(true));

    let mut workers = Vec::new();
    for _ in 0..WORKERS {
        let server = Arc::clone(&server);
        let etat = Arc::clone(&etat);
        let running = Arc::clone(&running);
        workers.push(std::thread::spawn(move || {
            while running.load(Ordering::SeqCst) {
                match server.recv_timeout(Duration::from_millis(200)) {
                    Ok(Some(request)) => traiter(&etat, request),
                    Ok(None) => {}
                    Err(_) => {}
                }
            }
        }));
    }
    Ok(ServerHandle {
        port,
        running,
        workers,
    })
}

/// Nombre de workers HTTP (requêtes traitées en parallèle pour qu'un run
/// Site Isolé ne bloque jamais `/api/status`).
const WORKERS: usize = 8;

/// Bloque le thread appelant jusqu'à l'arrêt du serveur (usage CLI).
pub fn wait(handle: ServerHandle) {
    // Les workers tournent tant que `running` est vrai ; on attend la fin du
    // processus (Ctrl-C) en joignant les workers.
    let ServerHandle {
        port,
        running,
        workers,
    } = handle;
    for worker in workers {
        let _ = worker.join();
    }
    let _ = port;
    let _ = running;
}
