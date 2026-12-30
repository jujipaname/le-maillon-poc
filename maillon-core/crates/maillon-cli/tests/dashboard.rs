//! Tests TDD du serveur `maillon-cli serve-dashboard` (chantier 2) :
//! page web P1 Énergie autonome (:8092, indépendante du :8091), API
//! métriques et endpoints de relance locale.
//!
//! Les tests utilisent le port 0 (port éphémère) et des répertoires
//! temporaires : aucun accès au port 8091 ni au dashboard P0.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use maillon_cli::dashboard::{self, DashboardOptions};

// ---------------------------------------------------------------------------
// Aides
// ---------------------------------------------------------------------------

fn tmpdir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("maillon-dashboard-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("web")).expect("mkdir web");
    std::fs::create_dir_all(dir.join("metrics")).expect("mkdir metrics");
    std::fs::create_dir_all(dir.join("var")).expect("mkdir var");
    dir
}

/// Métriques BFT de sample (valeurs réelles réduites du run versionné) pour
/// construire un rapport both-modes dans les tests.
fn sample_bft_metrics() -> String {
    r#"{
      "mode": "village-bft",
      "scenario": "energy_microgrid",
      "nodes": 4,
      "quorum": 3,
      "meters": 12,
      "gateways": 2,
      "steps": 24,
      "onchain_tx_before": 288,
      "onchain_tx_after": 48,
      "reduction_permille": 833,
      "wh_in_total": 152640,
      "wh_out_total": 105120,
      "stored_wh": 47520,
      "conservation_ok": true,
      "duration_ms": 57523,
      "avg_batch_bytes": 6815,
      "avg_block_bytes": 6823,
      "duplicates_ignored": 198,
      "merkle_proofs_verified": 56,
      "finality_mean_ms": 228.53846153846155,
      "finality_p95_ms": 285.0,
      "state_root": "32948106cdbdc5b6e0bb98380ecd2c6062ae042e44eb1f38a5255d335271a688"
    }"#
    .to_string()
}

fn options(dir: &Path) -> DashboardOptions {
    DashboardOptions {
        bind: "127.0.0.1".into(),
        port: 0,
        web_dir: dir.join("web"),
        metrics_dir: dir.join("metrics"),
        data_root: dir.join("var"),
        gemma_report_dir: dir.join("var/gemma-bridge"),
        gemma_report: None,
        nodes: 4,
        target_blocks: 48,
        isolated_runner: None,
        bft_runner: None,
    }
}

fn start(dir: &Path) -> maillon_cli::dashboard::ServerHandle {
    dashboard::start_server(options(dir)).expect("serveur démarré")
}

/// Requête HTTP brute (aucune dépendance client) → (statut, corps).
fn http(port: u16, method: &str, path: &str, body: Option<&str>) -> (u16, String) {
    let mut stream =
        TcpStream::connect(("127.0.0.1", port)).expect("connexion au serveur de test");
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .expect("timeout lecture");
    let payload = body.unwrap_or("");
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(request.as_bytes()).expect("requête envoyée");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("réponse lue");
    let status: u16 = response
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("statut HTTP");
    let body = response
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

fn json_field(body: &str, field: &str) -> Option<serde_json::Value> {
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    value.get(field).cloned()
}

fn poll_status_bft_done(port: u16, max_ms: u64) -> serde_json::Value {
    let deadline = std::time::Instant::now() + Duration::from_millis(max_ms);
    loop {
        let (status, body) = http(port, "GET", "/api/status", None);
        assert_eq!(status, 200, "/api/status répond 200 : {body}");
        let statut: serde_json::Value = serde_json::from_str(&body).expect("statut JSON");
        let en_cours = statut["running"]["village_bft"].as_bool().unwrap_or(false);
        if !en_cours {
            if let Some(dernier) = statut["last"]["village_bft"].as_object() {
                return serde_json::to_value(dernier).expect("dernier run");
            }
        }
        assert!(
            std::time::Instant::now() < deadline,
            "run BFT non terminé à temps : {body}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

// ---------------------------------------------------------------------------
// Bind / page / statique
// ---------------------------------------------------------------------------

#[test]
fn binds_ephemeral_port_with_port_zero() {
    let dir = tmpdir("bind");
    let server = start(&dir);
    assert_ne!(server.port(), 0, "port 0 résolu en port réel");
    server.stop();
}

#[test]
fn get_root_serves_the_p1_energy_page() {
    let dir = tmpdir("root");
    std::fs::write(
        dir.join("web/index.html"),
        "<!DOCTYPE html><html lang=\"fr\"><head><title>P1 Énergie</title></head>\
         <body>Serveur P1 Énergie :8092 — aucun lien avec le dashboard P0 :8091</body></html>",
    )
    .expect("page écrite");
    let server = start(&dir);
    let (status, body) = http(server.port(), "GET", "/", None);
    assert_eq!(status, 200);
    assert!(body.contains("P1 Énergie"), "page servie : {body}");
    assert!(body.contains(":8091"), "mention d'indépendance présente");
    server.stop();
}

#[test]
fn serves_static_files_under_web_prefix() {
    let dir = tmpdir("static");
    std::fs::write(dir.join("web/index.html"), "<!DOCTYPE html><html><body>ok</body></html>")
        .expect("page écrite");
    std::fs::write(dir.join("web/style.css"), "body { color: #dbe4f0; }").expect("css écrit");
    let server = start(&dir);
    let (status, body) = http(server.port(), "GET", "/web/style.css", None);
    assert_eq!(status, 200, "css sous /web/");
    assert!(body.contains("#dbe4f0"));
    server.stop();
}

#[test]
fn rejects_path_traversal_on_static_and_metrics_files() {
    let dir = tmpdir("traversal");
    std::fs::write(dir.join("web/index.html"), "page").expect("page écrite");
    std::fs::write(dir.join("metrics/energy-isolated.json"), "{}").expect("métrique écrite");
    let server = start(&dir);
    for path in [
        "/metrics/..%2Fcargo.toml",
        "/metrics/../Cargo.toml",
        "/web/../Cargo.toml",
        "/../Cargo.toml",
    ] {
        let (status, _) = http(server.port(), "GET", path, None);
        assert!(status == 400 || status == 404, "traversal refusé {path} : {status}");
    }
    server.stop();
}

// ---------------------------------------------------------------------------
// API métriques
// ---------------------------------------------------------------------------

#[test]
fn get_api_metrics_serves_the_three_blocks() {
    let dir = tmpdir("bundle");
    std::fs::write(
        dir.join("metrics/energy-both-modes.json"),
        r#"{
          "mode": "both",
          "scenario": "energy_microgrid",
          "isolated": {"mode": "isolated", "meters": 12, "wh_in_total": 152640},
          "village_bft": {"mode": "village-bft", "nodes": 4, "wh_in_total": 152640},
          "comparison": {"totals_match": true, "wh_in_total": 152640}
        }"#,
    )
    .expect("bundle écrit");
    let server = start(&dir);
    let (status, body) = http(server.port(), "GET", "/api/metrics", None);
    assert_eq!(status, 200, "{body}");
    let bundle: serde_json::Value = serde_json::from_str(&body).expect("bundle JSON");
    assert!(bundle.get("isolated").is_some(), "bloc isolated présent");
    assert!(bundle.get("village_bft").is_some(), "bloc village_bft présent");
    assert!(bundle.get("comparison").is_some(), "bloc comparison présent");
    server.stop();
}

#[test]
fn get_api_metrics_computes_bundle_from_isolated_and_bft_files() {
    let dir = tmpdir("computed");
    std::fs::write(
        dir.join("metrics/energy-isolated.json"),
        r#"{"mode":"isolated","meters":12,"gateways":2,"steps":24,"onchain_tx_after":48,
            "wh_in_total":152640,"wh_out_total":105120,"stored_wh":47520,
            "avg_batch_bytes":6815,"avg_block_bytes":10391,"duration_ms":279,
            "reduction_permille":833}"#,
    )
    .expect("isolated écrit");
    std::fs::write(dir.join("metrics/energy-bft.json"), sample_bft_metrics()).expect("bft écrit");
    let server = start(&dir);
    let (status, body) = http(server.port(), "GET", "/api/metrics", None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        json_field(&body, "comparison").and_then(|c| c.get("totals_match").cloned()),
        Some(serde_json::Value::Bool(true)),
        "bundle calculé depuis les deux fichiers : {body}"
    );
    server.stop();
}

#[test]
fn get_api_metrics_returns_clear_error_when_nothing_available() {
    let dir = tmpdir("empty-metrics");
    let server = start(&dir);
    let (status, body) = http(server.port(), "GET", "/api/metrics", None);
    assert_eq!(status, 503, "{status} {body}");
    let erreur = json_field(&body, "error").expect("message d'erreur clair");
    let erreur = erreur.as_str().expect("chaîne");
    assert!(
        erreur.contains("métriques") || erreur.contains("metrics"),
        "message parlant : {erreur}"
    );
    server.stop();
}

#[test]
fn get_metrics_file_serves_named_json() {
    let dir = tmpdir("metrics-file");
    std::fs::write(dir.join("metrics/energy-isolated.json"), r#"{"mode":"isolated"}"#)
        .expect("métrique écrite");
    let server = start(&dir);
    let (status, body) = http(server.port(), "GET", "/metrics/energy-isolated.json", None);
    assert_eq!(status, 200);
    assert_eq!(json_field(&body, "mode"), Some(serde_json::json!("isolated")));
    server.stop();
}

// ---------------------------------------------------------------------------
// Endpoints de relance locale
// ---------------------------------------------------------------------------

/// Run Site Isolé réel (rapide) : met à jour les métriques et renvoie ok:true.
#[test]
fn post_run_isolated_runs_for_real_and_updates_metrics() {
    let dir = tmpdir("run-isolated");
    std::fs::write(dir.join("metrics/energy-bft.json"), sample_bft_metrics())
        .expect("bft sample écrit");
    let server = start(&dir);

    let (status, body) = http(server.port(), "POST", "/api/run/isolated", None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_field(&body, "ok"), Some(serde_json::Value::Bool(true)), "{body}");
    assert!(
        json_field(&body, "duration_ms").and_then(|d| d.as_u64()).is_some(),
        "duration_ms présent : {body}"
    );
    let metrics = json_field(&body, "metrics").expect("bloc metrics");
    assert_eq!(metrics["mode"], "isolated");
    assert_eq!(metrics["meters"], 12);
    assert_eq!(metrics["conservation_ok"], true);

    // Fichiers métriques mis à jour (dans le dossier metrics du serveur).
    let isolated_ecrit: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(dir.join("metrics/energy-isolated.json")).expect("isolated écrit"),
    )
    .expect("JSON isolé");
    assert_eq!(isolated_ecrit["mode"], "isolated");
    assert_eq!(isolated_ecrit["wh_in_total"], 152640);

    let both: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(dir.join("metrics/energy-both-modes.json"))
            .expect("both-modes écrit"),
    )
    .expect("JSON both-modes");
    assert_eq!(both["isolated"]["wh_in_total"], 152640);
    assert_eq!(both["village_bft"]["wh_in_total"], 152640);
    assert_eq!(both["comparison"]["totals_match"], true);
    server.stop();
}

/// Échec de run : ok:false + error, fichiers de métriques intacts.
#[test]
fn post_run_isolated_failure_returns_error_and_leaves_files_untouched() {
    let dir = tmpdir("run-echec");
    let avant = r#"{"mode":"isolated","meters":12}"#;
    std::fs::write(dir.join("metrics/energy-isolated.json"), avant).expect("isolé écrit");

    let mut opts = options(&dir);
    opts.isolated_runner = Some(Box::new(|_| Err("échec simulé".into())));
    let server = dashboard::start_server(opts).expect("serveur démarré");

    let (status, body) = http(server.port(), "POST", "/api/run/isolated", None);
    assert_eq!(status, 200, "JSON clair même en échec : {body}");
    assert_eq!(json_field(&body, "ok"), Some(serde_json::Value::Bool(false)));
    assert!(json_field(&body, "error").is_some(), "error présent : {body}");
    assert_eq!(
        std::fs::read_to_string(dir.join("metrics/energy-isolated.json")).expect("fichier intact"),
        avant,
        "aucune écriture en cas d'échec"
    );
    server.stop();
}

/// Run Village BFT : POST renvoie immédiatement started:true (thread de
/// fond), un second POST est refusé (run en cours), puis /api/status
/// publie le résultat et les métriques sont mises à jour.
#[test]
fn post_run_bft_starts_async_reports_busy_then_completes() {
    let dir = tmpdir("run-bft");
    std::fs::write(dir.join("metrics/energy-isolated.json"), r#"{"mode":"isolated","meters":12,"gateways":2,"steps":24,"onchain_tx_after":48,"wh_in_total":152640,"wh_out_total":105120,"stored_wh":47520,"avg_batch_bytes":6815,"avg_block_bytes":10391,"duration_ms":279,"reduction_permille":833}"#).expect("isolé écrit");
    let (depart_tx, depart_rx) = mpsc::channel::<()>();
    let depart = std::sync::Mutex::new(depart_rx);
    let mut opts = options(&dir);
    opts.bft_runner = Some(Box::new(move |_ctx| {
        depart.lock().expect("verrou").recv().expect("signal de départ");
        Ok(serde_json::from_str(&sample_bft_metrics()).expect("sample JSON"))
    }));
    let server = dashboard::start_server(opts).expect("serveur démarré");

    // POST 1 : démarrage asynchrone.
    let (status, body) = http(server.port(), "POST", "/api/run/bft", None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_field(&body, "started"), Some(serde_json::Value::Bool(true)));

    // POST 2 : refusé, un run est déjà en cours.
    let (status2, body2) = http(server.port(), "POST", "/api/run/bft", None);
    assert_eq!(status2, 409, "run concurrent refusé : {body2}");

    // Libère le runner → le run se termine et publie son résultat.
    depart_tx.send(()).expect("signal envoyé");
    let dernier = poll_status_bft_done(server.port(), 15_000);
    assert_eq!(dernier["ok"], true, "dernier run ok : {dernier}");
    assert!(
        dernier["duration_ms"].as_u64().is_some(),
        "duration_ms publié : {dernier}"
    );

    // Métriques mises à jour + bundle both-modes recalculé.
    let bft: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(dir.join("metrics/energy-bft.json")).expect("bft écrit"),
    )
    .expect("JSON bft");
    assert_eq!(bft["mode"], "village-bft");
    let both: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(dir.join("metrics/energy-both-modes.json"))
            .expect("both-modes écrit"),
    )
    .expect("JSON both-modes");
    assert_eq!(both["comparison"]["totals_match"], true);
    let (status3, body3) = http(server.port(), "GET", "/api/metrics", None);
    assert_eq!(status3, 200);
    assert!(json_field(&body3, "village_bft").is_some());
    server.stop();
}

/// Run Village BFT en échec : /api/status publie ok:false + error, fichiers
/// intacts.
#[test]
fn post_run_bft_failure_publishes_error_and_keeps_files() {
    let dir = tmpdir("run-bft-echec");
    std::fs::write(
        dir.join("metrics/energy-bft.json"),
        r#"{"mode":"village-bft","meters":12}"#,
    )
    .expect("bft écrit");
    let mut opts = options(&dir);
    opts.bft_runner = Some(Box::new(|_ctx| Err("échec BFT simulé".into())));
    let server = dashboard::start_server(opts).expect("serveur démarré");

    let (status, body) = http(server.port(), "POST", "/api/run/bft", None);
    assert_eq!(status, 200, "{body}");
    let dernier = poll_status_bft_done(server.port(), 15_000);
    assert_eq!(dernier["ok"], false, "{dernier}");
    assert!(
        dernier["error"].as_str().expect("error").contains("échec BFT simulé"),
        "error publié : {dernier}"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("metrics/energy-bft.json")).expect("fichier intact"),
        r#"{"mode":"village-bft","meters":12}"#,
        "fichier de métriques intact en cas d'échec"
    );
    server.stop();
}

/// POST sur un run Site Isolé pendant un run Village BFT : refusé.
#[test]
fn concurrent_runs_are_refused() {
    let dir = tmpdir("run-concurrent");
    let (depart_tx, depart_rx) = mpsc::channel::<()>();
    let depart = std::sync::Mutex::new(depart_rx);
    let mut opts = options(&dir);
    opts.bft_runner = Some(Box::new(move |_ctx| {
        depart.lock().expect("verrou").recv().expect("signal de départ");
        Ok(serde_json::json!({"mode": "village-bft"}))
    }));
    let server = dashboard::start_server(opts).expect("serveur démarré");

    let (status, _) = http(server.port(), "POST", "/api/run/bft", None);
    assert_eq!(status, 200);
    let (status2, body2) = http(server.port(), "POST", "/api/run/isolated", None);
    assert_eq!(status2, 409, "run concurrent refusé : {body2}");
    let (status3, body3) = http(server.port(), "GET", "/api/status", None);
    assert_eq!(status3, 200);
    let statut: serde_json::Value = serde_json::from_str(&body3).expect("statut JSON");
    assert_eq!(statut["running"]["village_bft"], true, "drapeau en cours : {body3}");
    depart_tx.send(()).expect("signal envoyé");
    let _ = poll_status_bft_done(server.port(), 15_000);
    server.stop();
}

/// GET sur un endpoint de relance : 405, aucune exécution.
#[test]
fn get_on_run_endpoints_is_method_not_allowed() {
    let dir = tmpdir("method");
    let server = start(&dir);
    let (status, _) = http(server.port(), "GET", "/api/run/isolated", None);
    assert_eq!(status, 405);
    let (status2, _) = http(server.port(), "GET", "/api/run/bft", None);
    assert_eq!(status2, 405);
    server.stop();
}

/// Route inconnue : 404 JSON.
#[test]
fn unknown_route_returns_404_json() {
    let dir = tmpdir("unknown");
    let server = start(&dir);
    let (status, body) = http(server.port(), "GET", "/nimporte-quoi", None);
    assert_eq!(status, 404, "{body}");
    server.stop();
}

/// Le vrai run BFT (~1 min, 4 nœuds Malachite réels) via l'endpoint : lourd,
/// ignoré par défaut (cf. brief §3).
#[test]
#[ignore = "lourd : 4 nœuds Malachite réels, ~1 min (exécuté réellement à part)"]
fn post_run_bft_runs_the_real_e2e() {
    let dir = tmpdir("run-bft-reel");
    std::fs::write(
        dir.join("metrics/energy-isolated.json"),
        r#"{"mode":"isolated","meters":12,"gateways":2,"steps":24,"onchain_tx_after":48,
            "wh_in_total":152640,"wh_out_total":105120,"stored_wh":47520,
            "avg_batch_bytes":6815,"avg_block_bytes":10391,"duration_ms":279,
            "reduction_permille":833}"#,
    )
    .expect("isolé écrit");
    let server = start(&dir);
    let (status, body) = http(server.port(), "POST", "/api/run/bft", None);
    assert_eq!(status, 200, "{body}");
    let dernier = poll_status_bft_done(server.port(), 240_000);
    assert_eq!(dernier["ok"], true, "run BFT réel : {dernier}");
    let both: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(dir.join("metrics/energy-both-modes.json")).expect("both-modes"),
    )
    .expect("JSON both-modes");
    assert_eq!(both["comparison"]["conservation_ok_bft"], true);
    server.stop();
}

// ---------------------------------------------------------------------------
// API Run Gemma 4 (`GET /api/gemma/latest`)
// ---------------------------------------------------------------------------

/// Rapport du pont `maillon-gemma-bridge` (structure réelle, valeurs du run
/// `rapport-reel-load.json` versionné sous `var/gemma-bridge/`).
fn sample_gemma_report() -> String {
    r#"{
      "bridge": "maillon-gemma-bridge 0.1.0",
      "mode": "real-llm",
      "llm_model": "gemma4-26b-a4b",
      "scenarios_requested": ["load-ramp"],
      "status": "ok",
      "steps": [
        {
          "scenario": "load-ramp",
          "step_index": 0,
          "decision": {"action": "run", "command": "energy-isolated", "args": [], "note": "init"},
          "argv": ["maillon", "energy-isolated"],
          "status": "ok",
          "exit_code": 0,
          "duration_ms": 294,
          "metrics": {"conservation_ok": true, "reduction_permille": 833},
          "metrics_source": "stdout",
          "checks": [
            {"name": "conservation_stricte", "passed": true, "detail": "conservation_ok = true"},
            {"name": "reduction_onchain_au_moins_80pct", "passed": true, "detail": "833 >= 800"}
          ],
          "error": null,
          "error_kind": null
        }
      ],
      "stop_reasons": [],
      "errors": [],
      "duration_ms": 18308,
      "started_epoch_ms": 1798571165404
    }"#
    .to_string()
}

/// GET /api/gemma/latest : rapport valide → available:true, fichier + rapport.
#[test]
fn get_api_gemma_latest_serves_the_newest_report() {
    let dir = tmpdir("gemma-ok");
    let gemma_dir = dir.join("var/gemma-bridge");
    std::fs::create_dir_all(&gemma_dir).expect("dossier gemma");
    // Un rapport ancien + le rapport récent : le plus récent par mtime gagne.
    std::fs::write(gemma_dir.join("rapport-ancien.json"), r#"{"status":"dry","steps":[]}"#)
        .expect("rapport ancien écrit");
    std::thread::sleep(Duration::from_millis(50));
    std::fs::write(gemma_dir.join("rapport-reel-load.json"), sample_gemma_report())
        .expect("rapport récent écrit");
    let server = start(&dir);

    let (status, body) = http(server.port(), "GET", "/api/gemma/latest", None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        json_field(&body, "available"),
        Some(serde_json::Value::Bool(true)),
        "{body}"
    );
    assert_eq!(
        json_field(&body, "file").and_then(|f| f.as_str().map(str::to_string)),
        Some("rapport-reel-load.json".to_string()),
        "le rapport le plus récent est servi : {body}"
    );
    let rapport = json_field(&body, "report").expect("bloc report");
    assert_eq!(rapport["status"], "ok");
    assert_eq!(rapport["mode"], "real-llm");
    assert_eq!(rapport["llm_model"], "gemma4-26b-a4b");
    let etapes = rapport["steps"].as_array().expect("steps tableau");
    assert!(!etapes.is_empty(), "steps présents : {rapport}");
    assert_eq!(etapes[0]["scenario"], "load-ramp");
    assert_eq!(etapes[0]["decision"]["action"], "run");
    assert_eq!(etapes[0]["exit_code"], 0);
    let checks = etapes[0]["checks"].as_array().expect("checks tableau");
    assert_eq!(checks[0]["name"], "conservation_stricte");
    assert_eq!(checks[0]["passed"], true);
    server.stop();
}

/// GET /api/gemma/latest : dossier vide ou rapport invalide → available:false
/// en HTTP 200, jamais de panic ni de 500.
#[test]
fn get_api_gemma_latest_reports_unavailable_when_empty_or_invalid() {
    let dir = tmpdir("gemma-vide");
    let server = start(&dir);
    let (status, body) = http(server.port(), "GET", "/api/gemma/latest", None);
    assert_eq!(status, 200, "dossier vide : HTTP 200 : {body}");
    assert_eq!(json_field(&body, "available"), Some(serde_json::Value::Bool(false)));
    assert!(json_field(&body, "reason").is_some(), "raison claire : {body}");
    server.stop();

    // Rapport invalide (JSON cassé) : available:false, HTTP 200.
    let dir2 = tmpdir("gemma-invalide");
    let gemma_dir = dir2.join("var/gemma-bridge");
    std::fs::create_dir_all(&gemma_dir).expect("dossier gemma");
    std::fs::write(gemma_dir.join("rapport-casse.json"), "{ pas du json").expect("rapport cassé");
    let server2 = start(&dir2);
    let (status2, body2) = http(server2.port(), "GET", "/api/gemma/latest", None);
    assert_eq!(status2, 200, "rapport invalide : HTTP 200 : {body2}");
    assert_eq!(json_field(&body2, "available"), Some(serde_json::Value::Bool(false)));
    assert!(json_field(&body2, "reason").is_some(), "{body2}");
    server2.stop();
}

/// GET /api/gemma/latest?file=<nom> : cible un rapport précis du répertoire,
/// refuse la traversée de chemin.
#[test]
fn get_api_gemma_latest_file_query_selects_and_refuses_traversal() {
    let dir = tmpdir("gemma-file");
    let gemma_dir = dir.join("var/gemma-bridge");
    std::fs::create_dir_all(&gemma_dir).expect("dossier gemma");
    std::fs::write(gemma_dir.join("rapport-dry-run.json"), r#"{"status":"ok","mode":"dry-run","steps":[]}"#)
        .expect("rapport dry-run écrit");
    std::fs::write(gemma_dir.join("rapport-reel-load.json"), sample_gemma_report())
        .expect("rapport réel écrit");
    let server = start(&dir);

    // Sélection explicite d'un rapport précis.
    let (status, body) = http(server.port(), "GET", "/api/gemma/latest?file=rapport-dry-run.json", None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        json_field(&body, "file").and_then(|f| f.as_str().map(str::to_string)),
        Some("rapport-dry-run.json".to_string()),
        "{body}"
    );

    // Traversée de chemin refusée (jamais de lecture hors du répertoire).
    for query in [
        "file=../Cargo.toml",
        "file=%2e%2e%2fCargo.toml",
        "file=..%2F..%2FCargo.toml",
        "file=/etc/passwd",
        "file=a/b.json",
    ] {
        let (status3, _) = http(server.port(), "GET", &format!("/api/gemma/latest?{query}"), None);
        assert!(status3 == 400 || status3 == 404, "traversée refusée {query} : {status3}");
    }
    server.stop();
}

/// La page P1 réelle contient la section `#gemma-run` et le fetch
/// `/api/gemma/latest` (page versionnée `maillon-core/web/index.html`).
#[test]
fn p1_page_includes_gemma_run_section_and_api_fetch() {
    let dir = tmpdir("gemma-page");
    // Page web réelle du workspace (web_dir par défaut = maillon-core/web).
    let mut opts = options(&dir);
    opts.web_dir = dashboard::default_web_dir();
    let server = dashboard::start_server(opts).expect("serveur démarré");
    let (status, body) = http(server.port(), "GET", "/", None);
    assert_eq!(status, 200);
    assert!(body.contains("gemma-run"), "section #gemma-run présente : page servie");
    assert!(body.contains("/api/gemma/latest"), "fetch /api/gemma/latest présent");
    assert!(body.contains("Run Gemma 4"), "titre de section présent");
    server.stop();
}

// ---------------------------------------------------------------------------
// CLI : URL réelle affichée sur stdout, y compris avec --port 0
// ---------------------------------------------------------------------------

#[test]
fn cli_prints_real_url_and_serves_the_page() {
    let dir = tmpdir("cli");
    std::fs::write(dir.join("web/index.html"), "<!DOCTYPE html><html><body>page P1</body></html>")
        .expect("page écrite");
    let mut child = Command::new(env!("CARGO_BIN_EXE_maillon"))
        .args([
            "serve-dashboard",
            "--port",
            "0",
            "--web-dir",
            dir.join("web").to_str().expect("chemin web"),
            "--metrics-dir",
            dir.join("metrics").to_str().expect("chemin metrics"),
            "--data-dir",
            dir.join("var").to_str().expect("chemin var"),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("binaire lancé");
    let stdout = child.stdout.take().expect("stdout pipé");
    let mut ligne = String::new();
    let mut reader = std::io::BufReader::new(stdout);
    use std::io::BufRead;
    reader.read_line(&mut ligne).expect("première ligne lue");
    let port: u16 = ligne
        .split("http://127.0.0.1:")
        .nth(1)
        .and_then(|rest| {
            rest.split(|c: char| !c.is_ascii_digit())
                .next()
                .and_then(|p| p.parse().ok())
        })
        .expect("URL réelle affichée sur stdout");
    assert_ne!(port, 0, "port réel affiché, pas 0");

    let (status, body) = http(port, "GET", "/", None);
    assert_eq!(status, 200, "page servie sur le port affiché : {body}");

    child.kill().expect("serveur arrêté");
    child.wait().expect("serveur attendu");
}
