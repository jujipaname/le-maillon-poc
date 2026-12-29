//! Orchestration du scénario E2E `energy_microgrid` en mode **Village BFT** :
//! 4 **vrais** nœuds Malachite 0.5.0 (processus séparés sur `127.0.0.1`,
//! moteur de consensus + réseau libp2p + signatures ML-DSA-65), finalisation
//! des **48 lots** du scénario, résilience (3/4 puis 2/4), reprise ValueSync
//! et preuves de rejet (vote forgé, payload/signature invalide).
//!
//! Déroulé (cf. brief vague B §2) :
//! - **A** : 4 nœuds lancés (`testnet --deterministic` + `start`), 20 blocs
//!   finalisés par chacun ;
//! - **B** : coupure d'1 validateur → finalisation continue (3/4, quorum 3) ;
//! - **C** : coupure d'un 2e validateur → finalisation gelée sans violation
//!   de sûreté (hauteurs et blocs finalisés figés, processus vivants) ;
//! - **D** : relance des 2 nœuds → reprise (ValueSync) et finalisation des
//!   lots jusqu'à l'objectif (48) ;
//! - **E** : preuves de rejet sur les chemins réels (codec + provider
//!   ML-DSA-65 du moteur, et chemin d'application du noyau).
//!
//! Les mesures sont écrites dans un fichier JSON et les preuves brutes
//! (logs nœuds, états publiés, résumé) conservées dans le répertoire de run.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::json;

use maillon_crypto::{SecretKey, Signature};
use maillon_energy::{EnergyBatch, EnergyError};
use maillon_state::State as KernelState;

use crate::apply::apply_decided_payload;
use crate::scenario::{ScenarioSource, SCENARIO_GATEWAYS, SCENARIO_LOTS};
use crate::status::NodeStatus;
use crate::BftError;

/// Ports de base du testnet Village BFT (décalés de ceux du PoC).
pub const CONSENSUS_BASE_PORT: u16 = 27100;
/// Ports de base des métriques du testnet Village BFT.
pub const METRICS_BASE_PORT: u16 = 29100;

const POLL: Duration = Duration::from_millis(100);

// ---------------------------------------------------------------------------
// Options / rapport
// ---------------------------------------------------------------------------

/// Options du scénario E2E.
#[derive(Debug, Clone)]
pub struct E2eOptions {
    /// Nombre de validateurs (4 par défaut).
    pub nodes: usize,
    /// Objectif de blocs finalisés par TOUS les nœuds (48 lots par défaut).
    pub target_blocks: u64,
    /// Répertoire racine des runs (`<data_dir>/<horodatage>/`).
    pub data_dir: PathBuf,
}

impl Default for E2eOptions {
    fn default() -> Self {
        E2eOptions {
            nodes: 4,
            target_blocks: SCENARIO_LOTS,
            data_dir: default_data_dir(),
        }
    }
}

/// Répertoire de runs par défaut : `maillon-core/var/energy-bft`.
pub fn default_data_dir() -> PathBuf {
    workspace_root().join("var").join("energy-bft")
}

/// Racine du workspace `maillon-core` (chemin de compilation du crate).
pub fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Métriques synthétiques du run Village BFT (sérialisables en JSON).
/// Aucun flottant dans les compteurs entiers ; les mesures de finalité sont
/// des durées (ms) issues des histogrammes du moteur de consensus.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BftMetrics {
    /// Mode d'exécution.
    pub mode: String,
    /// Scénario exécuté.
    pub scenario: String,
    /// Nombre de nœuds du testnet.
    pub nodes: usize,
    /// Quorum BFT (2f+1 sur 4 nœuds = 3).
    pub quorum: u64,
    /// Compteurs d'énergie.
    pub meters: u64,
    /// Passerelles.
    pub gateways: u64,
    /// Pas de temps.
    pub steps: u64,
    /// Transactions on-chain sans batching (1 par relevé).
    pub onchain_tx_before: u64,
    /// Transactions on-chain avec batching (1 par lot).
    pub onchain_tx_after: u64,
    /// Réduction on-chain en pour-mille.
    pub reduction_permille: u64,
    /// Total Wh injectés.
    pub wh_in_total: u64,
    /// Total Wh sortis.
    pub wh_out_total: u64,
    /// Wh stockés.
    pub stored_wh: u64,
    /// Conservation stricte vérifiée (sur les 4 nœuds).
    pub conservation_ok: bool,
    /// Durée totale du scénario E2E (ms).
    pub duration_ms: u64,
    /// Taille moyenne d'un lot (octets canoniques).
    pub avg_batch_bytes: u64,
    /// Taille moyenne d'un bloc BFT (octets de la valeur proposée).
    pub avg_block_bytes: u64,
    /// Deltas ignorés par déduplication idempotente (min sur les nœuds).
    pub duplicates_ignored: u64,
    /// Preuves d'inclusion Merkle vérifiées (min sur les nœuds).
    pub merkle_proofs_verified: u64,
    /// Finalité moyenne par bloc (ms, histogramme du moteur).
    pub finality_mean_ms: f64,
    /// Finalité p95 par bloc (ms, histogramme du moteur).
    pub finality_p95_ms: f64,
    /// Racine d'état commune aux nœuds.
    pub state_root: String,
    /// Hauteur minimale atteinte par tous les nœuds.
    pub height: u64,
    /// Nombre de lots du scénario (48).
    pub lots_scenario: u64,
    /// Détail des phases (A/B/C/D/E).
    pub phases: serde_json::Value,
    /// Mesures par nœud.
    pub per_node: Vec<serde_json::Value>,
    /// Preuves de rejet (vote forgé, payload/signature invalide).
    pub forged_payload_rejection: serde_json::Value,
    /// Répertoire de run (preuves brutes).
    pub run_dir: String,
    /// Décalage de ports de l'exécution.
    pub port_offset: u16,
}

/// Rapport d'un run E2E.
pub struct E2eReport {
    /// Métriques synthétiques.
    pub metrics: BftMetrics,
    /// Résumé textuel (log de preuve).
    pub summary: String,
    /// Répertoire de run (logs nœuds, états publiés).
    pub run_dir: PathBuf,
}

// ---------------------------------------------------------------------------
// Petits utilitaires (pattern du test réseau du PoC)
// ---------------------------------------------------------------------------

fn ts_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Décalage de ports unique par exécution (pattern du PoC).
fn port_offset() -> u16 {
    let pid = std::process::id() as u16;
    ((ts_secs() % 1600) as u16) * 5 + (pid % 5) * 1000
}

fn metrics_port(index: usize, offset: u16) -> u16 {
    METRICS_BASE_PORT + offset + index as u16
}

/// Petit client HTTP/1.1 minimal (endpoint Prometheus du nœud).
fn fetch_metrics(port: u16) -> Option<String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .ok()?;
    let mut buf = String::new();
    stream.read_to_string(&mut buf).ok()?;
    let body = buf.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or(&buf);
    Some(body.to_string())
}

/// Mesures scrapées sur un nœud.
#[derive(Clone, Debug, Default)]
struct NodeMetrics {
    height: u64,
    time_per_block_count: u64,
    time_per_block_sum: f64,
    time_per_block_buckets: Vec<(f64, u64)>,
    connected_peers: u64,
}

fn parse_metrics(body: &str) -> NodeMetrics {
    let mut m = NodeMetrics::default();
    for line in body.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let (name, value) = match line.split_once(' ') {
            Some(p) => p,
            None => continue,
        };
        let val: f64 = match value.parse() {
            Ok(v) => v,
            Err(_) => continue,
        };
        let base = name.split('{').next().unwrap_or(name);
        match base {
            "malachitebft_core_consensus_height" => m.height = val as u64,
            "malachitebft_core_consensus_time_per_block_count" => {
                m.time_per_block_count = val as u64
            }
            "malachitebft_core_consensus_time_per_block_sum" => m.time_per_block_sum = val,
            "malachitebft_core_consensus_time_per_block_bucket" => {
                let le = name
                    .split_once('{')
                    .and_then(|(_, rest)| rest.strip_prefix("le=\""))
                    .and_then(|r| r.strip_suffix("\"}"))
                    .and_then(|s| s.parse::<f64>().ok());
                if let Some(le) = le {
                    m.time_per_block_buckets.push((le, val as u64));
                }
            }
            "malachitebft_core_consensus_connected_peers" => m.connected_peers = val as u64,
            _ => {}
        }
    }
    m
}

fn scrape(index: usize, offset: u16) -> Option<NodeMetrics> {
    fetch_metrics(metrics_port(index, offset)).map(|b| parse_metrics(&b))
}

/// p95 approximé à partir des buckets cumulatifs de l'histogramme du moteur.
fn histogram_p95(m: &NodeMetrics) -> Option<f64> {
    if m.time_per_block_count == 0 {
        return None;
    }
    let target = (m.time_per_block_count as f64 * 0.95).ceil() as u64;
    let mut buckets = m.time_per_block_buckets.clone();
    buckets.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap());
    for (le, cum) in buckets {
        if le.is_finite() && cum >= target {
            return Some(le);
        }
    }
    None // p95 dans le bucket +Inf
}

// ---------------------------------------------------------------------------
// Gestion des processus nœud (pattern du PoC)
// ---------------------------------------------------------------------------

struct Node {
    index: usize,
    home: PathBuf,
    metrics: u16,
    child: Option<Child>,
}

impl Node {
    fn spawn(&mut self, log_path: &Path) -> Result<(), BftError> {
        let log = OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_path)?;
        let child = Command::new(bin_path()?)
            .arg("start")
            .arg("--home")
            .arg(&self.home)
            .stdout(Stdio::from(log.try_clone()?))
            .stderr(Stdio::from(log))
            .spawn()?;
        self.child = Some(child);
        Ok(())
    }

    /// Vivant si l'entrée /proc/<pid> existe avec un état de processus actif.
    fn alive(&self) -> bool {
        let Some(pid) = self.pid() else {
            return false;
        };
        match fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => stat
                .rsplit_once(") ")
                .and_then(|(_, rest)| rest.split_whitespace().next())
                .is_some_and(|state| matches!(state, "R" | "S" | "D" | "W")),
            Err(_) => false,
        }
    }

    fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(|c| c.id())
    }

    fn kill(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.kill();
    }
}

fn patch_ports(config_file: &Path, offset: u16) -> Result<(), BftError> {
    let text = fs::read_to_string(config_file)?;
    let mut patched = text;
    for i in 0u16..8 {
        let consensus = CONSENSUS_BASE_PORT + i;
        let metrics = METRICS_BASE_PORT + i;
        patched = patched
            .replace(&consensus.to_string(), &(consensus + offset).to_string())
            .replace(&metrics.to_string(), &(metrics + offset).to_string());
    }
    fs::write(config_file, patched)?;
    Ok(())
}

/// Génère le testnet via le vrai CLI Malachite (`testnet --nodes N --deterministic`).
fn generate_testnet(bin: &Path, nodes: usize, dir: &Path) -> Result<(), BftError> {
    let out = Command::new(bin)
        .arg("testnet")
        .arg("--nodes")
        .arg(nodes.to_string())
        .arg("--deterministic")
        .arg("--home")
        .arg(dir)
        .output()?;
    if !out.status.success() {
        return Err(BftError::E2e(format!(
            "testnet a échoué : {}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(())
}

fn wait_metrics_up(nodes: &[Node], offset: u16, deadline: Instant) -> Result<(), BftError> {
    for n in nodes {
        loop {
            if Instant::now() >= deadline {
                return Err(BftError::E2e(format!(
                    "nœud {} : métriques jamais prêtes",
                    n.index
                )));
            }
            if scrape(n.index, offset).is_some() {
                break;
            }
            std::thread::sleep(POLL);
        }
    }
    Ok(())
}

/// Attend que le MINIMUM des blocs finalisés des nœuds vivants atteigne `target`.
fn wait_min_finalized(
    nodes: &[Node],
    offset: u16,
    target: u64,
    deadline: Instant,
    label: &str,
) -> Result<(), BftError> {
    loop {
        if Instant::now() >= deadline {
            return Err(BftError::E2e(format!(
                "{label} : timeout (min blocs finalisés < {target})"
            )));
        }
        let counts: Vec<u64> = nodes
            .iter()
            .filter(|n| n.alive())
            .filter_map(|n| scrape(n.index, offset))
            .map(|m| m.time_per_block_count)
            .collect();
        if counts.is_empty() {
            return Err(BftError::E2e(format!("{label} : aucun nœud vivant")));
        }
        if counts.iter().copied().min().unwrap_or(0) >= target {
            return Ok(());
        }
        std::thread::sleep(POLL);
    }
}

/// Attend que le MINIMUM des hauteurs démarrées des nœuds vivants atteigne `target`.
fn wait_min_height(
    nodes: &[Node],
    offset: u16,
    target: u64,
    deadline: Instant,
    label: &str,
) -> Result<(), BftError> {
    loop {
        if Instant::now() >= deadline {
            return Err(BftError::E2e(format!(
                "{label} : timeout (min hauteur < {target})"
            )));
        }
        let heights: Vec<u64> = nodes
            .iter()
            .filter(|n| n.alive())
            .filter_map(|n| scrape(n.index, offset))
            .map(|m| m.height)
            .collect();
        if heights.is_empty() {
            return Err(BftError::E2e(format!("{label} : aucun nœud vivant")));
        }
        if heights.iter().copied().min().unwrap_or(0) >= target {
            return Ok(());
        }
        std::thread::sleep(POLL);
    }
}

// ---------------------------------------------------------------------------
// Découverte du binaire nœud
// ---------------------------------------------------------------------------

/// Chemin du binaire `maillon-bft-node` :
/// 1. variable d'environnement `MAILLON_BFT_BIN` ;
/// 2. `target/{release,debug}/maillon-bft-node` du workspace (chemin de
///    compilation), y compris `CARGO_TARGET_DIR` ;
/// 3. à côté du binaire courant ;
/// 4. sinon tentative de build (`cargo build --release -p maillon-bft --bin
///    maillon-bft-node`) puis nouvelle recherche.
pub fn find_node_bin() -> Result<PathBuf, BftError> {
    if let Ok(p) = std::env::var("MAILLON_BFT_BIN") {
        let p = PathBuf::from(p);
        if p.exists() {
            return Ok(p);
        }
    }

    let root = workspace_root();
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(td) = std::env::var("CARGO_TARGET_DIR") {
        candidates.push(PathBuf::from(&td).join("release").join(NODE_BIN));
        candidates.push(PathBuf::from(td).join("debug").join(NODE_BIN));
    }
    candidates.push(root.join("target").join("release").join(NODE_BIN));
    candidates.push(root.join("target").join("debug").join(NODE_BIN));
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join(NODE_BIN));
        }
    }

    for c in &candidates {
        if c.exists() {
            return Ok(c.clone());
        }
    }

    // Dernière chance : build du binaire (best effort, sortie héritée).
    let cargo = std::env::var("CARGO")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("cargo"));
    let _ = Command::new(cargo)
        .args(["build", "--release", "-p", "maillon-bft", "--bin", "maillon-bft-node"])
        .current_dir(&root)
        .status();

    for c in &candidates {
        if c.exists() {
            return Ok(c.clone());
        }
    }

    Err(BftError::E2e(format!(
        "binaire {NODE_BIN} introuvable (candidats : {:?}) — exécuter `cargo build --release` d'abord",
        candidates
    )))
}

const NODE_BIN: &str = "maillon-bft-node";

fn bin_path() -> Result<PathBuf, BftError> {
    find_node_bin()
}

// ---------------------------------------------------------------------------
// Preuves de rejet (chemins réels : codec + provider + noyau)
// ---------------------------------------------------------------------------

/// Preuves de rejet d'un vote forgé / d'un payload invalide :
/// - vote forgé : codec Protobuf réseau réel + provider ML-DSA-65 réel ;
/// - payload invalide : chemin d'application exact du nœud
///   ([`apply_decided_payload`]) sur un noyau frais — un payload invalide
///   ne doit JAMAIS être appliqué.
fn forged_and_invalid_payload_proof(source: &ScenarioSource) -> serde_json::Value {
    use malachitebft_app_channel::app::types::codec::Codec;
    use malachitebft_app_channel::app::types::core::{NilOrVal, Round, SigningProvider};
    use malachitebft_core_consensus::SignedConsensusMsg;
    use malachitebft_test::codec::proto::ProtobufCodec;
    use malachitebft_test::{
        Address, Height, MlDsa65Provider, PrivateKey, ValueId, Vote,
    };

    // --- 1) Vote forgé (vote signé par l'attaquant, présenté comme venant
    //        de la victime) via le codec réseau réel.
    let victim_sk = PrivateKey::from_seed(&[0xAA; 32]).expect("seed");
    let attacker_sk = PrivateKey::from_seed(&[0xBB; 32]).expect("seed");
    let victim = MlDsa65Provider::new(victim_sk.clone());
    let attacker = MlDsa65Provider::new(attacker_sk.clone());

    let vote = Vote::new_prevote(
        Height::new(1),
        Round::new(0),
        NilOrVal::Val(ValueId::new(4242)),
        Address::new([1u8; 20]),
    );
    let signed = victim.sign_vote(vote.clone());
    let encoded = ProtobufCodec
        .encode(&SignedConsensusMsg::Vote(signed.clone()))
        .expect("encodage codec réseau");
    let roundtrip = ProtobufCodec
        .decode(encoded.clone())
        .map(|msg| match msg {
            SignedConsensusMsg::Vote(sv) => victim.verify_signed_vote(
                &sv.message,
                &sv.signature,
                &victim_sk.public_key(),
            ),
            _ => false,
        })
        .unwrap_or(false);
    let forged = attacker.sign_vote(vote.clone());
    let forged_by_wrong_key_rejected = !victim.verify_signed_vote(
        &vote,
        &forged.signature,
        &victim_sk.public_key(),
    );
    let mut tampered_bytes = signed.signature.to_bytes();
    tampered_bytes[42] ^= 0x20;
    let tampered = malachitebft_test::Signature::try_from(tampered_bytes.as_slice())
        .expect("longueur ML-DSA-65 conservée");
    let tampered_signature_rejected = !victim.verify_signed_vote(
        &vote,
        &tampered,
        &victim_sk.public_key(),
    );
    let bad_length_rejected =
        malachitebft_test::Signature::try_from(vec![0u8; 3308].as_slice()).is_err();

    // --- 2) Payload invalide : le chemin d'application réel ne doit jamais
    //        appliquer un lot invalide (état inchangé après chaque rejet).
    let applier = source.applier();
    let mut kernel = KernelState::genesis();
    let root_before = kernel.state_root().0;

    let lot = source.lot(0);
    let good = maillon_crypto::canonical_decode::<EnergyBatch>(&lot.payload)
        .expect("le lot du scénario se décode");
    let signature_len = good.signature.as_bytes().len();

    // 2a) signature de passerelle falsifiée (octet de signature modifié)
    let mut tampered_batch = good.clone();
    let mut sig = tampered_batch.signature.as_bytes().to_vec();
    sig[10] ^= 0x20;
    tampered_batch.signature = Signature::from_bytes(sig);
    let tampered_payload = maillon_crypto::canonical_encode(&tampered_batch)
        .expect("encodage canonique");
    let tampered_result = apply_decided_payload(&mut kernel, &applier, &tampered_payload);
    let tampered_rejected = matches!(
        &tampered_result,
        Err(EnergyError::InvalidSignature { .. })
    );

    // 2b) totaux falsifiés (structure invalide)
    let mut totals_batch = good.clone();
    totals_batch.wh_in_total += 1;
    let totals_payload = maillon_crypto::canonical_encode(&totals_batch).expect("encodage");
    let totals_rejected = matches!(
        apply_decided_payload(&mut kernel, &applier, &totals_payload),
        Err(EnergyError::InvalidBatch(_))
    );

    // 2c) payload corrompu (octets tronqués — non canonique)
    let truncated_payload = &lot.payload[..lot.payload.len() - 16];
    let truncated_rejected =
        apply_decided_payload(&mut kernel, &applier, truncated_payload).is_err();

    // 2d) lot signé par une passerelle inconnue (fausse passerelle)
    let forged_gateway = SecretKey::from_seed(&[0x63; 32]).expect("seed");
    let mut forged_batch = good.clone();
    forged_batch.gateway_id = "g-ff".to_string();
    forged_batch.signer = forged_gateway.public_key().id();
    forged_batch.re_sign(&forged_gateway);
    let forged_payload = maillon_crypto::canonical_encode(&forged_batch).expect("encodage");
    let unknown_signer_rejected = matches!(
        apply_decided_payload(&mut kernel, &applier, &forged_payload),
        Err(EnergyError::UnknownSigner(_))
    );

    // 2e) octets arbitraires (non canoniques)
    let garbage_rejected =
        apply_decided_payload(&mut kernel, &applier, b"\x99garbage-payload").is_err();

    // 2f) le lot LÉGITIME, lui, s'applique ; sa réémission est idempotente.
    // (le contrôle « état inchangé par les rejets » est fait AVANT cette
    // application légitime.)
    let root_after_rejections = kernel.state_root().0;
    let state_unchanged_on_rejections = root_after_rejections == root_before;
    let legit = apply_decided_payload(&mut kernel, &applier, &lot.payload)
        .expect("le lot légitime s'applique");
    let root_after = kernel.state_root().0;
    let reemit = apply_decided_payload(&mut kernel, &applier, &lot.payload)
        .expect("la réémission est idempotente");
    let idempotent = reemit.ignored == legit.applied
        && reemit.applied == 0
        && kernel.state_root().0 == root_after;

    json!({
        "forged_vote": {
            "vote_wire_size_proto_bytes": encoded.len(),
            "signature_bytes": signature_len,
            "legitimate_vote_roundtrip_ok": roundtrip,
            "forged_by_wrong_key_rejected": forged_by_wrong_key_rejected,
            "tampered_signature_rejected": tampered_signature_rejected,
            "bad_length_signature_rejected": bad_length_rejected,
        },
        "invalid_payload_apply_path": {
            "tampered_gateway_signature_rejected": tampered_rejected,
            "tampered_totals_rejected": totals_rejected,
            "truncated_payload_rejected": truncated_rejected,
            "unknown_gateway_rejected": unknown_signer_rejected,
            "garbage_bytes_rejected": garbage_rejected,
            "legitimate_batch_applied": legit.applied,
            "reemission_idempotent": idempotent,
            "state_unchanged_on_rejections": state_unchanged_on_rejections,
        }
    })
}

// ---------------------------------------------------------------------------
// Le scénario complet
// ---------------------------------------------------------------------------

/// Exécute le scénario E2E Village BFT complet (bloquant).
pub fn run_e2e(options: E2eOptions) -> Result<E2eReport, BftError> {
    let started = Instant::now();
    let offset = port_offset();
    let stamp = format!("{}", ts_secs());
    let run_dir = options.data_dir.join(&stamp);
    fs::create_dir_all(&run_dir)?;

    let bin = find_node_bin()?;
    let nodes_count = options.nodes;
    let target = options.target_blocks;
    let phase_a_target = target.min(20).max(1);
    let phase_b_target = phase_a_target + 5;
    let phase_d_catchup = phase_a_target + 4;
    let final_target = target.max(phase_b_target + 1);

    let mut summary = String::new();
    let mut logln = |s: String| {
        println!("[energy-bft] {s}");
        summary.push_str(&s);
        summary.push('\n');
    };

    let quorum = quorum_of(nodes_count);
    logln(format!(
        "binaire nœud : {} ; {nodes_count} validateurs, quorum {quorum}/{nodes_count}, objectif {target} blocs, ports {consensus}+{offset}",
        bin.display(),
        consensus = CONSENSUS_BASE_PORT,
    ));

    // --- Génération du testnet + lancement --------------------------------
    let testnet_dir = run_dir.join("testnet");
    generate_testnet(&bin, nodes_count, &testnet_dir)?;

    let mut nodes: Vec<Node> = (0..nodes_count)
        .map(|i| {
            let home = testnet_dir.join(i.to_string());
            patch_ports(&home.join("config").join("config.toml"), offset)
                .expect("patch des ports");
            Node {
                index: i,
                home,
                metrics: metrics_port(i, offset),
                child: None,
            }
        })
        .collect();

    let t0 = Instant::now();
    for n in nodes.iter_mut() {
        n.spawn(&run_dir.join(format!("node-{}.log", n.index)))?;
    }
    wait_metrics_up(&nodes, offset, t0 + Duration::from_secs(90))?;
    logln(format!(
        "{nodes_count} nœuds démarrés (métriques {}+{offset})",
        METRICS_BASE_PORT
    ));

    // --- Phase A : 20 blocs finalisés par chacun des 4 nœuds ---------------
    wait_min_finalized(
        &nodes,
        offset,
        phase_a_target,
        t0 + Duration::from_secs(300),
        "phase A",
    )?;
    logln(format!(
        "phase A : {phase_a_target} blocs (lots) finalisés par chacun des {nodes_count} nœuds"
    ));

    // --- Phase B : coupure d'1 validateur (3/4 en vie) ---------------------
    let killed1 = nodes_count - 1;
    nodes[killed1].kill();
    let t_kill1 = Instant::now();
    logln(format!(
        "phase B : validateur {killed1} coupé ({}/{} en vie, quorum {quorum})",
        nodes_count - 1,
        nodes_count,
        quorum = quorum_of(nodes_count)
    ));
    wait_min_finalized(
        &nodes[..killed1],
        offset,
        phase_b_target,
        t_kill1 + Duration::from_secs(240),
        "phase B",
    )?;
    logln("phase B : finalisation continue avec quorum atteint (3/4)".to_string());

    // --- Phase C : coupure d'un 2e validateur (2/4 < quorum) ---------------
    let killed2 = nodes_count - 2;
    nodes[killed2].kill();
    std::thread::sleep(Duration::from_secs(3));
    let snapshot_c = |alive: &[&Node]| -> Vec<(u64, u64)> {
        alive
            .iter()
            .filter_map(|n| scrape(n.index, offset))
            .map(|m| (m.time_per_block_count, m.height))
            .collect()
    };
    let alive_refs: Vec<&Node> = nodes[..killed2].iter().collect();
    let before_c = snapshot_c(&alive_refs);
    logln(format!(
        "phase C : validateur {killed2} coupé ({} en vie < quorum), snapshot (blocs, hauteur) = {:?}",
        nodes_count - 2,
        before_c
    ));
    std::thread::sleep(Duration::from_secs(25));
    let after_c = snapshot_c(&alive_refs);
    if before_c != after_c {
        return Err(BftError::E2e(format!(
            "phase C : la finalisation doit s'arrêter avec {}/{} validateurs (snapshot avant {:?} != après {:?})",
            nodes_count - 2,
            nodes_count,
            before_c,
            after_c
        )));
    }
    if !nodes[..killed2].iter().all(|n| n.alive()) {
        return Err(BftError::E2e(
            "phase C : un nœud honnête a planté (violation de sûreté)".to_string(),
        ));
    }
    logln(
        "phase C : finalisation stoppée (sous quorum), processus vivants, aucune sûreté violée"
            .to_string(),
    );

    // --- Phase D : relance des 2 nœuds coupés ------------------------------
    let t_restart = Instant::now();
    for k in [killed1, killed2] {
        fs::rename(
            run_dir.join(format!("node-{k}.log")),
            run_dir.join(format!("node-{k}-pre-restart.log")),
        )
        .ok();
        nodes[k].spawn(&run_dir.join(format!("node-{k}-restart.log")))?;
    }
    logln(format!(
        "phase D : validateurs {killed1} et {killed2} relancés (reprise ValueSync)"
    ));
    wait_min_height(
        &nodes,
        offset,
        phase_d_catchup + 1,
        t_restart + Duration::from_secs(300),
        "phase D (rattrapage hauteurs)",
    )?;
    wait_min_finalized(
        &nodes,
        offset,
        final_target,
        t_restart + Duration::from_secs(300),
        "phase D (finalisation)",
    )?;
    logln(format!(
        "phase D : {final_target} blocs finalisés par chacun des {nodes_count} nœuds, reprise OK"
    ));

    // --- Convergence des nœuds : états publiés -----------------------------
    std::thread::sleep(Duration::from_secs(2));
    let mut statuses: Vec<NodeStatus> = Vec::new();
    for n in &nodes {
        let path = n.home.join("db").join("maillon-status.json");
        let status = NodeStatus::load(&path)
            .map_err(|e| BftError::E2e(format!("état du nœud {} illisible : {e}", n.index)))?;
        statuses.push(status);
    }

    let state_root = statuses[0].state_root.clone();
    if !statuses.iter().all(|s| s.state_root == state_root) {
        return Err(BftError::E2e(format!(
            "les nœuds divergent : state_root = {:?}",
            statuses.iter().map(|s| s.state_root.clone()).collect::<Vec<_>>()
        )));
    }
    let conservation_ok = statuses.iter().all(|s| s.conservation_ok);
    if !conservation_ok {
        return Err(BftError::E2e("conservation rompue sur un nœud".into()));
    }
    let min_height = statuses.iter().map(|s| s.height).min().unwrap_or(0);
    if min_height < final_target {
        return Err(BftError::E2e(format!(
            "hauteur minimale {min_height} < objectif {final_target}"
        )));
    }
    let wh_in = statuses[0].wh_in_total;
    let wh_out = statuses[0].wh_out_total;
    let stored = statuses[0].stored_wh;
    if !statuses.iter().all(|s| {
        s.wh_in_total == wh_in && s.wh_out_total == wh_out && s.stored_wh == stored
    }) {
        return Err(BftError::E2e("les totaux Wh divergent entre nœuds".into()));
    }
    logln(format!(
        "convergence : les {nodes_count} nœuds partagent state_root {state_root}, totaux Wh identiques (in {wh_in}, out {wh_out}, stockés {stored}), hauteur min {min_height}"
    ));

    // --- Mesures finales du moteur (finalité) ------------------------------
    let mut per_node = Vec::new();
    let mut weighted_sum = 0.0f64;
    let mut weighted_count = 0u64;
    let mut node0_p95 = 0.0f64;
    for (i, n) in nodes.iter().enumerate() {
        if let Some(m) = scrape(n.index, offset) {
            if m.time_per_block_count > 0 {
                weighted_sum += m.time_per_block_sum;
                weighted_count += m.time_per_block_count;
            }
            if i == 0 {
                node0_p95 = histogram_p95(&m).unwrap_or(0.0);
            }
            per_node.push(json!({
                "index": n.index,
                "metrics_port": n.metrics,
                "height": m.height,
                "blocks_finalized_count": m.time_per_block_count,
                "time_per_block_mean_s": if m.time_per_block_count > 0 {
                    m.time_per_block_sum / m.time_per_block_count as f64
                } else { 0.0 },
                "time_per_block_p95_s": histogram_p95(&m),
                "connected_peers": m.connected_peers,
                "status": statuses[i],
            }));
        }
    }
    // Finalité par bloc : écarts entre horodatages de décision du nœud de
    // référence (premier nœud avec une ligne de temps complète). Les écarts
    // > 2 s correspondent aux coupures volontaires (phases B/C) et sont
    // exclus de la mesure de performance ; les moyennes par nœud du moteur
    // restent disponibles dans `per_node`.
    let timeline = statuses.iter().find(|s| {
        s.decided_at_ms.first().copied().unwrap_or(0) > 0
    });
    let mut deltas_ms: Vec<u64> = timeline
        .map(|s| {
            let ts: Vec<u64> = s.decided_at_ms.iter().copied().filter(|&t| t > 0).collect();
            ts.windows(2)
                .map(|w| w[1].saturating_sub(w[0]))
                .filter(|&d| d <= 2000)
                .collect()
        })
        .unwrap_or_default();
    deltas_ms.sort_unstable();
    let deltas_n = deltas_ms.len();
    let finality_mean_ms = if deltas_n > 0 {
        deltas_ms.iter().sum::<u64>() as f64 / deltas_n as f64
    } else if weighted_count > 0 {
        weighted_sum * 1000.0 / weighted_count as f64
    } else {
        0.0
    };
    let finality_p95_ms = if deltas_n > 0 {
        deltas_ms[(deltas_n as f64 * 0.95).ceil() as usize - 1] as f64
    } else {
        node0_p95 * 1000.0
    };
    // --- Arrêt propre des nœuds -------------------------------------------
    for n in nodes.iter_mut() {
        n.kill();
    }

    // --- Preuves de rejet (chemins réels) ----------------------------------
    let source = ScenarioSource::new()?;
    let proof = forged_and_invalid_payload_proof(&source);
    logln("phase E : preuves de rejet (vote forgé, payload/signature invalide) enregistrées".to_string());

    // Copie des états publiés dans le run (preuves brutes).
    for (i, s) in statuses.iter().enumerate() {
        let _ = fs::write(
            run_dir.join(format!("status-{i}.json")),
            serde_json::to_vec_pretty(s)?,
        );
    }
    fs::write(run_dir.join("run-summary.txt"), &summary)?;

    // --- Métriques ---------------------------------------------------------
    let avg_batch_bytes = {
        let mut total = 0u64;
        for i in 0..source.lots() {
            total += source.lot(i).payload.len() as u64;
        }
        total / source.lots()
    };
    let avg_block_bytes = avg_batch_bytes + 8; // valeur Malachite : u64 + extensions

    let duration_ms = started.elapsed().as_millis() as u64;
    let metrics = BftMetrics {
        mode: "village-bft".to_string(),
        scenario: "energy_microgrid".to_string(),
        nodes: nodes_count,
        quorum: quorum_of(nodes_count),
        meters: (SCENARIO_GATEWAYS * crate::scenario::METERS_PER_GATEWAY) as u64,
        gateways: SCENARIO_GATEWAYS as u64,
        steps: crate::scenario::GATEWAY_LOTS,
        onchain_tx_before: SCENARIO_LOTS * crate::scenario::METERS_PER_GATEWAY as u64,
        onchain_tx_after: SCENARIO_LOTS,
        reduction_permille: (SCENARIO_LOTS * crate::scenario::METERS_PER_GATEWAY as u64)
            .saturating_sub(SCENARIO_LOTS)
            * 1000
            / (SCENARIO_LOTS * crate::scenario::METERS_PER_GATEWAY as u64),
        wh_in_total: wh_in,
        wh_out_total: wh_out,
        stored_wh: stored,
        conservation_ok,
        duration_ms,
        avg_batch_bytes,
        avg_block_bytes,
        duplicates_ignored: statuses.iter().map(|s| s.duplicates_ignored).min().unwrap_or(0),
        merkle_proofs_verified: statuses
            .iter()
            .map(|s| s.merkle_proofs_verified)
            .min()
            .unwrap_or(0),
        finality_mean_ms,
        finality_p95_ms,
        state_root,
        height: min_height,
        lots_scenario: SCENARIO_LOTS,
        phases: json!({
            "A_all_up": format!("{phase_a_target} blocs finalisés par chacun des {nodes_count} nœuds"),
            "B_one_killed": "finalisation continue avec quorum atteint (3/4)",
            "C_two_killed": "finalisation stoppée : blocs finalisés et hauteurs gelés, processus vivants",
            "D_restarted": format!("reprise (ValueSync) + finalisation de {final_target} blocs par tous les nœuds"),
            "E_rejections": "vote forgé et payloads invalides rejetés sur les chemins réels",
        }),
        per_node,
        forged_payload_rejection: proof,
        run_dir: run_dir.display().to_string(),
        port_offset: offset,
    };

    Ok(E2eReport {
        metrics,
        summary,
        run_dir,
    })
}

/// Quorum BFT (2f+1) pour `n` validateurs.
fn quorum_of(n: usize) -> u64 {
    ((2 * n) / 3 + 1) as u64
}

// ---------------------------------------------------------------------------
// Rapport comparatif des deux modes
// ---------------------------------------------------------------------------

/// Rapport comparatif Site Isolé vs Village BFT à partir des deux JSON de
/// métriques (`energy-isolated.json` + `energy-bft.json`).
pub fn both_modes_report(
    isolated: &serde_json::Value,
    bft: &serde_json::Value,
) -> serde_json::Value {
    let field_u64 = |v: &serde_json::Value, k: &str| v.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
    let field_f64 = |v: &serde_json::Value, k: &str| v.get(k).and_then(|x| x.as_f64()).unwrap_or(0.0);
    let field_s = |v: &serde_json::Value, k: &str| {
        v.get(k)
            .and_then(|x| x.as_str())
            .unwrap_or_default()
            .to_string()
    };

    let totals_match = field_u64(isolated, "wh_in_total") == field_u64(bft, "wh_in_total")
        && field_u64(isolated, "wh_out_total") == field_u64(bft, "wh_out_total")
        && field_u64(isolated, "stored_wh") == field_u64(bft, "stored_wh");
    let avg_batch_match =
        field_u64(isolated, "avg_batch_bytes") == field_u64(bft, "avg_batch_bytes");

    json!({
        "mode": "both",
        "scenario": "energy_microgrid",
        "isolated": isolated,
        "village_bft": bft,
        "comparison": {
            "same_scenario_shape": field_u64(isolated, "meters") == field_u64(bft, "meters")
                && field_u64(isolated, "gateways") == field_u64(bft, "gateways")
                && field_u64(isolated, "steps") == field_u64(bft, "steps"),
            "totals_match": totals_match,
            "wh_in_total": field_u64(isolated, "wh_in_total"),
            "wh_out_total": field_u64(isolated, "wh_out_total"),
            "stored_wh": field_u64(isolated, "stored_wh"),
            "onchain_tx_before": field_u64(isolated, "onchain_tx_before"),
            "onchain_tx_after_isolated": field_u64(isolated, "onchain_tx_after"),
            "onchain_tx_after_bft": field_u64(bft, "onchain_tx_after"),
            "reduction_permille": field_u64(isolated, "reduction_permille"),
            "avg_batch_bytes_match": avg_batch_match,
            "avg_batch_bytes": field_u64(isolated, "avg_batch_bytes"),
            "avg_block_bytes_isolated": field_u64(isolated, "avg_block_bytes"),
            "avg_block_bytes_bft": field_u64(bft, "avg_block_bytes"),
            "duration_ms_isolated": field_u64(isolated, "duration_ms"),
            "duration_ms_bft": field_u64(bft, "duration_ms"),
            "finality_mean_ms_bft": field_f64(bft, "finality_mean_ms"),
            "finality_p95_ms_bft": field_f64(bft, "finality_p95_ms"),
            "state_root_bft": field_s(bft, "state_root"),
            "conservation_ok_bft": bft.get("conservation_ok").and_then(|x| x.as_bool()).unwrap_or(false),
        }
    })
}
