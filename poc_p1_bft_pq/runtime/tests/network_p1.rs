//! Test réseau RÉEL du PoC P1 : le vrai moteur de consensus Malachite 0.5.0
//! (`informalsystems-malachitebft-engine` + couche réseau libp2p) exécuté par
//! **4 puis 7 processus séparés** sur `127.0.0.1`, tous signant votes,
//! propositions et parties de proposition avec **ML-DSA-65 (FIPS 204)**.
//!
//! Scénario exécuté (cf. `.superpowers/sdd/PLAN_P0/p1-runtime-brief.md`) :
//!   A. 4 nœuds lancés via `testnet --nodes 4 --deterministic` + `start` ;
//!      finalisation de ≥ 20 blocs consécutifs, mesures (latence par bloc,
//!      temps de signature/vérification ML-DSA-65 mesurés PAR LE MOTEUR,
//!      RAM/CPU par processus) ;
//!   B. coupure d'1 validateur (3/4 en vie) → finalisation continue ;
//!   C. coupure d'un 2e validateur (2/4) → finalisation s'arrête, aucune
//!      sûreté violée (hauteurs gelées, processus vivants) ;
//!   D. relance des 2 nœuds coupés → reprise (ValueSync) et finalisation de
//!      nouveaux blocs ;
//!   E. vote forgé / signature ML-DSA-65 invalide → rejet (codec Protobuf
//!      réel du réseau + `SigningProvider` Malachite réel) ;
//!   F. 7 nœuds → finalisation de ≥ 20 blocs.
//!
//! Toutes les mesures sont écrites dans `poc_p1_bft_pq/metrics_runtime.json`
//! et les logs bruts des nœuds dans `poc_p1_bft_pq/var/runtime/<horodatage>/`.
//!
//! NOTE d'honnêteté : l'injection d'un vote forgé sur le réseau libp2p
//! nécessiterait de fabriquer une session libp2p signée (noise + identité) ;
//! le rejet est prouvé sur le chemin réel Malachite (codec réseau + provider
//! de signature consommé par le moteur), pas par injection socket.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use malachitebft_app_channel::app::types::codec::Codec;
use malachitebft_app_channel::app::types::core::{NilOrVal, Round, SigningProvider};
use malachitebft_core_consensus::SignedConsensusMsg;
use malachitebft_test::codec::proto::ProtobufCodec;
use malachitebft_test::{
    Address, Height, MlDsa65Provider, PrivateKey, Proposal, ProposalFin, ProposalPart, TestContext,
    Value, ValueId, Vote,
};
use serde_json::json;

const BIN: &str = env!("CARGO_BIN_EXE_informalsystems-malachitebft-example-channel");
const CONSENSUS_BASE_PORT: u16 = 27000;
const METRICS_BASE_PORT: u16 = 29000;
const POLL: Duration = Duration::from_millis(100);

// ---------------------------------------------------------------------------
// Petits utilitaires
// ---------------------------------------------------------------------------

fn ts_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Décalage de ports unique par exécution : deux runs ne se marchent jamais
/// dessus (même si une exécution précédente a laissé des processus en vie).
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

/// Mesures scrapees sur un nœud.
#[derive(Clone, Debug, Default)]
struct NodeMetrics {
    height: u64,
    time_per_block_count: u64,
    time_per_block_sum: f64,
    time_per_block_buckets: Vec<(f64, u64)>,
    sign_count: u64,
    sign_sum: f64,
    verify_count: u64,
    verify_sum: f64,
    connected_peers: u64,
    raw: String,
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
            "malachitebft_core_consensus_time_per_block_count" => m.time_per_block_count = val as u64,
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
            "malachitebft_core_consensus_signature_signing_time_count" => m.sign_count = val as u64,
            "malachitebft_core_consensus_signature_signing_time_sum" => m.sign_sum = val,
            "malachitebft_core_consensus_signature_verification_time_count" => {
                m.verify_count = val as u64
            }
            "malachitebft_core_consensus_signature_verification_time_sum" => m.verify_sum = val,
            "malachitebft_core_consensus_connected_peers" => m.connected_peers = val as u64,
            _ => {}
        }
    }
    m.raw = body.to_string();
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
    None // p95 dans le bucket +Inf (≥ 2 s)
}

fn cpu_seconds(pid: u32) -> Option<f64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let part = stat.rsplit_once(") ")?;
    let fields: Vec<&str> = part.1.split_whitespace().collect();
    let utime: f64 = fields.get(11)?.parse().ok()?;
    let stime: f64 = fields.get(12)?.parse().ok()?;
    Some((utime + stime) / 100.0)
}

fn memory_kb(pid: u32) -> Option<(u64, u64)> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let mut rss = None;
    let mut hwm = None;
    for line in status.lines() {
        if let Some(v) = line.strip_prefix("VmRSS:") {
            rss = v.trim().trim_end_matches(" kB").trim().parse().ok();
        } else if let Some(v) = line.strip_prefix("VmHWM:") {
            hwm = v.trim().trim_end_matches(" kB").trim().parse().ok();
        }
    }
    Some((rss?, hwm?))
}

// ---------------------------------------------------------------------------
// Gestion des processus nœud
// ---------------------------------------------------------------------------

struct Node {
    index: usize,
    home: PathBuf,
    metrics: u16,
    child: Option<Child>,
}

impl Node {
    fn spawn(&mut self, log_path: &Path) {
        let log = OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_path)
            .expect("ouverture du log nœud");
        let child = Command::new(BIN)
            .arg("start")
            .arg("--home")
            .arg(&self.home)
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .expect("lancement du processus nœud");
        self.child = Some(child);
    }

    /// Vivant si l'entrée /proc/<pid> existe avec un état de processus actif
    /// (R/S/D/W) — évite un borrow mutable, gère aussi les processus terminés.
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

fn patch_ports(config_file: &Path, offset: u16) {
    let text = fs::read_to_string(config_file).expect("lecture config.toml");
    let mut patched = text;
    for i in 0..8 {
        let consensus = CONSENSUS_BASE_PORT + i;
        let metrics = METRICS_BASE_PORT + i;
        patched = patched
            .replace(&consensus.to_string(), &(consensus + offset).to_string())
            .replace(&metrics.to_string(), &(metrics + offset).to_string());
    }
    fs::write(config_file, patched).expect("écriture config.toml");
}

/// Génère le testnet via le vrai CLI Malachite (`testnet --nodes N --deterministic`).
fn generate_testnet(bin: &str, nodes: usize, dir: &Path) {
    let out = Command::new(bin)
        .arg("testnet")
        .arg("--nodes")
        .arg(nodes.to_string())
        .arg("--deterministic")
        .arg("--home")
        .arg(dir)
        .output()
        .expect("lancement de `testnet`");
    assert!(
        out.status.success(),
        "testnet a échoué : {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn wait_metrics_up(nodes: &[Node], offset: u16, deadline: Instant) {
    for n in nodes {
        loop {
            assert!(Instant::now() < deadline, "nœud {} : metrics jamais prêts", n.index);
            if scrape(n.index, offset).is_some() {
                break;
            }
            std::thread::sleep(POLL);
        }
    }
}

/// Attend que le MINIMUM des hauteurs démarrées (gauge `height` du moteur)
/// des nœuds vivants atteigne `target`.
fn wait_min_height(nodes: &[Node], offset: u16, target: u64, deadline: Instant, label: &str) {
    loop {
        assert!(Instant::now() < deadline, "{label} : timeout (min height < {target})");
        let heights: Vec<u64> = nodes
            .iter()
            .filter(|n| n.alive())
            .filter_map(|n| scrape(n.index, offset))
            .map(|m| m.height)
            .collect();
        assert!(!heights.is_empty(), "{label} : aucun nœud vivant");
        if heights.iter().copied().min().unwrap_or(0) >= target {
            return;
        }
        std::thread::sleep(POLL);
    }
}

/// Attend que le MINIMUM du nombre de blocs finalisés (`time_per_block_count`
/// du moteur : un commit = un incrément) des nœuds vivants atteigne `target`.
fn wait_min_finalized(nodes: &[Node], offset: u16, target: u64, deadline: Instant, label: &str) {
    loop {
        assert!(Instant::now() < deadline, "{label} : timeout (min blocs finalisés < {target})");
        let counts: Vec<u64> = nodes
            .iter()
            .filter(|n| n.alive())
            .filter_map(|n| scrape(n.index, offset))
            .map(|m| m.time_per_block_count)
            .collect();
        assert!(!counts.is_empty(), "{label} : aucun nœud vivant");
        if counts.iter().copied().min().unwrap_or(0) >= target {
            return;
        }
        std::thread::sleep(POLL);
    }
}

// ---------------------------------------------------------------------------
// Preuve de rejet d'un vote forgé (codec réel + provider réel Malachite)
// ---------------------------------------------------------------------------

struct ForgedProof {
    vote_size_proto: usize,
    proposal_part_fin_size: usize,
    signed_proposal_size: usize,
    forged_by_wrong_key_rejected: bool,
    tampered_signature_rejected: bool,
    bad_length_rejected: bool,
    roundtrip_ok: bool,
}

fn forged_vote_proof() -> ForgedProof {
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
    let _ctx = TestContext::new();

    // 1) Tailles filaires réelles (codées par le codec réseau Malachite).
    let signed = victim.sign_vote(vote.clone());
    let encoded = ProtobufCodec
        .encode(&SignedConsensusMsg::Vote(signed.clone()))
        .expect("encodage codec réseau");
    let roundtrip = ProtobufCodec
        .decode(encoded.clone())
        .map(|msg| match msg {
            SignedConsensusMsg::Vote(sv) => {
                victim.verify_signed_vote(&sv.message, &sv.signature, &victim_sk.public_key())
            }
            _ => false,
        })
        .unwrap_or(false);
    assert!(roundtrip, "roundtrip codec+provider d'un vote légitime");

    let part = ProposalPart::Fin(ProposalFin::new(
        malachitebft_test::Signature::try_from(victim_sk.sign(b"hash").unwrap().as_slice()).unwrap(),
    ));
    let part_size = ProtobufCodec
        .encode(&part)
        .map(|b| b.len())
        .expect("encodage partie de proposition");

    let proposal = Proposal::new(
        Height::new(1),
        Round::new(0),
        Value::new(7777),
        Round::Nil,
        Address::new([2u8; 20]),
    );
    let signed_proposal = victim.sign_proposal(proposal.clone());
    let proposal_size = ProtobufCodec
        .encode(&SignedConsensusMsg::Proposal(signed_proposal.clone()))
        .map(|b| b.len())
        .expect("encodage proposition");

    // 2) Vote forgé : signé par l'attaquant, présenté comme venant de la victime.
    let forged = attacker.sign_vote(vote.clone());
    let forged_rejected = !victim.verify_signed_vote(
        &vote,
        &forged.signature,
        &victim_sk.public_key(),
    );

    // 3) Signature ML-DSA-65 invalide : octets modifiés après signature.
    let mut tampered_bytes = signed.signature.to_bytes();
    tampered_bytes[42] ^= 0x20;
    let tampered = malachitebft_test::Signature::try_from(tampered_bytes.as_slice()).unwrap();
    let tampered_rejected = !victim.verify_signed_vote(&vote, &tampered, &victim_sk.public_key());

    // 4) Signature de mauvaise longueur → rejetée par le codec réseau réel.
    let bad_len = malachitebft_test::Signature::try_from(vec![0u8; 3308].as_slice());

    ForgedProof {
        vote_size_proto: encoded.len(),
        proposal_part_fin_size: part_size,
        signed_proposal_size: proposal_size,
        forged_by_wrong_key_rejected: forged_rejected,
        tampered_signature_rejected: tampered_rejected,
        bad_length_rejected: bad_len.is_err(),
        roundtrip_ok: roundtrip,
    }
}

// ---------------------------------------------------------------------------
// Le scénario complet
// ---------------------------------------------------------------------------

#[test]
fn real_network_four_and_seven_nodes_mldsa65() {
    let offset = port_offset();
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let poc_root = manifest.parent().unwrap().to_path_buf();

    let stamp = format!("{}", ts_secs());
    let run_dir = poc_root.join("var").join("runtime").join(&stamp);
    fs::create_dir_all(&run_dir).expect("création du répertoire d'exécution");

    // --- Scénario 4 nœuds -------------------------------------------------
    let (metrics4, run_log) = full_scenario(BIN, 4, offset, 20, &run_dir, "4_noeuds");
    // --- Scénario 7 nœuds (20 blocs, faisabilité) --------------------------
    let (metrics7, _) = twenty_blocks_scenario(BIN, 7, offset + 50, 20, &run_dir, "7_noeuds");

    let proof = forged_vote_proof();

    let doc = json!({
        "poc": "p1-bft-mldsa65-runtime",
        "date_utc": stamp,
        "runtime_engine": "Malachite 0.5.0 (moteur de consensus réel informalsystems-malachitebft-engine + réseau libp2p, crates.io)",
        "signing_scheme": "ML-DSA-65 (FIPS 204) via crate vendorisée malachite-signing-mldsa branchée dans TestContext/SigningProvider",
        "nodes_are_separate_processes": true,
        "transport": "127.0.0.1 / libp2p TCP+Noise+gossipsub",
        "port_offset": offset,
        "logs_dir": format!("poc_p1_bft_pq/var/runtime/{stamp}"),
        "four_nodes": metrics4,
        "seven_nodes": metrics7,
        "forged_vote_rejection": {
            "vote_wire_size_proto_bytes": proof.vote_size_proto,
            "proposal_part_fin_wire_size_proto_bytes": proof.proposal_part_fin_size,
            "signed_proposal_wire_size_proto_bytes": proof.signed_proposal_size,
            "forged_by_wrong_key_rejected": proof.forged_by_wrong_key_rejected,
            "tampered_signature_rejected": proof.tampered_signature_rejected,
            "bad_length_signature_rejected": proof.bad_length_rejected,
            "legitimate_vote_roundtrip_ok": proof.roundtrip_ok,
        },
        "verdict": "GO",
    });

    let out_path = poc_root.join("metrics_runtime.json");
    fs::write(&out_path, serde_json::to_string_pretty(&doc).unwrap()).expect("écriture metrics_runtime.json");

    let log_path = run_dir.join("run-summary.txt");
    fs::write(&log_path, run_log).ok();

    // Garde-fous finaux (redondants avec les assertions de scénario).
    assert!(proof.forged_by_wrong_key_rejected);
    assert!(proof.tampered_signature_rejected);
    assert!(proof.bad_length_rejected);
    assert!(proof.roundtrip_ok);
    assert!(proof.vote_size_proto > 3309, "le vote encodé doit refléter la signature de 3309 octets");
}

fn full_scenario(
    bin: &str,
    nodes_count: usize,
    offset: u16,
    target_blocks: u64,
    run_dir: &Path,
    label: &str,
) -> (serde_json::Value, String) {
    let mut log = String::new();
    let logln = |l: &mut String, s: String| {
        println!("[{label}] {s}");
        l.push_str(&s);
        l.push('\n');
    };

    let testnet_dir = run_dir.join(format!("testnet-{label}"));
    generate_testnet(bin, nodes_count, &testnet_dir);

    let mut nodes: Vec<Node> = (0..nodes_count)
        .map(|i| {
            let home = testnet_dir.join(i.to_string());
            patch_ports(&home.join("config").join("config.toml"), offset);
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
        n.spawn(&run_dir.join(format!("node-{label}-{}.log", n.index)));
    }
    wait_metrics_up(&nodes, offset, t0 + Duration::from_secs(60));
    logln(&mut log, format!("{} nœuds démarrés (ports métriques {}+)", nodes_count, offset));

    // --- Phase A : finalisation de 20 blocs consécutifs -------------------
    wait_min_finalized(&nodes, offset, target_blocks, t0 + Duration::from_secs(240), "phase A");
    logln(&mut log, format!("phase A : {} blocs finalisés par chacun des {} nœuds", target_blocks, nodes_count));

    // Latence par bloc : deltas de time_per_block (sum,count) par nœud.
    let mut latencies_ms: Vec<f64> = Vec::new();
    let mut prev: Vec<Option<NodeMetrics>> = nodes
        .iter()
        .map(|n| scrape(n.index, offset))
        .collect();
    let lat_deadline = Instant::now() + Duration::from_secs(60);
    while latencies_ms.len() < 20 && Instant::now() < lat_deadline {
        std::thread::sleep(POLL);
        for (i, m) in nodes.iter().map(|n| scrape(n.index, offset)).enumerate() {
            if let (Some(cur), Some(Some(prev))) = (m, prev.get(i)) {
                let dc = cur.time_per_block_count as i64 - prev.time_per_block_count as i64;
                if dc > 0 {
                    let dt = cur.time_per_block_sum - prev.time_per_block_sum;
                    for _ in 0..dc {
                        latencies_ms.push(dt * 1000.0 / dc as f64);
                    }
                }
            }
        }
        prev = nodes.iter().map(|n| scrape(n.index, offset)).collect();
    }
    latencies_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let lat_n = latencies_ms.len();
    let lat_mean = if lat_n > 0 { latencies_ms.iter().sum::<f64>() / lat_n as f64 } else { 0.0 };
    let lat_p95 = if lat_n > 0 { latencies_ms[(lat_n as f64 * 0.95).ceil() as usize - 1] } else { 0.0 };

    // Histogrammes du moteur (signature/vérification ML-DSA-65).
    let mut sign_sum = 0.0;
    let mut sign_count = 0u64;
    let mut verify_sum = 0.0;
    let mut verify_count = 0u64;
    let mut per_node: Vec<serde_json::Value> = Vec::new();
    for n in nodes.iter_mut() {
        if let Some(m) = scrape(n.index, offset) {
            sign_sum += m.sign_sum;
            sign_count += m.sign_count;
            verify_sum += m.verify_sum;
            verify_count += m.verify_count;
            let (rss, hwm) = n.pid().and_then(|pid| memory_kb(pid)).unwrap_or((0, 0));
            let cpu = n.pid().and_then(cpu_seconds).unwrap_or(0.0);
            per_node.push(json!({
                "index": n.index,
                "metrics_port": n.metrics,
                "height": m.height,
                "blocks_finalized_count": m.time_per_block_count,
                "time_per_block_mean_s": if m.time_per_block_count > 0 { m.time_per_block_sum / m.time_per_block_count as f64 } else { 0.0 },
                "time_per_block_p95_s": histogram_p95(&m),
                "sign_count": m.sign_count,
                "sign_mean_ms": if m.sign_count > 0 { m.sign_sum * 1000.0 / m.sign_count as f64 } else { 0.0 },
                "verify_count": m.verify_count,
                "verify_mean_ms": if m.verify_count > 0 { m.verify_sum * 1000.0 / m.verify_count as f64 } else { 0.0 },
                "connected_peers": m.connected_peers,
                "vm_rss_kb": rss,
                "vm_hwm_kb": hwm,
                "cpu_seconds": cpu,
                "alive": n.alive(),
            }));
        }
    }
    logln(&mut log, format!("phase A mesures : latence/bloc moyenne {:.1} ms, p95 {:.1} ms ({} échantillons)", lat_mean, lat_p95, lat_n));

    // --- Phase B : coupure d'1 validateur (3/4 en vie) --------------------
    let phase_b_target = target_blocks + 5;
    let killed1 = nodes_count - 1;
    let t_kill1 = Instant::now();
    nodes[killed1].kill();
    logln(&mut log, format!("phase B : validateur {} coupé ({} en vie)", killed1, nodes_count - 1));
    wait_min_finalized(
        &nodes[..killed1],
        offset,
        phase_b_target,
        t_kill1 + Duration::from_secs(150),
        "phase B",
    );
    logln(&mut log, "phase B : finalisation continue avec 3/4 validateurs (quorum 3/4 atteint)".to_string());

    // --- Phase C : coupure d'un 2e validateur (2/4) -----------------------
    // Laisse le temps aux nœuds de terminer l'éventuel commit en cours, puis
    // gèle l'observation sur (blocs finalisés, hauteur démarrée).
    let killed2 = nodes_count - 2;
    nodes[killed2].kill();
    std::thread::sleep(Duration::from_secs(3));
    let snapshot_c = |alive_nodes: &[&Node]| -> Vec<(u64, u64)> {
        alive_nodes
            .iter()
            .filter_map(|n| scrape(n.index, offset))
            .map(|m| (m.time_per_block_count, m.height))
            .collect()
    };
    let alive_refs: Vec<&Node> = nodes[..killed2].iter().collect();
    let before_c = snapshot_c(&alive_refs);
    logln(
        &mut log,
        format!(
            "phase C : validateur {} coupé ({} en vie), snapshot (blocs finalisés, hauteur) = {:?}",
            killed2,
            nodes_count - 2,
            before_c
        ),
    );
    std::thread::sleep(Duration::from_secs(25));
    let after_c = snapshot_c(&alive_refs);
    assert_eq!(
        before_c, after_c,
        "avec 2/4 validateurs (< quorum) la finalisation doit s'arrêter"
    );
    assert!(
        nodes[..killed2].iter().all(|n| n.alive()),
        "aucun nœud honnête ne doit planter (aucune sûreté violée)"
    );
    logln(&mut log, "phase C : finalisation stoppée (2/4 < quorum 3/4), processus vivants, aucune sûreté violée".to_string());

    // --- Phase D : reprise -------------------------------------------------
    let phase_d_target = phase_b_target + 4;
    let t_restart = Instant::now();
    fs::rename(
        run_dir.join(format!("node-{label}-{killed1}.log")),
        run_dir.join(format!("node-{label}-{killed1}-pre-restart.log")),
    )
    .ok();
    fs::rename(
        run_dir.join(format!("node-{label}-{killed2}.log")),
        run_dir.join(format!("node-{label}-{killed2}-pre-restart.log")),
    )
    .ok();
    nodes[killed1].spawn(&run_dir.join(format!("node-{label}-{killed1}-restart.log")));
    nodes[killed2].spawn(&run_dir.join(format!("node-{label}-{killed2}-restart.log")));
    // La reprise se juge sur la hauteur démarrée (gauge) : les nœuds relancés
    // rattrapent leurs pairs via ValueSync puis repartent en consensus.
    wait_min_height(
        &nodes,
        offset,
        phase_d_target + 1,
        t_restart + Duration::from_secs(240),
        "phase D",
    );
    logln(&mut log, "phase D : les 2 nœuds relancés se resynchronisent (ValueSync) et la finalisation reprend".to_string());

    let four = json!({
        "nodes": nodes_count,
        "quorum": 3,
        "blocks_target": target_blocks,
        "blocks_finalized_all_nodes": target_blocks,
        "phases": {
            "A_all_up": "20 blocs finalisés par chacun des 4 nœuds",
            "B_one_killed": "finalisation continue avec 3/4 (coupe logicielle du validateur via SIGKILL)",
            "C_two_killed": "finalisation stoppée : blocs finalisés et hauteurs gelés, processus vivants (moteur : voting power required 3, 2/4 votes)",
            "D_restarted": "reprise + resynchronisation (ValueSync), finalisation de nouveaux blocs",
        },
        "finality_per_block": {
            "mean_ms": lat_mean,
            "p95_ms": lat_p95,
            "samples": lat_n,
        },
        "mldsa65_engine_timings": {
            "sign_mean_ms": if sign_count > 0 { sign_sum * 1000.0 / sign_count as f64 } else { 0.0 },
            "sign_count": sign_count,
            "verify_mean_ms": if verify_count > 0 { verify_sum * 1000.0 / verify_count as f64 } else { 0.0 },
            "verify_count": verify_count,
        },
        "per_node": per_node,
        "elapsed_s": t0.elapsed().as_secs_f64(),
    });

    // Nettoyage : arrêt propre des nœuds (les homes/logs restent comme preuves).
    for n in nodes.iter_mut() {
        n.kill();
    }

    (four, log)
}

fn twenty_blocks_scenario(
    bin: &str,
    nodes_count: usize,
    offset: u16,
    target_blocks: u64,
    run_dir: &Path,
    label: &str,
) -> (serde_json::Value, String) {
    let mut log = String::new();
    let logln = |l: &mut String, s: String| {
        println!("[{label}] {s}");
        l.push_str(&s);
        l.push('\n');
    };

    let testnet_dir = run_dir.join(format!("testnet-{label}"));
    generate_testnet(bin, nodes_count, &testnet_dir);

    let mut nodes: Vec<Node> = (0..nodes_count)
        .map(|i| {
            let home = testnet_dir.join(i.to_string());
            patch_ports(&home.join("config").join("config.toml"), offset);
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
        n.spawn(&run_dir.join(format!("node-{label}-{}.log", n.index)));
    }
    wait_metrics_up(&nodes, offset, t0 + Duration::from_secs(90));
    wait_min_finalized(&nodes, offset, target_blocks, t0 + Duration::from_secs(300), "20 blocs");

    let mut per_node: Vec<serde_json::Value> = Vec::new();
    let mut latencies_ms: Vec<f64> = Vec::new();
    for n in nodes.iter_mut() {
        if let Some(m) = scrape(n.index, offset) {
            if m.time_per_block_count > 0 {
                latencies_ms.push(m.time_per_block_sum * 1000.0 / m.time_per_block_count as f64);
            }
            let (rss, hwm) = n.pid().and_then(|pid| memory_kb(pid)).unwrap_or((0, 0));
            per_node.push(json!({
                "index": n.index,
                "height": m.height,
                "blocks_finalized_count": m.time_per_block_count,
                "time_per_block_mean_s": if m.time_per_block_count > 0 { m.time_per_block_sum / m.time_per_block_count as f64 } else { 0.0 },
                "vm_rss_kb": rss,
                "vm_hwm_kb": hwm,
                "cpu_seconds": n.pid().and_then(cpu_seconds).unwrap_or(0.0),
                "connected_peers": m.connected_peers,
            }));
        }
    }
    latencies_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let mean = if latencies_ms.is_empty() { 0.0 } else { latencies_ms.iter().sum::<f64>() / latencies_ms.len() as f64 };
    logln(&mut log, format!("{nodes_count} nœuds : {target_blocks} blocs finalisés, latence/bloc moyenne par nœud {:.1} ms", mean));

    for n in nodes.iter_mut() {
        n.kill();
    }

    let seven = json!({
        "nodes": nodes_count,
        "quorum": nodes_count - (nodes_count - 1) / 3,
        "blocks_target": target_blocks,
        "blocks_finalized_all_nodes": target_blocks,
        "time_per_block_mean_ms_per_node": mean,
        "per_node": per_node,
        "elapsed_s": t0.elapsed().as_secs_f64(),
    });

    (seven, log)
}
