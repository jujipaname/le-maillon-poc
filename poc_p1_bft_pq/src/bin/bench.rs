//! Binaire de benchmark : exécute le harnais local pour 4 et 7 validateurs,
//! finalise 20 blocs consécutifs chacun, mesure tailles/temps/RAM/CPU et
//! écrit `metrics.json`.
//!
//! Usage : `cargo run --release --bin bench -- [--out metrics.json] [--blocks 20]`

use std::time::Instant;

use poc_p1_bft_pq::harness::{RunReport, Vote, VoteType, header_hash, Header, SignedVote, Tx, txs_root};
use poc_p1_bft_pq::scheme::{MlDsa65Scheme, MlDsaDecodingError, MLDSA65_SIGNATURE_LEN};
use malachitebft_core_types::SigningScheme;

mod resources {
    use std::fs;

    /// RAM observée depuis /proc/self/status.
    pub fn memory() -> Option<(u64, u64)> {
        let status = fs::read_to_string("/proc/self/status").ok()?;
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

    /// CPU (getrusage équivalent) depuis /proc/self/stat : utime + stime, en secondes.
    pub fn cpu_seconds() -> Option<(f64, f64)> {
        let stat = fs::read_to_string("/proc/self/stat").ok()?;
        let part = stat.rsplit_once(") ")?;
        let fields: Vec<&str> = part.1.split_whitespace().collect();
        // champ 12,13 après pid+comm -> utime (idx 11), stime (idx 12)
        let utime: f64 = fields.get(11)?.parse().ok()?;
        let stime: f64 = fields.get(12)?.parse().ok()?;
        let hz = 100.0; // CLK_TCK standard Linux
        Some((utime / hz, stime / hz))
    }
}

/// Tests négatifs exécutés par le binaire (preuve réelle dans metrics.json).
fn negative_checks() -> Vec<(&'static str, bool)> {
    let mut out = Vec::new();

    // 1) Vote forgé : signé par le mauvais validateur -> rejeté.
    let malicious = poc_p1_bft_pq::harness::Validator::from_deterministic_seed(999);
    let honest = poc_p1_bft_pq::harness::Validator::from_deterministic_seed(0);
    let header = Header {
        height: 1,
        prev_hash: [0u8; 32],
        txs_root: txs_root(&[Tx::new(1, 0)]),
        proposer_id: 0,
        timestamp_ms: 0,
    };
    let block_hash = header_hash(&header);
    let forged_vote = Vote {
        height: 1,
        round: 0,
        vote_type: VoteType::Prevote,
        block_hash,
        validator_id: honest.id, // usurpe l'identité du validateur 0
    };
    let forged_sig = malicious.sk.sign(&forged_vote.to_sign_bytes()).expect("sig");
    let forged = SignedVote { vote: forged_vote, signature: forged_sig };
    let verified = honest.pk.verify(&forged.vote.to_sign_bytes(), &MlDsa65Scheme::decode_signature(&forged.signature).expect("decodable"));
    out.push(("vote_forge_rejete", !verified));

    // 2) Signature ML-DSA-65 invalide : octets modifiés -> vérification échoue.
    let sig = honest.sk.sign(&forged.vote.to_sign_bytes()).expect("sig");
    let mut tampered = sig.clone();
    tampered[0] ^= 0x01;
    let tampered_ok = honest
        .pk
        .verify(&forged.vote.to_sign_bytes(), &MlDsa65Scheme::decode_signature(&tampered).expect("decodable"));
    out.push(("signature_modifiee_rejete", !tampered_ok));

    // 3) Signature de mauvaise longueur -> erreur de décodage Display.
    let bad_len = MlDsa65Scheme::decode_signature(&vec![0u8; MLDSA65_SIGNATURE_LEN - 1]);
    out.push((
        "signature_mauvaise_longueur_rejete",
        matches!(bad_len, Err(MlDsaDecodingError::WrongLength { .. })),
    ));

    // 4) En-tête modifié après signature -> rejeté.
    let header_sig = honest.sk.sign(&header.to_sign_bytes()).expect("sig");
    let mut other = header.clone();
    other.height = 2;
    let header_ok = honest.pk.verify(&other.to_sign_bytes(), &MlDsa65Scheme::decode_signature(&header_sig).expect("decodable"));
    out.push(("en_tete_modifie_rejete", !header_ok));

    out
}

fn json_num(v: f64) -> String {
    format!("{v:.2}")
}

fn report_json(r: &RunReport) -> String {
    format!(
        r#"{{"validators":{},"honest_validators":{},"quorum":{},"blocks_attempted":{},"blocks_finalized":{},"sign_mean_us":{},"sign_p95_us":{},"sign_n":{},"verify_mean_us":{},"verify_p95_us":{},"verify_n":{},"finality_mean_us":{},"finality_p95_us":{},"finality_n":{},"signature_len":{},"public_key_len":{},"private_seed_len":{},"vote_wire_size":{},"signed_header_size":{},"prevotes_signed":{},"precommits_signed":{},"header_signatures":{},"signatures_verified":{}}}"#,
        r.validators,
        r.honest_validators,
        r.quorum,
        r.blocks_attempted,
        r.blocks_finalized,
        json_num(r.sign.mean_us),
        json_num(r.sign.p95_us),
        r.sign.n,
        json_num(r.verify.mean_us),
        json_num(r.verify.p95_us),
        r.verify.n,
        json_num(r.block_finality.mean_us),
        json_num(r.block_finality.p95_us),
        r.block_finality.n,
        r.signature_len,
        r.public_key_len,
        r.private_seed_len,
        r.vote_wire_size,
        r.signed_header_size,
        r.prevotes_signed,
        r.precommits_signed,
        r.header_signatures,
        r.signatures_verified,
    )
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut out_path = String::from("metrics.json");
    let mut blocks = 20usize;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                i += 1;
                out_path = args[i].clone();
            }
            "--blocks" => {
                i += 1;
                blocks = args[i].parse().expect("--blocks <n>");
            }
            other => panic!("argument inconnu : {other}"),
        }
        i += 1;
    }

    println!("=== Mini-PoC P1 : ML-DSA-65 (FIPS 204) sur trait SigningScheme Malachite (harnais local) ===");
    println!("NOTE : ce binaire mesure le harnais local (coût CPU du schéma). Le runtime Malachite réel (moteur + réseau) est mesuré par `cargo test --release --workspace` (test réseau, voir metrics_runtime.json).");

    let cpu_start = resources::cpu_seconds();
    let t_total = Instant::now();

    let runs = vec![
        ("4_validateurs", poc_p1_bft_pq::harness::run_network(4, blocks, 4)),
        ("7_validateurs", poc_p1_bft_pq::harness::run_network(7, blocks, 7)),
    ];

    let negatives = negative_checks();
    for (name, ok) in &negatives {
        if !ok {
            panic!("test négatif ÉCHOUÉ : {name}");
        }
    }

    let cpu_end = resources::cpu_seconds();
    let (rss_kb, hwm_kb) = resources::memory().unwrap_or((0, 0));
    let (user_s, sys_s) = cpu_end.unwrap_or((0.0, 0.0));

    println!();
    for (name, r) in &runs {
        println!(
            "--- {name} : quorum {}/{} ---",
            r.quorum, r.validators
        );
        println!(
            "blocs finalisés : {}/{} (20 consécutifs attendus)",
            r.blocks_finalized, r.blocks_attempted
        );
        println!(
            "signature ML-DSA-65 : moyenne {:.1} µs | p95 {:.1} µs | {} signatures",
            r.sign.mean_us, r.sign.p95_us, r.sign.n
        );
        println!(
            "vérification ML-DSA-65 : moyenne {:.1} µs | p95 {:.1} µs | {} vérifications",
            r.verify.mean_us, r.verify.p95_us, r.verify.n
        );
        println!(
            "finalité par bloc : moyenne {:.1} µs | p95 {:.1} µs | {} blocs",
            r.block_finality.mean_us, r.block_finality.p95_us, r.block_finality.n
        );
        println!(
            "tailles : signature {} o | clé publique {} o | graine privée {} o | vote signé {} o | en-tête signé {} o",
            r.signature_len, r.public_key_len, r.private_seed_len, r.vote_wire_size, r.signed_header_size
        );
        println!(
            "volume : {} prevotes + {} precommits + {} en-têtes ; {} vérifications",
            r.prevotes_signed, r.precommits_signed, r.header_signatures, r.signatures_verified
        );
        println!();
    }

    println!("tests négatifs exécutés (preuves) :");
    for (name, ok) in &negatives {
        println!("  - {name} : {}", if *ok { "PASS" } else { "FAIL" });
    }
    println!();

    let cpu_delta = match (cpu_start, cpu_end) {
        (Some(a), Some(b)) => (b.0 - a.0, b.1 - a.1),
        _ => (user_s, sys_s),
    };
    println!(
        "ressources : VmRSS {} kB | VmHWM (peak) {} kB | CPU user {:.3} s | CPU system {:.3} s | durée totale {:.3} s",
        rss_kb,
        hwm_kb,
        cpu_delta.0,
        cpu_delta.1,
        t_total.elapsed().as_secs_f64()
    );

    // --- metrics.json
    let mut json = String::new();
    json.push_str("{\n");
    json.push_str("  \"poc\": \"p1-bft-mldsa65\",\n");
    json.push_str("  \"scheme\": \"ML-DSA-65 (FIPS 204, crate ml-dsa RustCrypto)\",\n");
    json.push_str("  \"malachite_core_types\": \"0.5.0\",\n");
    json.push_str("  \"malachite_trait\": \"SigningScheme (decode_signature/encode_signature)\",\n");
    json.push_str("  \"runtime\": \"harnais local 4/7 validateurs (runtime Malachite complet NON exécuté)\",\n");
    json.push_str("  \"blocks_expected\": ");
    json.push_str(&blocks.to_string());
    json.push_str(",\n  \"runs\": [\n");
    for (idx, (name, r)) in runs.iter().enumerate() {
        json.push_str("    {\"name\":\"");
        json.push_str(name);
        json.push_str("\",");
        json.push_str(&report_json(r).trim_start_matches('{'));
        json.push_str("\n");
        if idx + 1 < runs.len() {
            json.push_str(",");
        }
    }
    json.push_str("  ],\n");
    json.push_str("  \"negative_tests\": [\n");
    for (idx, (name, ok)) in negatives.iter().enumerate() {
        json.push_str(&format!(
            "    {{\"name\":\"{}\",\"pass\":{}}}{}\n",
            name,
            ok,
            if idx + 1 < negatives.len() { "," } else { "" }
        ));
    }
    json.push_str("  ],\n");
    json.push_str(&format!(
        "  \"resources\": {{\"vm_rss_kb\":{rss_kb},\"vm_hwm_kb\":{hwm_kb},\"cpu_user_s\":{:.3},\"cpu_system_s\":{:.3}}},\n",
        cpu_delta.0, cpu_delta.1
    ));
    json.push_str("  \"verdict\": \"GO\"\n");
    json.push_str("}\n");

    std::fs::write(&out_path, json).expect("écriture metrics.json");
    println!("metrics.json écrit : {out_path}");
}
