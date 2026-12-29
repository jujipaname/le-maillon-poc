//! Tests TDD maillon-isolated — mode Site Isolé : E2E `energy_microgrid`
//! (12 compteurs, 2 passerelles, 24 pas, coupure de 2 pas, resynchronisation
//! avec réémission), reprise à froid vérifiée, preuve d'inclusion vérifiée et
//! falsifiée rejetée, métriques JSON validées.

use maillon_crypto::{MerkleProof, PublicKey, SecretKey};
use maillon_energy::{verify_batch_inclusion, EnergyBatch, MeterReading};
use maillon_isolated::{
    run_energy_microgrid, verify_state, GATEWAY_SEEDS, IsolatedMetrics, ScenarioConfig,
    VerifyReport, OUTAGE_STEPS,
};
use std::collections::BTreeMap;

fn tmpdir(name: &str) -> std::path::PathBuf {
    let dir =
        std::env::temp_dir().join(format!("maillon-isolated-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn trusted_keys() -> BTreeMap<maillon_crypto::Hash32, PublicKey> {
    let mut keys = BTreeMap::new();
    for seed in GATEWAY_SEEDS {
        let pk = SecretKey::from_seed(&[seed; 32]).expect("seed").public_key();
        keys.insert(pk.id(), pk);
    }
    keys
}

#[test]
fn e2e_energy_microgrid_isolated() {
    let dir = tmpdir("e2e");
    let report = run_energy_microgrid(&dir, ScenarioConfig::default()).expect("scénario");
    let m = &report.metrics;

    // Forme du scénario.
    assert_eq!(m.meters, 12);
    assert_eq!(m.gateways, 2);
    assert_eq!(m.steps, 24);
    assert_eq!(m.mode, "isolated");
    assert_eq!(m.scenario, "energy_microgrid");

    // Réduction on-chain : 288 relevés -> 48 lots = 83,3 % (>= 80 %).
    assert_eq!(m.onchain_tx_before, 288);
    assert_eq!(m.onchain_tx_after, 48);
    assert_eq!(m.reduction_permille, 833);
    assert!(m.reduction_permille >= 800);

    // Conservation stricte.
    assert!(m.conservation_ok, "wh_in_total == wh_out_total + stored_wh");
    assert_eq!(
        m.wh_in_total,
        m.wh_out_total + m.stored_wh,
        "conservation exacte sur les métriques"
    );
    assert!(m.wh_in_total > 0 && m.wh_out_total > 0 && m.stored_wh > 0);

    // Coupure + resynchronisation : tous les relevés finissent on-chain et
    // les 48 lots (2 passerelles × 24 pas) sont scellés.
    assert_eq!(m.blocks, 48);
    assert_eq!(m.height, 48);
    assert!(m.duplicates_ignored > 0, "paquet réémis ignoré sans double crédit");
    assert!(m.merkle_proofs_verified > 0);
    assert!(m.avg_batch_bytes > 0);
    assert!(m.avg_block_bytes > 0);
    assert!(m.duration_ms < u64::MAX);

    // Preuves d'inclusion retournées par le scénario : valides.
    assert!(!report.proof_samples.is_empty());
    for sample in &report.proof_samples {
        assert!(verify_batch_inclusion(&sample.batch, &sample.reading, &sample.proof));
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn e2e_scenario_is_deterministic() {
    let dir1 = tmpdir("det1");
    let dir2 = tmpdir("det2");
    let r1 = run_energy_microgrid(&dir1, ScenarioConfig::default()).expect("run 1");
    let r2 = run_energy_microgrid(&dir2, ScenarioConfig::default()).expect("run 2");
    assert_eq!(r1.final_state_root, r2.final_state_root, "racines identiques");
    assert_eq!(r1.metrics.wh_in_total, r2.metrics.wh_in_total);
    assert_eq!(r1.metrics.wh_out_total, r2.metrics.wh_out_total);
    assert_eq!(r1.metrics.stored_wh, r2.metrics.stored_wh);
    assert_eq!(r1.metrics.avg_batch_bytes, r2.metrics.avg_batch_bytes);
    let _ = std::fs::remove_dir_all(&dir1);
    let _ = std::fs::remove_dir_all(&dir2);
}

#[test]
fn cold_restart_verifies_registry() {
    let dir = tmpdir("cold");
    let report = run_energy_microgrid(&dir, ScenarioConfig::default()).expect("run");

    // Reprise à froid : rejeu complet + vérification de chaque hash/signature.
    let keys = trusted_keys();
    let verified = verify_state(&dir, &keys).expect("reprise à froid");
    assert_eq!(verified.height, report.metrics.height);
    assert_eq!(verified.state_root, report.final_state_root);
    assert_eq!(verified.records, 48);
    assert!(verified.conservation_ok);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn outage_is_recovered_by_resync() {
    // Sans resynchronisation, les relevés des pas de coupure manqueraient :
    // on vérifie que les totaux correspondent au scénario complet (tous les
    // relevés des 24 pas sont comptabilisés malgré la coupure).
    let dir = tmpdir("outage");
    let report = run_energy_microgrid(&dir, ScenarioConfig::default()).expect("run");
    let m = &report.metrics;

    // 12 compteurs × 24 pas, dont 2 pas de coupure resynchronisés.
    assert_eq!(m.onchain_tx_before, 12 * 24);
    // Coupure sur OUTAGE_GATEWAY pendant OUTAGE_STEPS : la passerelle
    // concernée n'a pas scellé ses lots pendant ces pas, puis a resynchronisé.
    assert_eq!(m.outage_steps_missed, OUTAGE_STEPS.len() as u64);
    assert_eq!(m.resync_packets, OUTAGE_STEPS.len() as u64 + 1, "lots manquants + paquet réémis");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn falsified_proof_rejected() {
    let dir = tmpdir("forge");
    let report = run_energy_microgrid(&dir, ScenarioConfig::default()).expect("run");
    let sample = &report.proof_samples[0];
    assert!(verify_batch_inclusion(&sample.batch, &sample.reading, &sample.proof));

    // Sibling muté.
    let mut forged_sib = sample.proof.clone();
    forged_sib.siblings[0] = maillon_crypto::hash32(b"sibling falsifie");
    assert!(!verify_batch_inclusion(&sample.batch, &sample.reading, &forged_sib));

    // Racine du lot falsifiée.
    let mut forged_batch = sample.batch.clone();
    forged_batch.merkle_root = maillon_crypto::hash32(b"racine falsifiee");
    assert!(!verify_batch_inclusion(&forged_batch, &sample.reading, &sample.proof));

    // Relevé étranger.
    let stranger =
        MeterReading::sign("g0-m-99", 1, 900, 12345, 0, &SecretKey::from_seed(&[77u8; 32]).expect("seed"));
    assert!(!verify_batch_inclusion(&sample.batch, &stranger, &sample.proof));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn metrics_json_contains_required_fields() {
    let dir = tmpdir("json");
    let report = run_energy_microgrid(&dir, ScenarioConfig::default()).expect("run");
    let json = serde_json::to_string(&report.metrics).expect("json");
    for field in [
        "mode",
        "meters",
        "gateways",
        "steps",
        "onchain_tx_before",
        "onchain_tx_after",
        "reduction_permille",
        "wh_in_total",
        "wh_out_total",
        "stored_wh",
        "conservation_ok",
        "duration_ms",
        "avg_batch_bytes",
        "avg_block_bytes",
        "duplicates_ignored",
        "merkle_proofs_verified",
    ] {
        assert!(json.contains(&format!("\"{field}\"")), "champ {field} absent du JSON : {json}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// Garde-fous de compilation : les types du rapport sont publics et sérialisables.
#[test]
fn report_types_are_serializable() {
    fn assert_serde<T: serde::Serialize + ?Sized>() {}
    assert_serde::<IsolatedMetrics>();
    assert_serde::<ScenarioConfig>();
    assert_serde::<VerifyReport>();
    assert_serde::<MerkleProof>();
    assert_serde::<EnergyBatch>();
}
