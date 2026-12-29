//! Test d'intégration E2E Village BFT : 4 **vrais** nœuds Malachite 0.5.0
//! (processus séparés, localhost) exécutant le scénario complet avec
//! résilience. Volontairement marqué `#[ignore]` : trop lourd pour
//! `cargo test` par défaut (~plusieurs minutes, ports réels). Il est
//! exécuté séparément :
//!
//! ```sh
//! cargo test --release --workspace -p maillon-bft -- --ignored e2e
//! ```
//!
//! Le chemin d'exécution **réellement utilisé** pour les preuves est la
//! commande CLI `maillon energy-bft` (même code d'orchestration), cf.
//! `maillon-core/README.md` et `maillon-core/metrics/energy-bft.json`.

use maillon_bft::e2e::{run_e2e, E2eOptions};

#[test]
#[ignore = "E2E réseau réel : 4 processus localhost, plusieurs minutes (exécuté via `cargo test -- --ignored` et la CLI `maillon energy-bft`)"]
fn village_bft_full_scenario_four_real_nodes() {
    let report = run_e2e(E2eOptions::default()).expect("scénario E2E Village BFT");
    let m = &report.metrics;

    assert_eq!(m.nodes, 4);
    assert_eq!(m.quorum, 3);
    assert!(m.height >= 48, "48 lots doivent être finalisés");
    assert!(m.conservation_ok);
    assert_eq!(m.wh_in_total, 152_640);
    assert_eq!(m.wh_out_total, 105_120);
    assert_eq!(m.stored_wh, 47_520);
    assert_eq!(m.onchain_tx_before, 288);
    assert_eq!(m.onchain_tx_after, 48);
    assert_eq!(m.reduction_permille, 833);

    let r = &m.forged_payload_rejection;
    let forged = &r["forged_vote"];
    assert_eq!(forged["legitimate_vote_roundtrip_ok"], true);
    assert_eq!(forged["forged_by_wrong_key_rejected"], true);
    assert_eq!(forged["tampered_signature_rejected"], true);
    assert_eq!(forged["bad_length_signature_rejected"], true);
    let payload = &r["invalid_payload_apply_path"];
    assert_eq!(payload["tampered_gateway_signature_rejected"], true);
    assert_eq!(payload["tampered_totals_rejected"], true);
    assert_eq!(payload["truncated_payload_rejected"], true);
    assert_eq!(payload["unknown_gateway_rejected"], true);
    assert_eq!(payload["garbage_bytes_rejected"], true);
    assert_eq!(payload["reemission_idempotent"], true);
    assert_eq!(payload["state_unchanged_on_rejections"], true);
}
