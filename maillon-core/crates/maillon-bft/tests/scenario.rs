//! Tests du scénario déterministe Village BFT : 48 lots, mapping des
//! hauteurs, parité avec le mode Site Isolé, racines Merkle.

use std::sync::OnceLock;

use maillon_bft::apply::apply_decided_payload;
use maillon_bft::scenario::{
    ScenarioSource, GATEWAY_LOTS, METERS_PER_GATEWAY, SCENARIO_GATEWAYS, SCENARIO_LOTS,
};
use maillon_state::State as KernelState;

static SOURCE: OnceLock<ScenarioSource> = OnceLock::new();

fn source() -> &'static ScenarioSource {
    SOURCE.get_or_init(|| ScenarioSource::new().expect("source du scénario"))
}

/// La source produit bien 48 lots (2 passerelles × 24 pas).
#[test]
fn scenario_produces_48_lots() {
    assert_eq!(SCENARIO_LOTS, 48);
    assert_eq!(SCENARIO_GATEWAYS, 2);
    assert_eq!(GATEWAY_LOTS, 24);
    assert_eq!(source().lots(), 48);
    assert_eq!(METERS_PER_GATEWAY, 6);
}

/// Le scénario est déterministe : deux constructions indépendantes donnent
/// exactement les mêmes octets de payload pour chaque lot.
#[test]
fn scenario_is_deterministic() {
    let other = ScenarioSource::new().expect("source du scénario");
    for i in 0..SCENARIO_LOTS {
        let a = source().lot(i).payload.clone();
        let b = other.lot(i).payload.clone();
        assert_eq!(a, b, "lot {i} non déterministe");
        assert_eq!(source().lot(i).value_id, other.lot(i).value_id);
    }
}

/// Mapping des hauteurs : lot 0 = (g-00, pas 1), lot 1 = (g-01, pas 1),
/// lot 2 = (g-00, pas 2)… et au-delà de 48 le cycle se répète (idempotent).
#[test]
fn height_mapping_and_cycle() {
    let lot = |h: u64| source().lot_for_height(h);
    let lot0 = lot(1);
    let lot1 = lot(2);
    let lot2 = lot(3);
    assert_eq!(lot0.gateway, 0);
    assert_eq!(lot0.step, 1);
    assert_eq!(lot1.gateway, 1);
    assert_eq!(lot1.step, 1);
    assert_eq!(lot2.gateway, 0);
    assert_eq!(lot2.step, 2);

    // Cycle au-delà de 48 : même payload que la hauteur 1.
    assert_eq!(lot(49).payload, lot(1).payload);
    assert_eq!(lot(97).payload, lot(1).payload);
}

/// Chaque lot a une signature ML-DSA-65 de 3309 octets et une racine Merkle
/// vérifiable contre ses relevés signés (reconstruction du lot scellé).
#[test]
fn lots_have_mldsa_signatures_and_verifiable_merkle_roots() {
    use maillon_crypto::MLDSA65_SIGNATURE_LEN;
    for i in 0..SCENARIO_LOTS {
        let lot = source().lot(i);
        assert_eq!(lot.batch.signature.as_bytes().len(), MLDSA65_SIGNATURE_LEN);
        assert_eq!(lot.verify_merkle(), Some(true), "lot {i}");
    }
}

/// Application des 48 lots au noyau : les totaux sont identiques au mode
/// Site Isolé (12 compteurs × 24 pas, coupure non applicable au niveau des
/// lots — tous les relevés finissent appliqués dans les deux modes).
#[test]
fn applying_all_lots_matches_isolated_totals() {
    let applier = source().applier();
    let mut kernel = KernelState::genesis();
    for h in 1..=SCENARIO_LOTS {
        let lot = source().lot_for_height(h);
        let stats = apply_decided_payload(&mut kernel, &applier, &lot.payload)
            .unwrap_or_else(|e| panic!("lot de la hauteur {h} refusé : {e}"));
        assert_eq!(stats.applied, METERS_PER_GATEWAY as u64);
        assert_eq!(stats.ignored, 0);
    }

    assert_eq!(kernel.wh_in_total(), 152_640);
    assert_eq!(kernel.wh_out_total(), 105_120);
    assert_eq!(kernel.stored_wh(), 47_520);
    assert!(kernel.check_conservation().is_ok());
    assert_eq!(kernel.height().0, 0); // hauteur BFT tenue par le consensus, pas par le noyau
}

/// La taille moyenne d'un lot est celle du mode Site Isolé (mêmes octets
/// canoniques : parité exacte des deux modes sur le contenu on-chain).
#[test]
fn avg_batch_bytes_matches_isolated_metrics() {
    let mut total = 0u64;
    for i in 0..SCENARIO_LOTS {
        total += source().lot(i).payload.len() as u64;
    }
    let avg = total / SCENARIO_LOTS;
    assert_eq!(avg, 6815, "avg_batch_bytes (Site Isolé : 6815 o)");
}
