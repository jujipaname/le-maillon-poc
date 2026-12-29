//! Tests TDD du chemin d'application d'un payload décidé (vague B) :
//! un payload invalide ou une signature invalide n'est JAMAIS appliqué, et
//! la réémission d'un lot est idempotente (déduplication du noyau).

use std::sync::OnceLock;

use maillon_bft::apply::apply_decided_payload;
use maillon_bft::scenario::{ScenarioSource, SCENARIO_LOTS};
use maillon_crypto::Signature;
use maillon_energy::{EnergyBatch, EnergyError};
use maillon_state::State as KernelState;

static SOURCE: OnceLock<ScenarioSource> = OnceLock::new();

fn source() -> &'static ScenarioSource {
    SOURCE.get_or_init(|| ScenarioSource::new().expect("source du scénario"))
}

fn kernel_with_lots(count: u64) -> KernelState {
    let applier = source().applier();
    let mut kernel = KernelState::genesis();
    for h in 1..=count {
        apply_decided_payload(&mut kernel, &applier, &source().lot_for_height(h).payload)
            .expect("lot légitime");
    }
    kernel
}

/// Un lot légitime s'applique et les réémissions sont idempotentes.
#[test]
fn valid_batch_applies_and_reemission_is_idempotent() {
    let applier = source().applier();
    let mut kernel = KernelState::genesis();
    let payload = &source().lot_for_height(1).payload;

    let first = apply_decided_payload(&mut kernel, &applier, payload).expect("première application");
    assert_eq!(first.applied, 6);
    assert_eq!(first.ignored, 0);
    let root = kernel.state_root().0;

    let second = apply_decided_payload(&mut kernel, &applier, payload).expect("réémission");
    assert_eq!(second.applied, 0);
    assert_eq!(second.ignored, first.applied);
    assert_eq!(kernel.state_root().0, root, "aucune mutation");
}

/// Les 48 lots appliqués puis réémis ne changent rien (idempotence globale).
#[test]
fn full_scenario_reemission_is_idempotent() {
    let applier = source().applier();
    let mut kernel = kernel_with_lots(SCENARIO_LOTS);
    let root = kernel.state_root().0;
    for h in 1..=SCENARIO_LOTS {
        let stats = apply_decided_payload(&mut kernel, &applier, &source().lot_for_height(h).payload)
            .expect("réémission");
        assert_eq!(stats.applied, 0);
        assert_eq!(stats.ignored, 6);
    }
    assert_eq!(kernel.state_root().0, root);
}

/// Signature de passerelle falsifiée : rejet, état inchangé.
#[test]
fn tampered_gateway_signature_is_rejected_without_state_change() {
    let applier = source().applier();
    let mut kernel = kernel_with_lots(2);
    let root = kernel.state_root().0;

    let mut batch: EnergyBatch =
        maillon_crypto::canonical_decode(&source().lot(0).payload).expect("décodage");
    let mut sig = batch.signature.as_bytes().to_vec();
    sig[10] ^= 0x20;
    batch.signature = Signature::from_bytes(sig);

    let payload = maillon_crypto::canonical_encode(&batch).expect("encodage");
    let result = apply_decided_payload(&mut kernel, &applier, &payload);
    assert!(matches!(result, Err(EnergyError::InvalidSignature { .. })));
    assert_eq!(kernel.state_root().0, root, "aucun payload invalide appliqué");
}

/// Totaux falsifiés (structure invalide) : rejet, état inchangé.
#[test]
fn tampered_totals_are_rejected_without_state_change() {
    let applier = source().applier();
    let mut kernel = kernel_with_lots(2);
    let root = kernel.state_root().0;

    let mut batch: EnergyBatch =
        maillon_crypto::canonical_decode(&source().lot(0).payload).expect("décodage");
    batch.wh_in_total += 1;

    let payload = maillon_crypto::canonical_encode(&batch).expect("encodage");
    let result = apply_decided_payload(&mut kernel, &applier, &payload);
    assert!(matches!(result, Err(EnergyError::InvalidBatch(_))));
    assert_eq!(kernel.state_root().0, root);
}

/// Lot signé par une passerelle inconnue : rejet, état inchangé.
#[test]
fn unknown_gateway_signature_is_rejected_without_state_change() {
    let applier = source().applier();
    let mut kernel = kernel_with_lots(2);
    let root = kernel.state_root().0;

    let attacker = maillon_crypto::SecretKey::from_seed(&[0x63; 32]).expect("graine");
    let mut batch: EnergyBatch =
        maillon_crypto::canonical_decode(&source().lot(0).payload).expect("décodage");
    batch.gateway_id = "g-ff".to_string();
    batch.signer = attacker.public_key().id();
    batch.re_sign(&attacker);

    let payload = maillon_crypto::canonical_encode(&batch).expect("encodage");
    let result = apply_decided_payload(&mut kernel, &applier, &payload);
    assert!(matches!(result, Err(EnergyError::UnknownSigner(_))));
    assert_eq!(kernel.state_root().0, root);
}

/// Octets arbitraires (non canoniques) : rejet, état inchangé.
#[test]
fn garbage_payload_is_rejected_without_state_change() {
    let applier = source().applier();
    let mut kernel = kernel_with_lots(2);
    let root = kernel.state_root().0;

    let result = apply_decided_payload(&mut kernel, &applier, b"\x99garbage-payload");
    assert!(matches!(result, Err(EnergyError::InvalidBatch(_))));
    assert_eq!(kernel.state_root().0, root);
}

/// Pas de temps nul : structure invalide, rejet sans mutation.
#[test]
fn zero_step_batch_is_rejected_without_state_change() {
    let applier = source().applier();
    let mut kernel = kernel_with_lots(2);
    let root = kernel.state_root().0;

    let mut batch: EnergyBatch =
        maillon_crypto::canonical_decode(&source().lot(0).payload).expect("décodage");
    batch.step = 0;
    batch.re_sign(&maillon_crypto::SecretKey::from_seed(&[201; 32]).expect("graine"));

    let payload = maillon_crypto::canonical_encode(&batch).expect("encodage");
    let result = apply_decided_payload(&mut kernel, &applier, &payload);
    assert!(matches!(result, Err(EnergyError::InvalidBatch(_))));
    assert_eq!(kernel.state_root().0, root);
}

/// L'applier construit depuis les clés du scénario est cohérent avec la
/// passerelle : un lot du scénario vérifie toujours.
#[test]
fn applier_from_scenario_accepts_scenario_lots() {
    let applier = source().applier();
    for i in 0..SCENARIO_LOTS {
        let batch: EnergyBatch =
            maillon_crypto::canonical_decode(&source().lot(i).payload).expect("décodage");
        assert!(
            applier.verify_batch(&batch).is_ok(),
            "lot {i} invalide selon l'applier du scénario"
        );
    }
}
