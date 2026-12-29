//! Tests TDD du transport du payload dans les vraies parties de proposition
//! Malachite : roundtrip complet, cohérence du `value_id`, rejet d'une
//! signature Fin falsifiée ou d'une partie altérée (chemin réel codec +
//! provider ML-DSA-65).

use std::sync::OnceLock;

use bytes::Bytes;
use maillon_bft::parts::{decode_payload, encode_parts, value_digest};
use maillon_bft::scenario::ScenarioSource;
use malachitebft_app_channel::app::types::core::Round;
use malachitebft_test::{Height, MlDsa65Provider, PrivateKey};

static SOURCE: OnceLock<ScenarioSource> = OnceLock::new();

fn source() -> &'static ScenarioSource {
    SOURCE.get_or_init(|| ScenarioSource::new().expect("source du scénario"))
}

fn proposer() -> (MlDsa65Provider, PrivateKey) {
    let sk = PrivateKey::from_seed(&[0x42; 32]).expect("seed");
    (MlDsa65Provider::new(sk.clone()), sk)
}

/// Roundtrip complet : payload → parties signées → réassemblage → payload
/// identique et `value_id` cohérent (valeur du `Value` = digest du payload).
#[test]
fn payload_roundtrip_through_proposal_parts() {
    let (provider, sk) = proposer();
    let pk = sk.public_key();
    let payload = source().lot(0).payload.clone();

    let parts = encode_parts(
        &provider,
        Height::new(1),
        Round::new(0),
        Round::Nil,
        malachitebft_test::Address::new([1u8; 20]),
        &payload,
    );

    // Structure : Init, Data(longueur), chunks, Fin.
    assert!(parts.len() >= 3);
    assert!(parts[0].as_init().is_some());

    let (decoded, value) =
        decode_payload(1, 0, &parts, &provider, &pk).expect("réassemblage");
    assert_eq!(decoded, payload);
    assert_eq!(value.value, value_digest(&payload));
    assert_eq!(value.extensions, Bytes::from(payload));
}

/// Signature Fin produite par une AUTRE clé que celle du proposeur annoncé :
/// rejet (chemin réel provider — vérification avec la clé publique du
/// proposeur légitime issue du jeu de validateurs).
#[test]
fn forged_fin_signature_is_rejected() {
    let (provider, sk) = proposer();
    let victim_pk = sk.public_key();
    let attacker_sk = PrivateKey::from_seed(&[0x43; 32]).expect("seed");
    let attacker = MlDsa65Provider::new(attacker_sk);

    let payload = source().lot(1).payload.clone();
    // Parties signées par l'attaquant, présentées comme venant du proposeur
    // légitime (dont la clé publique est dans le jeu de validateurs).
    let parts = encode_parts(
        &attacker,
        Height::new(2),
        Round::new(0),
        Round::Nil,
        malachitebft_test::Address::new([1u8; 20]),
        &payload,
    );

    let result = decode_payload(2, 0, &parts, &provider, &victim_pk);
    assert!(result.is_err(), "signature d'un tiers doit être rejetée");
}

/// Une partie Data altérée après signature : le digest signé ne correspond
/// plus, la proposition est rejetée.
#[test]
fn tampered_part_is_rejected() {
    let (provider, sk) = proposer();
    let pk = sk.public_key();
    let payload = source().lot(2).payload.clone();

    let mut parts = encode_parts(
        &provider,
        Height::new(3),
        Round::new(0),
        Round::Nil,
        malachitebft_test::Address::new([1u8; 20]),
        &payload,
    );

    // Altère un chunk de données (l'avant-dernière partie, avant Fin).
    if let Some(malachitebft_test::ProposalPart::Data(data)) = parts
        .iter_mut()
        .rev()
        .find(|p| matches!(p, malachitebft_test::ProposalPart::Data(_)))
    {
        data.factor ^= 0x1;
    }

    let result = decode_payload(3, 0, &parts, &provider, &pk);
    assert!(result.is_err(), "partie altérée doit être rejetée");
}

/// Le digest de valeur est déterministe et distinct d'un payload corrompu.
#[test]
fn value_digest_is_deterministic() {
    let payload = source().lot(0).payload.clone();
    assert_eq!(value_digest(&payload), value_digest(&payload));
    let mut tampered = payload.clone();
    tampered[5] ^= 0xFF;
    assert_ne!(value_digest(&payload), value_digest(&tampered));
}
