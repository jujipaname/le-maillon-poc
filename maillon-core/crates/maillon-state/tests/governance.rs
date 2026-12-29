//! Tests TDD Chantier 1 (P1 phase 2) — gouvernance minimale : validateurs
//! versionnés par `epoch` dans [`State`], rotation multisig `V_old → V_new`
//! avec `epoch + 1` **atomique**.
//!
//! Invariants testés :
//! - `epoch` et l'ensemble des validateurs actifs font partie du contenu
//!   engagé par `state_root` (déterministe) ;
//! - une rotation valide retire `V_old`, ajoute `V_new`, passe `epoch += 1`,
//!   **sans toucher aux soldes ni aux totaux Wh** ;
//! - tout rejet (epoch cible incorrecte, seuil multisig insuffisant,
//!   signature invalide, signataire inconnu, retrait inconnu, ajout déjà
//!   présent, transaction sans effet) laisse l'état **strictement inchangé** ;
//! - une transaction rejouée (epoch déjà consommée) est rejetée ;
//! - l'ensemble actif à une epoch passée est reconstituable (historique
//!   minimal des rotations) ;
//! - un bloc signé par un validateur retiré est rejeté après la rotation,
//!   un bloc signé par le validateur ajouté est accepté.

use std::collections::BTreeMap;

use maillon_crypto::{canonical_decode, canonical_encode, Hash32, SecretKey};
use maillon_state::{
    quorum_threshold_for, AccountId, Block, MeterId, Payload, PayloadApplier, RotationApplier,
    RotationContent, RotationRecord, RotationTx, State, StateError, Validator, ValidatorId,
    Wh, ROTATION_DOMAIN,
};

// ---------------------------------------------------------------- helpers ---

fn key(seed: u8) -> SecretKey {
    SecretKey::from_seed(&[seed; 32]).expect("seed")
}

fn vid(seed: u8) -> ValidatorId {
    ValidatorId(format!("v-{seed:02}"))
}

fn validator(seed: u8) -> Validator {
    Validator {
        id: vid(seed),
        public_key: key(seed).public_key(),
    }
}

fn genesis_set(seeds: &[u8]) -> State {
    State::genesis_with_validators(seeds.iter().copied().map(validator).collect())
        .expect("genesis avec validateurs")
}

fn content(target: u64, remove: Option<u8>, add: Option<u8>) -> RotationContent {
    RotationContent {
        target_epoch: target,
        remove_validator: remove.map(vid),
        add_validator: add.map(validator),
    }
}

/// Scelle une transaction de rotation : chaque signataire signe l'encodage
/// canonique du contenu sous le domaine de rotation (même calcul que
/// `State::apply_rotation`).
fn sign_tx(c: RotationContent, signer_seeds: &[u8]) -> RotationTx {
    let bytes = canonical_encode(&c).expect("encodage canonique du contenu");
    let mut signatures = BTreeMap::new();
    for &s in signer_seeds {
        signatures.insert(vid(s), key(s).sign(ROTATION_DOMAIN, &bytes));
    }
    RotationTx {
        content: c,
        signatures,
    }
}

fn encoded(state: &State) -> Vec<u8> {
    canonical_encode(state).expect("encodage canonique de State")
}

/// Payload de test vide (aucun effet applicatif) : permet de chaîner des
/// blocs « porteurs » qui ne font qu'engager la racine d'état.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct EmptyPayload;

struct EmptyApplier;

impl PayloadApplier for EmptyApplier {
    fn apply_payload(&self, _state: &mut State, _payload: &Payload) -> Result<(), StateError> {
        Ok(())
    }
}

fn empty_block_payload() -> Vec<u8> {
    canonical_encode(&EmptyPayload).expect("encodage")
}

// ------------------------------------------------- genesis avec validateurs ---

#[test]
fn genesis_with_validators_commits_epoch_and_set_in_state_root() {
    let s = genesis_set(&[1, 2, 3, 4]);
    assert_eq!(s.epoch(), 0, "genesis = epoch 0");
    assert_eq!(s.validator_count(), 4);
    assert!(s.is_validator(&vid(1)));
    assert!(!s.is_validator(&vid(8)));
    assert_eq!(
        s.quorum_threshold(),
        quorum_threshold_for(4),
        "seuil multisig = floor(2n/3)+1 = quorum BFT"
    );
    assert_eq!(s.quorum_threshold(), 3);

    // Déterminisme : deux constructions identiques => même racine.
    assert_eq!(genesis_set(&[1, 2, 3, 4]).state_root(), s.state_root());
    // Un ensemble différent => racine différente.
    assert_ne!(genesis_set(&[1, 2, 3, 5]).state_root(), s.state_root());
    // Genesis vide == `State::genesis()` (compatibilité ascendante).
    let empty = State::genesis_with_validators(Vec::new()).expect("genesis vide");
    assert_eq!(empty.state_root().0, State::genesis().state_root().0);
    // Identifiant dupliqué : rejet.
    assert!(matches!(
        State::genesis_with_validators(vec![validator(1), validator(1)]),
        Err(StateError::DuplicateValidatorId(_))
    ));
}

// ------------------------------------------------ rotation : chemin nominal ---

#[test]
fn rotation_updates_epoch_set_and_state_root_deterministically() {
    let mut s = genesis_set(&[1, 2, 3, 4]);
    let root_before = s.state_root();
    let tx = sign_tx(content(1, Some(4), Some(8)), &[1, 2, 3]);

    s.apply_rotation(&tx).expect("rotation valide");
    assert_eq!(s.epoch(), 1, "epoch 0 -> 1");
    assert!(!s.is_validator(&vid(4)), "V_old retiré");
    assert!(s.is_validator(&vid(8)), "V_new ajouté");
    assert_eq!(s.validator_count(), 4, "taille de l'ensemble inchangée");
    assert_eq!(
        s.validator(&vid(8)).expect("V_new présent").as_bytes(),
        key(8).public_key().as_bytes(),
        "clé ML-DSA-65 de V_new enregistrée"
    );
    assert_ne!(s.state_root(), root_before, "state_root engagé change");

    // Déterminisme : même scénario rejoué à l'identique => même racine.
    let mut s2 = genesis_set(&[1, 2, 3, 4]);
    s2.apply_rotation(&tx).expect("rotation rejouée");
    assert_eq!(s2.state_root(), s.state_root(), "racine déterministe");

    // Historique minimal : l'enregistrement de l'epoch 1 est consultable.
    assert_eq!(
        s.rotation_at_epoch(1),
        Some(&RotationRecord {
            removed: Some(validator(4)),
            added: Some(validator(8)),
        })
    );
    assert_eq!(s.rotation_at_epoch(0), None);
}

#[test]
fn rotation_preserves_balances_and_energy_totals() {
    let mut s = genesis_set(&[1, 2, 3, 4]);
    let account = AccountId("act/m-01".into());
    s.credit(&account, Wh(500)).expect("credit");
    let meter = MeterId("m-01".into());
    s.record_reading(&meter, 1, Hash32::from_array([7; 32]), 100, 40)
        .expect("relevé");

    let balances_before: Vec<(String, Wh)> = s
        .accounts()
        .map(|(a, w)| (a.0.clone(), *w))
        .collect();
    let (wh_in, wh_out, stored) = (s.wh_in_total(), s.wh_out_total(), s.stored_wh());

    let tx = sign_tx(content(1, Some(4), Some(8)), &[1, 2, 3]);
    s.apply_rotation(&tx).expect("rotation");

    let balances_after: Vec<(String, Wh)> = s
        .accounts()
        .map(|(a, w)| (a.0.clone(), *w))
        .collect();
    assert_eq!(
        balances_after, balances_before,
        "aucun solde touché par la rotation"
    );
    assert_eq!(s.wh_in_total(), wh_in, "wh_in_total inchangé");
    assert_eq!(s.wh_out_total(), wh_out, "wh_out_total inchangé");
    assert_eq!(s.stored_wh(), stored, "stored_wh inchangé");
    s.check_conservation().expect("conservation intacte");
}

#[test]
fn rotation_with_seven_validators_v7_out_v8_in_epoch_0_to_1() {
    let mut s = genesis_set(&[1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(s.quorum_threshold(), 5, "floor(2*7/3)+1 = 5");

    let tx = sign_tx(content(1, Some(7), Some(8)), &[1, 2, 3, 4, 5]);
    s.apply_rotation(&tx).expect("rotation 7 validateurs");

    assert_eq!(s.epoch(), 1);
    assert!(!s.is_validator(&vid(7)), "V7 retiré");
    assert!(s.is_validator(&vid(8)), "V8 ajouté");
    assert_eq!(s.validator_count(), 7);
    assert_eq!(s.quorum_threshold(), 5, "seuil recalculé sur 7 actifs");
}

#[test]
fn removed_validator_may_sign_its_own_removal() {
    let mut s = genesis_set(&[1, 2, 3, 4]);
    // Quorum 3 : V_old (v-04) fait partie des signataires de son retrait.
    let tx = sign_tx(content(1, Some(4), Some(8)), &[2, 3, 4]);
    s.apply_rotation(&tx).expect("rotation signée par V_old lui-même");
    assert_eq!(s.epoch(), 1);
    assert!(!s.is_validator(&vid(4)));
}

// ---------------------------------------------------- rejets + atomicité ---

#[test]
fn wrong_target_epoch_is_rejected_atomically() {
    for target in [0u64, 2, 10] {
        let mut s = genesis_set(&[1, 2, 3, 4]);
        let before = encoded(&s);
        let tx = sign_tx(content(target, Some(4), Some(8)), &[1, 2, 3]);
        assert!(
            matches!(
                s.apply_rotation(&tx),
                Err(StateError::RotationTargetEpoch { expected: 1, .. })
            ),
            "epoch cible {target} rejetée"
        );
        assert_eq!(encoded(&s), before, "état strictement inchangé");
        assert_eq!(s.epoch(), 0);
    }
}

#[test]
fn insufficient_multisig_threshold_is_rejected_atomically() {
    let mut s = genesis_set(&[1, 2, 3, 4]);
    let before = encoded(&s);
    // 2 signatures < seuil 3.
    let tx = sign_tx(content(1, Some(4), Some(8)), &[1, 2]);
    assert!(matches!(
        s.apply_rotation(&tx),
        Err(StateError::RotationInsufficientSignatures { got: 2, required: 3 })
    ));
    assert_eq!(encoded(&s), before);
}

#[test]
fn invalid_signature_is_rejected_atomically() {
    let mut s = genesis_set(&[1, 2, 3, 4]);
    let before = encoded(&s);
    let mut tx = sign_tx(content(1, Some(4), Some(8)), &[1, 2, 3]);
    // Signature de v-01 falsifiée (octet modifié).
    let mut sig = tx.signatures.get(&vid(1)).expect("sig").to_bytes();
    let last = sig.len() - 1;
    sig[last] ^= 0x20;
    tx.signatures
        .insert(vid(1), maillon_crypto::Signature::from_bytes(sig));

    assert!(matches!(
        s.apply_rotation(&tx),
        Err(StateError::RotationBadSignature(sig_id)) if sig_id == "v-01"
    ));
    assert_eq!(encoded(&s), before);
}

#[test]
fn unknown_signer_is_rejected_atomically() {
    let mut s = genesis_set(&[1, 2, 3, 4]);
    let before = encoded(&s);
    let c = content(1, Some(4), Some(8));
    let bytes = canonical_encode(&c).expect("encodage");
    let mut tx = sign_tx(c, &[1, 2, 3]);
    // v-09 n'est pas un validateur actif.
    tx.signatures.insert(vid(9), key(9).sign(ROTATION_DOMAIN, &bytes));

    assert!(matches!(
        s.apply_rotation(&tx),
        Err(StateError::RotationUnknownSigner(id)) if id == "v-09"
    ));
    assert_eq!(encoded(&s), before);
}

#[test]
fn unknown_removal_and_duplicate_addition_are_rejected_atomically() {
    // Retrait d'un validateur inconnu.
    let mut s = genesis_set(&[1, 2, 3, 4]);
    let before = encoded(&s);
    let tx = sign_tx(content(1, Some(9), Some(8)), &[1, 2, 3]);
    assert!(matches!(
        s.apply_rotation(&tx),
        Err(StateError::RotationUnknownRemoval(id)) if id == "v-09"
    ));
    assert_eq!(encoded(&s), before);

    // Ajout d'un validateur déjà actif.
    let mut s = genesis_set(&[1, 2, 3, 4]);
    let before = encoded(&s);
    let tx = sign_tx(content(1, Some(4), Some(1)), &[1, 2, 3]);
    assert!(matches!(
        s.apply_rotation(&tx),
        Err(StateError::RotationDuplicateAddition(id)) if id == "v-01"
    ));
    assert_eq!(encoded(&s), before);
}

#[test]
fn no_change_rotation_is_rejected_atomically() {
    let mut s = genesis_set(&[1, 2, 3, 4]);
    let before = encoded(&s);
    let tx = sign_tx(content(1, None, None), &[1, 2, 3]);
    assert!(matches!(
        s.apply_rotation(&tx),
        Err(StateError::RotationNoChange)
    ));
    assert_eq!(encoded(&s), before);
    assert_eq!(s.epoch(), 0);
}

#[test]
fn replayed_rotation_tx_is_rejected_and_leaves_state_unchanged() {
    let mut s = genesis_set(&[1, 2, 3, 4]);
    let tx = sign_tx(content(1, Some(4), Some(8)), &[1, 2, 3]);
    s.apply_rotation(&tx).expect("première application");

    let after_first = encoded(&s);
    // Rejeu : l'epoch cible 1 n'est plus « epoch courante + 1 » (= 2).
    assert!(matches!(
        s.apply_rotation(&tx),
        Err(StateError::RotationTargetEpoch { expected: 2, got: 1 })
    ));
    assert_eq!(encoded(&s), after_first, "aucune mutation au rejeu");
}

// ------------------------------------------------- historique par epoch ---

#[test]
fn validator_set_at_epoch_reconstructs_history() {
    let mut s = genesis_set(&[1, 2, 3, 4]);
    let set0: BTreeMap<ValidatorId, _> = [1u8, 2, 3, 4]
        .iter()
        .map(|&k| (vid(k), key(k).public_key()))
        .collect();

    let tx1 = sign_tx(content(1, Some(4), Some(8)), &[1, 2, 3]);
    s.apply_rotation(&tx1).expect("rotation 1");
    let tx2 = sign_tx(content(2, Some(3), Some(9)), &[1, 2, 8]);
    s.apply_rotation(&tx2).expect("rotation 2");
    assert_eq!(s.epoch(), 2);

    let set = |ids: &[u8]| -> BTreeMap<ValidatorId, _> {
        ids.iter().map(|&k| (vid(k), key(k).public_key())).collect()
    };
    assert_eq!(s.validator_set_at_epoch(0), Some(set(&[1, 2, 3, 4])));
    assert_eq!(s.validator_set_at_epoch(1), Some(set(&[1, 2, 3, 8])));
    assert_eq!(s.validator_set_at_epoch(2), Some(set(&[1, 2, 8, 9])));
    assert_eq!(
        s.validators(),
        &set(&[1, 2, 8, 9]),
        "ensemble courant == ensemble à l'epoch courante"
    );
    assert_eq!(s.validator_set_at_epoch(3), None, "epoch inconnue");
    assert_eq!(
        s.validator_set_at_epoch(0),
        Some(set0),
        "ensemble genesis reconstitué"
    );
}

// --------------------------------------------------- rotation et blocs ---

#[test]
fn rotation_tx_is_canonical_roundtrippable() {
    let tx = sign_tx(content(1, Some(4), Some(8)), &[1, 2, 3]);
    let bytes = canonical_encode(&tx).expect("encodage");
    let back: RotationTx = canonical_decode(&bytes).expect("décodage");
    assert_eq!(back, tx);
}

/// Intégration au chemin bloc : une transaction de rotation portée par le
/// payload d'un bloc (via [`RotationApplier`]) est appliquée au `Decided` ;
/// un bloc signé par un validateur retiré est rejeté après la rotation,
/// un bloc signé par le validateur ajouté est accepté.
#[test]
fn rotation_block_and_validator_membership_gate_blocks() {
    let mut s = genesis_set(&[1, 2, 4, 5]);
    let applier = EmptyApplier;

    // Bloc 1 signé par v-01 (actif) : accepté.
    let root = {
        let mut staged = s.clone();
        applier
            .apply_payload(&mut staged, &Payload::new(empty_block_payload()))
            .expect("payload vide");
        staged.state_root().0
    };
    let b1 = Block::sign_and_build(1, s.prev_hash(), empty_block_payload(), root, 0, &key(1));
    s.verify_and_apply(&b1, &key(1).public_key(), &applier)
        .expect("bloc signé par un validateur actif");

    // Rotation v-02 -> v-08 via un bloc (payload = RotationTx canonique).
    let tx = sign_tx(content(1, Some(2), Some(8)), &[1, 4, 5]);
    let root = {
        let mut staged = s.clone();
        staged
            .apply_rotation(&tx)
            .expect("rotation valide (calcul de la racine cible)");
        staged.state_root().0
    };
    let b2 = Block::sign_and_build(
        2,
        s.prev_hash(),
        canonical_encode(&tx).expect("encodage tx"),
        root,
        0,
        &key(1),
    );
    s.verify_and_apply(&b2, &key(1).public_key(), &RotationApplier)
        .expect("bloc de rotation appliqué");
    assert_eq!(s.epoch(), 1, "rotation appliquée par le bloc");
    assert!(!s.is_validator(&vid(2)));
    assert!(s.is_validator(&vid(8)));

    // Bloc 3 signé par v-02 (retiré) : rejeté, état inchangé.
    let before = encoded(&s);
    let root = {
        let mut staged = s.clone();
        applier
            .apply_payload(&mut staged, &Payload::new(empty_block_payload()))
            .expect("payload vide");
        staged.state_root().0
    };
    let b3_old = Block::sign_and_build(3, s.prev_hash(), empty_block_payload(), root, 0, &key(2));
    assert!(
        matches!(
            s.verify_and_apply(&b3_old, &key(2).public_key(), &applier),
            Err(StateError::UnknownSigner(_))
        ),
        "V_old ne peut plus signer après la rotation"
    );
    assert_eq!(encoded(&s), before, "bloc refusé : état inchangé");

    // Bloc 3 signé par v-08 (ajouté) : accepté, continuité préservée.
    let root = {
        let mut staged = s.clone();
        applier
            .apply_payload(&mut staged, &Payload::new(empty_block_payload()))
            .expect("payload vide");
        staged.state_root().0
    };
    let b3_new = Block::sign_and_build(3, s.prev_hash(), empty_block_payload(), root, 0, &key(8));
    s.verify_and_apply(&b3_new, &key(8).public_key(), &applier)
        .expect("bloc signé par V_new accepté");
    assert_eq!(s.height(), maillon_state::Height(3));
    assert_eq!(s.epoch(), 1);
}
