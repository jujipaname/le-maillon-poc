//! Tests TDD Chantier 1 — intégration de l'epoch côté `maillon-bft` :
//! registre d'epoch alimenté par la rotation du noyau, admission des votes
//! (rejet de `V_old`, participation de `V_new`), quorum recalculé sur
//! l'ensemble actif, et continuité de chaîne 5 blocs avant + 5 blocs après
//! la rotation (blocs réels `maillon-state` signés ML-DSA-65, lots d'énergie
//! du scénario déterministe).

use std::collections::BTreeMap;

use maillon_bft::epoch::{quorum_of, EpochRegistry, VoteAdmission};
use maillon_bft::scenario::ScenarioSource;
use maillon_crypto::{canonical_encode, Signature, SecretKey};
use maillon_state::{
    Block, Payload, PayloadApplier, RotationApplier, RotationContent, RotationTx,
    State as KernelState, Validator, ValidatorId, ROTATION_DOMAIN,
};
use malachitebft_app_channel::app::types::core::{NilOrVal, Round, SigningProvider};
use malachitebft_test::{Address, Height, MlDsa65Provider, PrivateKey, ValueId, Vote};

// ---------------------------------------------------------------- helpers ---

fn sk(seed: u8) -> SecretKey {
    SecretKey::from_seed(&[seed; 32]).expect("graine")
}

fn vid(seed: u8) -> ValidatorId {
    ValidatorId(format!("v-{seed:02}"))
}

fn validator(seed: u8) -> Validator {
    Validator {
        id: vid(seed),
        public_key: sk(seed).public_key(),
    }
}

/// Adresse BFT déterministe d'un validateur (table de correspondance de
/// l'adaptateur : le noyau ne connaît que les identifiants stables).
fn addr(seed: u8) -> Address {
    Address::new([seed; 20])
}

fn addr_map(ids: &[u8]) -> BTreeMap<String, Address> {
    ids.iter().map(|&s| (vid(s).0.clone(), addr(s))).collect()
}

/// Noyau avec `n` validateurs (v-01..v-0n) ayant appliqué une rotation
/// `v-0n -> v-0(n+1)` à l'epoch 1 (signée par le quorum).
fn rotated_kernel(n: u8) -> KernelState {
    let mut kernel = KernelState::genesis_with_validators((1..=n).map(validator).collect())
        .expect("genesis avec validateurs");
    let content = RotationContent {
        target_epoch: 1,
        remove_validator: Some(vid(n)),
        add_validator: Some(validator(n + 1)),
    };
    let bytes = canonical_encode(&content).expect("encodage");
    let mut signatures = BTreeMap::new();
    for s in 1..=(n * 2 / 3 + 1) {
        signatures.insert(vid(s), sk(s).sign(ROTATION_DOMAIN, &bytes));
    }
    kernel
        .apply_rotation(&RotationTx { content, signatures })
        .expect("rotation valide");
    kernel
}

fn sign_rotation_tx(
    target: u64,
    remove: Option<u8>,
    add: Option<u8>,
    signers: &[u8],
) -> RotationTx {
    let content = RotationContent {
        target_epoch: target,
        remove_validator: remove.map(vid),
        add_validator: add.map(validator),
    };
    let bytes = canonical_encode(&content).expect("encodage");
    let mut signatures = BTreeMap::new();
    for &s in signers {
        signatures.insert(vid(s), sk(s).sign(ROTATION_DOMAIN, &bytes));
    }
    RotationTx { content, signatures }
}

fn accept(v: VoteAdmission) -> bool {
    matches!(v, VoteAdmission::Accepted)
}

// --------------------------------------------------- registre d'epoch -------

/// Le registre d'epoch reconstruit l'ensemble actif depuis le noyau : après
/// la rotation, le vote de `V_old` est rejeté, celui de `V_new` accepté, et
/// un vote tardif pour l'epoch 0 est rejeté.
#[test]
fn registry_from_kernel_rejects_v_old_and_admits_v_new() {
    let kernel = rotated_kernel(7);
    assert_eq!(kernel.epoch(), 1);

    let mapping = addr_map(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let registry = EpochRegistry::from_kernel(&kernel, &mapping).expect("registre");

    assert_eq!(registry.current_epoch(), 1);
    let set1 = registry.set_for_epoch(1).expect("epoch 1 connue");
    assert_eq!(set1.len(), 7, "7 -> 7 (V7 remplacé par V8)");
    assert!(!set1.contains(&addr(7)), "V_old absent de l'ensemble actif");
    assert!(set1.contains(&addr(8)), "V_new dans l'ensemble actif");

    // Vote signé par V_old à la nouvelle epoch : rejeté.
    assert!(!accept(registry.admit_vote(1, &addr(7))));
    // Vote signé par V_new à la nouvelle epoch : accepté.
    assert!(accept(registry.admit_vote(1, &addr(8))));
    // Vote tardif de V_old pour l'epoch 0 (déjà consommée) : rejeté.
    assert!(!accept(registry.admit_vote(0, &addr(7))));

    // L'ensemble de l'epoch 0 reste consultable (historique).
    let set0 = registry.set_for_epoch(0).expect("epoch 0 connue");
    assert!(set0.contains(&addr(7)) && !set0.contains(&addr(8)));

    // Table de correspondance incomplète : refus honnête (pas de set partiel).
    let partial = addr_map(&[1, 2, 3]);
    assert!(EpochRegistry::from_kernel(&kernel, &partial).is_none());
}

/// Le vote est vérifié avec le provider ML-DSA-65 réel du moteur
/// (`MlDsa65Provider`), puis admis par le registre : la signature de V_new
/// est valide et admise, une signature falsifiée est rejetée AVANT la porte
/// d'epoch, et le vote de V_old (signature valide) est rejeté par la porte.
#[test]
fn vote_signature_real_provider_then_epoch_admission() {
    let kernel = rotated_kernel(7);
    let mapping = addr_map(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let registry = EpochRegistry::from_kernel(&kernel, &mapping).expect("registre");

    let v_old = MlDsa65Provider::new(PrivateKey::from_seed(&[7; 32]).expect("graine"));
    let v_new = MlDsa65Provider::new(PrivateKey::from_seed(&[8; 32]).expect("graine"));

    let vote_old = Vote::new_prevote(
        Height::new(6),
        Round::new(0),
        NilOrVal::Val(ValueId::new(1)),
        addr(7),
    );
    let signed_old = v_old.sign_vote(vote_old.clone());
    let signature_ok = v_old.verify_signed_vote(
        &vote_old,
        &signed_old.signature,
        &PrivateKey::from_seed(&[7; 32]).expect("graine").public_key(),
    );
    assert!(signature_ok, "signature ML-DSA-65 de V_old valide");

    // Signature valide mais V_old n'est plus actif à l'epoch 1 : rejeté.
    assert!(!accept(registry.admit_signed_vote(1, &addr(7), signature_ok)));

    // Vote de V_new : signature réelle valide + actif à l'epoch 1 : accepté.
    let vote_new = Vote::new_prevote(
        Height::new(6),
        Round::new(0),
        NilOrVal::Val(ValueId::new(1)),
        addr(8),
    );
    let signed_new = v_new.sign_vote(vote_new.clone());
    let new_ok = v_new.verify_signed_vote(
        &vote_new,
        &signed_new.signature,
        &PrivateKey::from_seed(&[8; 32]).expect("graine").public_key(),
    );
    assert!(new_ok, "signature ML-DSA-65 de V_new valide");
    assert!(accept(registry.admit_signed_vote(1, &addr(8), new_ok)));

    // Vote forgé : V_old signe un vote présenté comme venant de V_new.
    let forged = Vote::new_prevote(
        Height::new(6),
        Round::new(0),
        NilOrVal::Val(ValueId::new(1)),
        addr(8),
    );
    let signed_forged = v_old.sign_vote(forged.clone());
    let forged_ok = v_new.verify_signed_vote(
        &forged,
        &signed_forged.signature,
        &PrivateKey::from_seed(&[8; 32]).expect("graine").public_key(),
    );
    assert!(!forged_ok, "signature forgée rejetée par le provider");
    assert!(!accept(registry.admit_signed_vote(1, &addr(8), forged_ok)));
}

/// Quorum recalculé sur l'ensemble actif de l'epoch : les votes de `V_old`
/// ne comptent plus, ceux de `V_new` comptent.
#[test]
fn quorum_is_recomputed_on_active_epoch_set() {
    let kernel = rotated_kernel(7);
    let mapping = addr_map(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let registry = EpochRegistry::from_kernel(&kernel, &mapping).expect("registre");

    assert_eq!(quorum_of(7), 5);
    assert_eq!(registry.quorum_for_epoch(1), Some(5));
    assert_eq!(registry.quorum_for_epoch(0), Some(5));

    // 4 votes valides + 1 vote de V_old (non compté) => pas de quorum.
    let voters = [addr(1), addr(2), addr(3), addr(4), addr(7)];
    assert!(
        !registry.has_quorum(1, &voters),
        "le vote de V_old ne compte plus dans le quorum"
    );
    // V_new remplace V_old => quorum atteint.
    let voters = [addr(1), addr(2), addr(3), addr(4), addr(8)];
    assert!(registry.has_quorum(1, &voters));
    // Doublons : comptés une seule fois.
    let voters = [addr(1), addr(1), addr(2), addr(2), addr(8), addr(8)];
    assert!(!registry.has_quorum(1, &voters), "doublons non comptés");

    // Changement de taille : 3 -> 2 validateurs (retrait seul) => quorum 3 -> 2.
    let mut kernel3 = KernelState::genesis_with_validators((1..=3).map(validator).collect())
        .expect("genesis");
    let tx = sign_rotation_tx(1, Some(3), None, &[1, 2, 3]);
    kernel3.apply_rotation(&tx).expect("rotation retrait seul");
    let registry3 = EpochRegistry::from_kernel(&kernel3, &addr_map(&[1, 2, 3])).expect("registre");
    assert_eq!(registry3.current_epoch(), 1);
    assert_eq!(registry3.set_for_epoch(1).expect("epoch 1").len(), 2);
    assert_eq!(registry3.quorum_for_epoch(1), Some(2), "quorum recalculé");
    assert_eq!(registry3.quorum_for_epoch(0), Some(3), "quorum de l'epoch 0");
    assert!(registry3.has_quorum(1, &[addr(1), addr(2)]));
}

/// Continuité de chaîne réelle : 5 blocs d'énergie avant la rotation, un
/// bloc de rotation (payload = `RotationTx` canonique via `RotationApplier`),
/// puis 5 blocs d'énergie après — un seul kernel, chaînage et racines
/// vérifiés par `verify_and_apply`, signer = validateur actif avant ET après.
#[test]
fn chain_continuity_five_blocks_before_and_after_rotation() {
    let source = ScenarioSource::new().expect("scénario");
    let applier = source.applier();

    let mut kernel = KernelState::genesis_with_validators((1..=7).map(validator).collect())
        .expect("genesis avec validateurs");
    let signer_pk = sk(1).public_key();

    // --- 5 blocs avant la rotation (hauteurs 1..=5) ------------------------
    for h in 1..=5u64 {
        let payload = source.lot_for_height(h).payload.clone();
        let root = {
            let mut staged = kernel.clone();
            applier
                .apply_payload(&mut staged, &Payload::new(payload.clone()))
                .expect("lot légitime");
            staged.state_root().0
        };
        let block = Block::sign_and_build(h, kernel.prev_hash(), payload, root, 0, &sk(1));
        kernel
            .verify_and_apply(&block, &signer_pk, &applier)
            .expect("bloc appliqué");
    }
    assert_eq!(kernel.height().0, 5);
    assert_eq!(kernel.epoch(), 0);
    let (wh_in_before, wh_out_before, stored_before) =
        (kernel.wh_in_total(), kernel.wh_out_total(), kernel.stored_wh());

    // --- Bloc de rotation (hauteur 6) : V7 -> V8 ----------------------------
    let tx = sign_rotation_tx(1, Some(7), Some(8), &[1, 2, 3, 4, 5]);
    let payload = canonical_encode(&tx).expect("encodage tx");
    let root = {
        let mut staged = kernel.clone();
        staged.apply_rotation(&tx).expect("rotation valide");
        staged.state_root().0
    };
    let block = Block::sign_and_build(6, kernel.prev_hash(), payload, root, 0, &sk(1));
    kernel
        .verify_and_apply(&block, &signer_pk, &RotationApplier)
        .expect("bloc de rotation appliqué");
    assert_eq!(kernel.epoch(), 1);
    assert!(!kernel.is_validator(&vid(7)));
    assert!(kernel.is_validator(&vid(8)));

    // La rotation n'a touché ni les totaux ni le stock.
    assert_eq!(kernel.wh_in_total(), wh_in_before);
    assert_eq!(kernel.wh_out_total(), wh_out_before);
    assert_eq!(kernel.stored_wh(), stored_before);

    // --- 5 blocs après la rotation (hauteurs 7..=11) ------------------------
    for h in 7..=11u64 {
        let payload = source.lot_for_height(h).payload.clone();
        let root = {
            let mut staged = kernel.clone();
            applier
                .apply_payload(&mut staged, &Payload::new(payload.clone()))
                .expect("lot légitime");
            staged.state_root().0
        };
        let block = Block::sign_and_build(h, kernel.prev_hash(), payload, root, 0, &sk(1));
        kernel
            .verify_and_apply(&block, &signer_pk, &applier)
            .expect("bloc appliqué après la rotation");
    }
    assert_eq!(kernel.height().0, 11, "chaîne continue 5 + rotation + 5");
    assert_eq!(kernel.epoch(), 1);
    assert!(
        kernel.check_conservation().is_ok(),
        "conservation intacte sur toute la chaîne"
    );

    // Un bloc tardif signé par V7 (retiré) est rejeté, état inchangé.
    let late_payload = source.lot_for_height(12).payload.clone();
    let root = {
        let mut staged = kernel.clone();
        applier
            .apply_payload(&mut staged, &Payload::new(late_payload.clone()))
            .expect("lot légitime");
        staged.state_root().0
    };
    let late = Block::sign_and_build(12, kernel.prev_hash(), late_payload, root, 0, &sk(7));
    assert!(
        kernel
            .verify_and_apply(&late, &sk(7).public_key(), &applier)
            .is_err(),
        "V_old ne peut plus signer après la rotation"
    );
    assert_eq!(kernel.height().0, 11);
}

/// Signature de rotation falsifiée portée par un bloc : rejet atomique au
/// chemin `Decided` (le bloc est refusé, la chaîne reste à la hauteur 6).
#[test]
fn rotation_block_with_tampered_multisig_is_rejected() {
    let mut kernel = KernelState::genesis_with_validators((1..=4).map(validator).collect())
        .expect("genesis");

    let mut tx = sign_rotation_tx(1, Some(4), Some(8), &[1, 2, 3]);
    let mut sig = tx.signatures.get(&vid(1)).expect("sig").to_bytes();
    let last = sig.len() - 1;
    sig[last] ^= 0x20;
    tx.signatures.insert(vid(1), Signature::from_bytes(sig));

    let payload = canonical_encode(&tx).expect("encodage");
    let root = {
        let mut staged = kernel.clone();
        staged.apply_rotation(&tx).expect_err("la rotation est invalide");
        staged.state_root().0
    };
    // La racine de l'état non-roté est celle attendue par un bloc refusé :
    // `verify_and_apply` doit échouer (la porte rejette le payload).
    let block = Block::sign_and_build(1, kernel.prev_hash(), payload, root, 0, &sk(1));
    assert!(
        kernel
            .verify_and_apply(&block, &sk(1).public_key(), &RotationApplier)
            .is_err(),
        "rotation multisig falsifiée rejetée au chemin bloc"
    );
    assert_eq!(kernel.height().0, 0, "aucun bloc appliqué");
    assert_eq!(kernel.epoch(), 0);
}
