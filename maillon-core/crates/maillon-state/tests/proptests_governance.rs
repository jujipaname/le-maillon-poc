//! Proptests Chantier 1 — atomicité et garde-fous de la rotation multisig
//! sur le noyau d'état **concret** (complément au harnais Kani pur
//! `rotation_gate`, cf. `src/proofs.rs`).
//!
//! Séquences aléatoires de transactions de rotation (64 cas, seed fixe) :
//! - tout rejet (epoch cible incorrecte, retrait inconnu, ajout déjà présent,
//!   seuil insuffisant, signature falsifiée, transaction sans effet) est
//!   **strictement atomique** : encodage canonique de l'état identique
//!   avant/après ;
//! - toute application réussie passe exactement `epoch += 1`, met à jour
//!   l'ensemble actif, ne touche ni les soldes ni les totaux Wh, et enregistre
//!   l'historique de rotation ;
//! - le rejeu d'une transaction déjà appliquée est rejeté (protection par
//!   epoch).

use std::collections::BTreeMap;

use maillon_crypto::{canonical_encode, SecretKey};
use proptest::prelude::*;

use maillon_state::{
    quorum_threshold_for, AccountId, RotationContent, RotationTx, State, StateError, Validator,
    ValidatorId, Wh, ROTATION_DOMAIN,
};

fn prop_config() -> proptest::test_runner::Config {
    proptest::test_runner::Config {
        cases: 64,
        max_shrink_iters: 512,
        failure_persistence: None,
        rng_seed: proptest::test_runner::RngSeed::Fixed(42),
        ..proptest::test_runner::Config::default()
    }
}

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

fn encoded(state: &State) -> Vec<u8> {
    canonical_encode(state).expect("encodage canonique de State")
}

proptest! {
    #![proptest_config(prop_config())]

    /// Rotation aléatoire : décision exacte (modèle reproduisant la porte
    /// `rotation_gate` prouvée par Kani), atomicité stricte des rejets et
    /// effets exacts des applications réussies.
    #[test]
    fn rotation_is_atomic_and_exact(
        n in 3u8..=7,
        target_delta in 0u8..=2,          // 0: en retard, 1: correcte, 2: trop loin
        remove_kind in 0u8..=2,           // 0: connu, 1: inconnu, 2: aucun
        add_kind in 0u8..=2,              // 0: nouveau, 1: déjà actif, 2: aucun
        sig_count in 0usize..=7,
        tamper in prop::bool::ANY,
        balance in 0..1_000_000u64,
    ) {
        let seeds: Vec<u8> = (1..=n).collect();
        let mut state =
            State::genesis_with_validators(seeds.iter().copied().map(validator).collect())
                .expect("genesis avec validateurs");
        let account = AccountId("act/a".into());
        state.credit(&account, Wh(balance)).expect("crédit de test");

        let before = encoded(&state);
        let (wh_in, wh_out, stored) =
            (state.wh_in_total(), state.wh_out_total(), state.stored_wh());

        // --- Construction de la transaction --------------------------------
        let target = target_delta as u64; // genesis epoch 0 : correcte = 1
        let remove = match remove_kind {
            0 => Some(vid(n)),    // dernier validateur : connu
            1 => Some(vid(99)),   // inconnu
            _ => None,
        };
        let add = match add_kind {
            0 => Some(validator(20 + n)), // nouveau
            1 => Some(validator(1)),      // déjà actif
            _ => None,
        };
        let removes_known = remove_kind != 1;
        let adds_new = add_kind == 0;
        let content = RotationContent {
            target_epoch: target,
            remove_validator: remove,
            add_validator: add,
        };

        // Signataires : les `sig_count` premiers validateurs actifs.
        let mut signatures: BTreeMap<ValidatorId, _> = BTreeMap::new();
        let bytes = maillon_crypto::canonical_encode(&content).expect("encodage");
        for &s in seeds.iter().take(sig_count) {
            signatures.insert(vid(s), key(s).sign(ROTATION_DOMAIN, &bytes));
        }
        let tampered = tamper && !signatures.is_empty();
        if tampered {
            let signer = vid(seeds[0]);
            let mut sig = signatures.get(&signer).expect("sig").to_bytes();
            let last = sig.len() - 1;
            sig[last] ^= 0x20;
            signatures.insert(signer, maillon_crypto::Signature::from_bytes(sig));
        }
        let tx = RotationTx { content, signatures };

        // --- Modèle attendu (porte exacte, ordre de production) ------------
        let sig_count_u = if tampered { sig_count.min(1) } else { sig_count } as u64;
        let expected = if tampered {
            Err("bad_signature")
        } else if target_delta != 1 {
            Err("bad_epoch")
        } else if remove_kind == 2 && add_kind == 2 {
            Err("no_change")
        } else if !removes_known {
            Err("unknown_removal")
        } else if !adds_new && add_kind == 1 {
            Err("duplicate_addition")
        } else if sig_count_u < quorum_threshold_for(n as usize) {
            Err("insufficient")
        } else {
            Ok(())
        };

        let result = state.apply_rotation(&tx);

        match expected {
            Err(kind) => {
                let ok = match (kind, &result) {
                    ("bad_signature", Err(StateError::RotationBadSignature(_)))
                    | ("bad_epoch", Err(StateError::RotationTargetEpoch { .. }))
                    | ("no_change", Err(StateError::RotationNoChange))
                    | ("unknown_removal", Err(StateError::RotationUnknownRemoval(_)))
                    | ("duplicate_addition", Err(StateError::RotationDuplicateAddition(_)))
                    | ("insufficient", Err(StateError::RotationInsufficientSignatures { .. })) => true,
                    _ => false,
                };
                prop_assert!(ok, "rejet attendu {kind}, obtenu {:?}", result);
                prop_assert_eq!(&encoded(&state), &before, "rejet strictement atomique");
                prop_assert_eq!(state.epoch(), 0, "epoch inchangée au rejet");
            }
            Ok(()) => {
                result.expect("rotation attendue valide");
                prop_assert_eq!(state.epoch(), 1, "epoch + 1 exactement");
                match remove_kind {
                    0 => prop_assert!(!state.is_validator(&vid(n)), "V_old retiré"),
                    _ => {}
                }
                match add_kind {
                    0 => {
                        prop_assert!(state.is_validator(&vid(20 + n)), "V_new ajouté");
                        let expected_pk = key(20 + n).public_key();
                        prop_assert_eq!(
                            state.validator(&vid(20 + n)).expect("V_new").as_bytes(),
                            expected_pk.as_bytes(),
                            "clé de V_new enregistrée"
                        );
                    }
                    _ => {}
                }
                prop_assert_eq!(state.balance(&account), Wh(balance), "solde inchangé");
                prop_assert_eq!(state.wh_in_total(), wh_in, "wh_in_total inchangé");
                prop_assert_eq!(state.wh_out_total(), wh_out, "wh_out_total inchangé");
                prop_assert_eq!(state.stored_wh(), stored, "stored_wh inchangé");
                state.check_conservation().expect("conservation intacte");

                // Le rejeu de la même transaction est rejeté (epoch consommée).
                let after = encoded(&state);
                prop_assert!(matches!(
                    state.apply_rotation(&tx),
                    Err(StateError::RotationTargetEpoch { .. })
                ), "rejeu rejeté");
                prop_assert_eq!(&encoded(&state), &after, "rejeu sans mutation");

                // L'ensemble genesis reste reconstituable.
                let genesis_ids: Vec<u8> = seeds.clone();
                let expected_set: BTreeMap<ValidatorId, _> = genesis_ids
                    .iter()
                    .map(|&k| (vid(k), key(k).public_key()))
                    .collect();
                prop_assert_eq!(state.validator_set_at_epoch(0), Some(expected_set));
            }
        }
    }
}
