//! Proptests sur le noyau d'état **concret** ([`State`] avec ses
//! `BTreeMap`/`String` réels) — complément aux preuves Kani sur les helpers
//! purs (cf. README § Vérification formelle).
//!
//! Ce que Kani ne peut pas raisonner symboliquement (collections, chaînes,
//! digests BLAKE3) est couvert ici par des séquences aléatoires
//! d'opérations (64 cas, seed fixe) :
//! - conservation stricte `wh_in_total == wh_out_total + stored_wh` après
//!   chaque opération (y compris les rejets) ;
//! - absence de panic / d'overflow silencieux (arithmétique `checked_*`) ;
//! - idempotence : réémission d'un relevé déjà vu au digest identique =>
//!   `Ignored`, **aucune mutation** (pas de double crédit) ;
//! - rejets **strictement atomiques** : doublon conflictuel, séquence non
//!   croissante, débit supérieur au solde, débordement — l'encodage
//!   canonique de l'état avant/après est strictement identique ;
//! - cohérence de la porte `dedup_gate` (helper prouvé par Kani) avec les
//!   décisions réelles de `State::record_reading` sur états concrets.

use proptest::prelude::*;

use maillon_crypto::{canonical_encode, Hash32};
use maillon_state::{
    checked_credit, dedup_gate, meter_account, AccountId, GateDecision, MeterId, RecordOutcome,
    State, StateError, Wh,
};

/// Configuration proptest : 64 cas, seed fixe (reproductible), aucune
/// persistance d'échec dans le dépôt.
fn prop_config() -> proptest::test_runner::Config {
    proptest::test_runner::Config {
        cases: 64,
        max_shrink_iters: 512,
        failure_persistence: None,
        rng_seed: proptest::test_runner::RngSeed::Fixed(42),
        ..proptest::test_runner::Config::default()
    }
}

/// Montants majoritairement petits (chemins réussis fréquents), parfois
/// grands (débordements / rejets de conservation).
fn wh_amount() -> impl Strategy<Value = u64> {
    prop_oneof![
        8 => 0..1_000_000u64,
        1 => any::<u64>(),
    ]
}

fn digest(seed: u8) -> Hash32 {
    Hash32::from_array([seed; 32])
}

fn meter(i: u8) -> MeterId {
    MeterId(format!("m-{i}"))
}

/// Encodage canonique de l'état (engagement sérialisé complet).
fn encoded(state: &State) -> Vec<u8> {
    canonical_encode(state).expect("encodage canonique de State")
}

/// Invariant de conservation, à vérifier après **chaque** opération.
fn assert_conservation(state: &State) {
    assert_eq!(
        state.wh_in_total(),
        state
            .wh_out_total()
            .checked_add(state.stored_wh())
            .expect("la conservation exclut tout débordement de l'invariant"),
        "conservation wh_in_total == wh_out_total + stored_wh"
    );
    state
        .check_conservation()
        .expect("invariant de conservation du noyau");
}

proptest! {
    #![proptest_config(prop_config())]

    /// Séquence aléatoire de crédits/débits : jamais de panic, résultat
    /// exact (`Ok` ssi l'arithmétique vérifiée réussit), jamais de solde
    /// négatif, tout refus laisse le solde strictement inchangé.
    #[test]
    fn credit_debit_never_panics_exact_and_atomic(
        ops in prop::collection::vec((prop::bool::ANY, wh_amount()), 0..24),
    ) {
        let mut state = State::genesis();
        let account = AccountId("a".into());
        let mut balance: u64 = 0;

        for (is_credit, amount) in ops {
            let before = balance;
            if is_credit {
                let result = state.credit(&account, Wh(amount));
                match checked_credit(before, amount) {
                    Ok(expected) => {
                        result.expect("crédit qui tient dans u64 réussit");
                        balance = expected;
                    }
                    Err(_) => {
                        prop_assert!(matches!(result, Err(StateError::Overflow)));
                        prop_assert_eq!(balance, before, "aucune mutation en cas d'erreur");
                    }
                }
            } else {
                let result = state.debit(&account, Wh(amount));
                if amount <= before {
                    result.expect("débit couvert par le solde réussit");
                    balance = before - amount;
                } else {
                    match result {
                        Err(StateError::InsufficientBalance { available, requested, .. }) => {
                            prop_assert_eq!(available, before);
                            prop_assert_eq!(requested, amount);
                        }
                        other => panic!("débit > solde doit être rejeté, obtenu {other:?}"),
                    }
                    prop_assert_eq!(balance, before, "aucune mutation en cas d'erreur");
                }
            }
            prop_assert_eq!(state.balance(&account).0, balance, "solde exact après opération");
        }
    }

    /// Séquence aléatoire de relevés sur plusieurs compteurs, avec
    /// réémissions immédiates et doublons conflictuels forcés :
    /// conservation à tout instant, idempotence sans mutation, rejets
    /// strictement atomiques (encodage canonique identique avant/après).
    #[test]
    fn record_reading_conserves_idempotent_and_rejections_are_atomic(
        ops in prop::collection::vec(
            (0..3u8, any::<u64>(), wh_amount(), wh_amount(), any::<u8>()),
            0..16,
        ),
    ) {
        // Modèle de test : (meter, seq) -> digest (seed) appliqués.
        let mut applied: std::collections::BTreeMap<(u8, u64), u8> =
            std::collections::BTreeMap::new();
        let mut state = State::genesis();

        for (meter_idx, seq, wh_in, wh_out, seed) in ops {
            let m = meter(meter_idx);
            let d = digest(seed);

            // Vues du pré-état (la porte de production lit l'état AVANT
            // d'appliquer) : couple appliqué ? dernière séquence connue ?
            let before = encoded(&state);
            let prior_seed = applied.get(&(meter_idx, seq)).copied();
            let last_pre = state.meter_seq(&m);

            let outcome = state.record_reading(&m, seq, d, wh_in, wh_out);
            let after = encoded(&state);

            match prior_seed {
                Some(s) if s == seed => {
                    // Réémission identique : Ignored, zéro mutation.
                    assert!(matches!(outcome, Ok(RecordOutcome::Ignored)));
                    prop_assert_eq!(&before, &after, "réémission identique : aucune mutation");
                }
                Some(_) => {
                    // Doublon conflictuel : rejet strictement atomique.
                    assert!(matches!(outcome, Err(StateError::ConflictingDuplicate { .. })));
                    prop_assert_eq!(&before, &after, "doublon conflictuel : aucune mutation");
                }
                None if last_pre >= seq => {
                    // Couple jamais appliqué mais séquence non croissante.
                    assert!(matches!(outcome, Err(StateError::SequenceNotIncreasing { .. })));
                    prop_assert_eq!(&before, &after, "séquence non croissante : aucune mutation");
                }
                None => {
                    // Relevé neuf : appliqué ou rejeté (conservation/débordement),
                    // jamais de panic ni de mutation partielle.
                    match outcome {
                        Ok(RecordOutcome::Applied) => {
                            applied.insert((meter_idx, seq), seed);
                            // Le compte du compteur accumule ses injections.
                            prop_assert!(state.balance(&meter_account(&m)).0 >= wh_in);
                        }
                        Ok(RecordOutcome::Ignored) => {
                            panic!("un relevé neuf ne peut pas être ignoré");
                        }
                        Err(StateError::ConservationBroken { .. } | StateError::Overflow) => {
                            prop_assert_eq!(&before, &after, "rejet conservation/débordement : aucune mutation");
                        }
                        Err(other) => panic!("erreur inattendue pour un relevé neuf : {other:?}"),
                    }
                }
            }

            // Conservation après toute opération (appliquée ou rejetée).
            assert_conservation(&state);

            // Réémission immédiate du même relevé : Ignored, aucune mutation
            // (pas de double crédit), si le premier passage l'a appliquée.
            if applied.get(&(meter_idx, seq)) == Some(&seed) {
                let before_re = encoded(&state);
                let re = state.record_reading(&m, seq, d, wh_in, wh_out);
                assert!(matches!(re, Ok(RecordOutcome::Ignored)), "réémission => Ignored");
                prop_assert_eq!(&encoded(&state), &before_re, "réémission : aucune mutation");
            }

            // Doublon conflictuel forcé (même couple, digest différent) :
            // rejet strictement atomique.
            if applied.contains_key(&(meter_idx, seq)) {
                let before_c = encoded(&state);
                let conflict =
                    state.record_reading(&m, seq, digest(seed.wrapping_add(1)), wh_in, wh_out);
                assert!(matches!(conflict, Err(StateError::ConflictingDuplicate { .. })));
                prop_assert_eq!(&encoded(&state), &before_c, "doublon conflictuel : aucune mutation");
            }
        }
    }

    /// La porte `dedup_gate` (helper prouvé par Kani) prédit exactement les
    /// décisions de `State::record_reading` sur un état concret arbitraire
    /// (hors conservation/débordement, hors périmètre de la porte).
    #[test]
    fn dedup_gate_matches_real_state_decision(
        (meter_idx, seq, seed) in (0..3u8, any::<u64>(), any::<u8>()),
        wh_in in 0..1_000_000u64,
        wh_out in 0..1_000_000u64,
        pre_seq in 1..4u64,
    ) {
        let mut state = State::genesis();
        let m = meter(meter_idx);
        let mut applied: std::collections::BTreeSet<(u8, u64)> = std::collections::BTreeSet::new();

        // Amorce : un premier relevé valide, à séquence connue.
        state
            .record_reading(&m, pre_seq, digest(pre_seq as u8), wh_in, wh_out.min(wh_in))
            .ok();
        applied.insert((meter_idx, pre_seq));

        let seen = applied.contains(&(meter_idx, seq));
        let same_digest = seen && seed == pre_seq as u8;
        let last = state.meter_seq(&m);

        let decision = dedup_gate(seen, same_digest, seq, last);
        let expected = if seen {
            if same_digest {
                GateDecision::Ignored
            } else {
                GateDecision::Conflicting
            }
        } else if seq <= last {
            GateDecision::SequenceNotIncreasing
        } else {
            GateDecision::Apply
        };
        prop_assert_eq!(decision, expected);

        // La méthode réelle confirme la décision.
        match decision {
            GateDecision::Ignored => {
                assert!(matches!(
                    state.record_reading(&m, seq, digest(seed), wh_in, wh_out),
                    Ok(RecordOutcome::Ignored)
                ));
            }
            GateDecision::Conflicting => {
                assert!(matches!(
                    state.record_reading(&m, seq, digest(seed), wh_in, wh_out),
                    Err(StateError::ConflictingDuplicate { .. })
                ));
            }
            GateDecision::SequenceNotIncreasing => {
                assert!(matches!(
                    state.record_reading(&m, seq, digest(seed), wh_in, wh_out),
                    Err(StateError::SequenceNotIncreasing { .. })
                ));
            }
            GateDecision::Apply => {
                // Apply ne garantit le succès que si la conservation le
                // permet : on borne la sortie par l'injection disponible.
                assert!(matches!(
                    state.record_reading(&m, seq, digest(seed), wh_in, wh_out.min(wh_in)),
                    Ok(RecordOutcome::Applied)
                ));
            }
        }
    }
}
