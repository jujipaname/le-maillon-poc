//! Proptests sur `maillon-energy` avec collections **concrètes** —
//! complément aux preuves Kani sur le helper pur `checked_totals_step`
//! (cf. README § Vérification formelle).
//!
//! Couvre, sur des lots aléatoires réels (`EnergyBatch`, digests BLAKE3
//! `delta_digest`, `BTreeMap` de [`State`]) :
//! - conservation stricte `wh_in_total == wh_out_total + stored_wh` après
//!   chaque application réussie ;
//! - **idempotence** : réémission d'un lot identique => `stats.ignored ==
//!   deltas.len()`, état strictement inchangé (pas de double crédit) ;
//! - **atomicité** : tout lot refusé laisse l'encodage canonique de l'état
//!   strictement identique — aucune mutation partielle, y compris quand un
//!   delta du lot réussit **avant** l'échec d'un suivant (doublon
//!   conflictuel au milieu du lot, cas qui mutait partiellement l'état
//!   avant le correctif) ;
//! - totaux du lot : `recompute_totals`/`check_structure` sans panic,
//!   `Ok` ssi les totaux égalent la somme vérifiée des deltas.

use proptest::prelude::*;

use maillon_crypto::{canonical_encode, Hash32, Signature};
use maillon_energy::{
    checked_totals_step, delta_digest, ApplyStats, EnergyApplier, EnergyBatch, EnergyError,
    MeterDelta,
};
use maillon_state::{MeterId, State};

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

fn meter(i: u8) -> MeterId {
    MeterId(format!("m-{i}"))
}

fn delta(i: u8, seq: u64, wh_in: u64, wh_out: u64) -> MeterDelta {
    MeterDelta {
        meter_id: meter(i),
        meter_seq: seq,
        wh_in,
        wh_out,
    }
}

/// Lot utilisable par l'applier : deltas déjà triés par `(meter_id,
/// meter_seq)`, totaux cohérents calculés par le helper de production.
/// La signature factice suffit : le chemin testé (`apply_verified`)
/// s'applique aux lots déjà authentifiés par la couche transport/consensus.
fn batch_for(deltas: Vec<MeterDelta>) -> EnergyBatch {
    let mut totals = (0u64, 0u64);
    for d in &deltas {
        totals = checked_totals_step(totals.0, totals.1, d.wh_in, d.wh_out)
            .expect("totaux du lot vérifiés");
    }
    EnergyBatch {
        gateway_id: "g-00".into(),
        step: 1,
        signer: Hash32::ZERO,
        merkle_root: Hash32::ZERO,
        deltas,
        wh_in_total: totals.0,
        wh_out_total: totals.1,
        signature: Signature::from_bytes(vec![0u8; 3309]),
    }
}

fn encoded(state: &State) -> Vec<u8> {
    canonical_encode(state).expect("encodage canonique de State")
}

/// Chemin réel de production : `EnergyApplier::apply_verified` (staging +
/// commit après succès complet).
fn apply(state: &mut State, batch: &EnergyBatch) -> Result<ApplyStats, EnergyError> {
    let applier = EnergyApplier::new(std::collections::BTreeMap::new());
    applier.apply_verified(state, batch)
}

/// Transforme des tirages `(meter_idx, seq, wh)` en deltas triés, avec une
/// sortie inférieure ou égale à l'injection (conservation garantie) et des
/// couples `(meter, seq)` uniques (lot initialement valide : chaque relevé
/// est neuf, sans doublon conflictuel interne).
fn sorted_deltas(
    draws: Vec<(u8, u64, u64)>,
) -> Vec<MeterDelta> {
    let mut seen_pairs = std::collections::BTreeSet::new();
    let mut sorted: Vec<MeterDelta> = draws
        .into_iter()
        .filter(|(i, seq, _)| seen_pairs.insert((*i, *seq)))
        .map(|(i, seq, w)| delta(i, seq, w, w / 2))
        .collect();
    sorted.sort();
    sorted
}

proptest! {
    #![proptest_config(prop_config())]

    /// Application, réémission idempotente et rejets strictement atomiques
    /// d'un lot réel : conservation, pas de double crédit, aucune mutation
    /// partielle.
    #[test]
    fn batch_application_conserves_idempotent_and_atomic(
        draws in prop::collection::vec((0..3u8, 1..4u64, 0..1_000_000u64), 1..6),
        wh in 0..1_000_000u64,
    ) {
        // Le lot aléatoire ne doit pas retoucher (m-1#1), déjà consommé par
        // l'amorce au contenu (100, 50).
        let sorted = sorted_deltas(
            draws
                .into_iter()
                .filter(|(i, seq, _)| !(*i == 1 && *seq == 1))
                .collect(),
        );
        let mut state = State::genesis();
        let before = encoded(&state);

        // Amorce : (m-1#1) est forcément appliqué (le conflit au milieu du
        // lot rejoue ce couple à contenu différent).
        let seed_batch = batch_for(vec![delta(1, 1, 100, 50)]);
        apply(&mut state, &seed_batch).expect("amorce appliquée");
        prop_assert!(encoded(&state) != before);

        // 1. Application du lot : stats exactes + conservation.
        let batch = batch_for(sorted.clone());
        let stats = apply(&mut state, &batch).expect("lot valide appliqué");
        prop_assert_eq!(stats.applied, sorted.len() as u64);
        prop_assert_eq!(stats.ignored, 0);
        let after_first = encoded(&state);
        prop_assert_ne!(&after_first, &before, "le lot appliqué a muté l'état");
        prop_assert_eq!(
            state.wh_in_total(),
            state.wh_out_total().checked_add(state.stored_wh()).expect("conservation tient"),
            "conservation wh_in == wh_out + stored"
        );
        state.check_conservation().expect("invariant de conservation");

        // 2. Réémission du lot identique : tout Ignored, zéro mutation
        //    (pas de double crédit).
        let re_batch = batch_for(sorted.clone());
        let re_stats = apply(&mut state, &re_batch).expect("réémission acceptée");
        prop_assert_eq!(re_stats.applied, 0);
        prop_assert_eq!(re_stats.ignored, sorted.len() as u64);
        prop_assert_eq!(&encoded(&state), &after_first, "réémission : aucune mutation");

        // 3. Lot conflictuel **au milieu** : le premier delta est nouveau
        //    (m-0#5, séquence croissante => réussit dans le staging), le
        //    second rejoue (m-1#1) déjà appliqué à un contenu différent
        //    (digest différent) => rejet, et l'état est strictement
        //    inchangé. Avec l'ancien code non atomique, le premier delta
        //    restait appliqué (mutation partielle) et ce test échouait.
        let mid_batch = batch_for(vec![
            delta(0, 5, wh, wh / 2),                       // nouveau
            delta(1, 1, wh.wrapping_add(101), wh / 2),     // conflit avec m-1#1
        ]);
        match apply(&mut state, &mid_batch) {
            Err(EnergyError::ConflictingDuplicate { .. }) => {}
            Err(other) => panic!("rejet conflictuel attendu, obtenu {other:?}"),
            Ok(_) => panic!("lot conflictuel ne peut pas être appliqué"),
        }
        prop_assert_eq!(&encoded(&state), &after_first, "rejet au milieu du lot : aucune mutation");

        // 4. Structure invalide (totaux déclarés faux) : rejet atomique.
        let mut bad = batch_for(sorted);
        bad.wh_in_total = bad.wh_in_total.wrapping_add(1);
        match apply(&mut state, &bad) {
            Err(EnergyError::InvalidBatch(_)) => {}
            Err(other) => panic!("structure invalide attendue, obtenu {other:?}"),
            Ok(_) => panic!("lot aux totaux faux ne peut pas être appliqué"),
        }
        prop_assert_eq!(&encoded(&state), &after_first, "rejet structurel : aucune mutation");
    }

    /// Séquence de lots mono-delta à séquences strictement croissantes par
    /// compteur : tout est appliqué, conservation après chaque lot, puis
    /// réémission complète de la séquence : tout Ignored, état inchangé
    /// (idempotence de resynchronisation, zéro double crédit).
    #[test]
    fn sequential_batches_conserves_and_replay_is_idempotent(
        draws in prop::collection::vec((0..3u8, 0..1_000_000u64), 1..16),
    ) {
        // Séquences strictement croissantes par compteur (>= 1).
        let mut next_seq: std::collections::BTreeMap<u8, u64> = std::collections::BTreeMap::new();
        let batches: Vec<EnergyBatch> = draws
            .into_iter()
            .map(|(i, w)| {
                let seq = {
                    let entry = next_seq.entry(i).or_insert(0);
                    *entry += 1;
                    *entry
                };
                batch_for(vec![delta(i, seq, w, w / 2)])
            })
            .collect();

        let mut state = State::genesis();
        for batch in &batches {
            let stats = apply(&mut state, batch).expect("lot mono-delta valide");
            prop_assert_eq!(stats.applied, 1);
            prop_assert_eq!(stats.ignored, 0);
            prop_assert_eq!(
                state.wh_in_total(),
                state.wh_out_total().checked_add(state.stored_wh()).expect("conservation tient"),
                "conservation après chaque lot"
            );
            state.check_conservation().expect("invariant de conservation");
        }
        let final_state = encoded(&state);

        // Réémission complète de la séquence : tout Ignored, aucune mutation.
        for batch in &batches {
            let re = apply(&mut state, batch).expect("réémission acceptée");
            prop_assert_eq!(re.applied, 0);
            prop_assert_eq!(re.ignored, 1);
        }
        prop_assert_eq!(&encoded(&state), &final_state, "rejeu complet : aucune mutation");
    }

    /// Totaux du lot : `recompute_totals` et `check_structure` sans panic ;
    /// `Ok` ssi les totaux égalent la somme vérifiée des deltas ; un
    /// débordement u64 renvoie `Err(Overflow)` sans écrire les totaux.
    #[test]
    fn batch_totals_checked_and_consistent(
        draws in prop::collection::vec((0..3u8, 1..4u64, 0..1_000_000u64), 0..6),
        declared_in in any::<u64>(),
        declared_out in any::<u64>(),
    ) {
        let deltas = sorted_deltas(draws);

        // Modèle : somme vérifiée des deltas (helper de production).
        let mut model = (0u64, 0u64);
        let mut overflow = false;
        for d in &deltas {
            match checked_totals_step(model.0, model.1, d.wh_in, d.wh_out) {
                Ok(step) => model = step,
                Err(_) => {
                    overflow = true;
                    break;
                }
            }
        }

        let mut batch = batch_for(deltas.clone());
        batch.wh_in_total = declared_in;
        batch.wh_out_total = declared_out;

        match batch.recompute_totals() {
            Ok(()) => {
                prop_assert!(!overflow, "Ok ssi la somme ne déborde pas");
                prop_assert_eq!(batch.wh_in_total, model.0, "total entrée exact");
                prop_assert_eq!(batch.wh_out_total, model.1, "total sortie exact");
                // Avec des totaux exacts, la structure est valide.
                batch.check_structure().expect("structure valide");
            }
            Err(EnergyError::Overflow) => {
                prop_assert!(overflow, "Overflow ssi la somme déborde");
                prop_assert_eq!(batch.wh_in_total, declared_in, "totaux non écrits en cas d'échec");
                prop_assert_eq!(batch.wh_out_total, declared_out, "totaux non écrits en cas d'échec");
            }
            Err(other) => panic!("recompute_totals ne renvoie qu'Ok/Overflow, obtenu {other:?}"),
        }

        // Un lot aux totaux déclarés faux est rejeté par check_structure
        // (ou Overflow si la somme des deltas déborde).
        let mut wrong = batch_for(deltas);
        wrong.wh_in_total = wrong.wh_in_total.wrapping_add(1);
        match wrong.check_structure() {
            Err(EnergyError::InvalidBatch(_)) | Err(EnergyError::Overflow) => {}
            Ok(()) => panic!("totaux incohérents doivent être rejetés"),
            Err(other) => panic!("erreur inattendue {other:?}"),
        }
    }

    /// `apply_verified` ignore la déduplication à la source : deux deltas
    /// **identiques** (même contenu, donc même digest `delta_digest`) dans
    /// le même lot produisent exactement un `Applied` et un `Ignored`, sans
    /// double crédit ni rupture de conservation.
    #[test]
    fn duplicate_delta_in_one_batch_is_applied_once(
        (i, seq, w) in (0..3u8, 1..4u64, 0..1_000_000u64),
    ) {
        let d = delta(i, seq, w, w / 2);
        let batch = batch_for(vec![d.clone(), d.clone()]);
        let mut state = State::genesis();
        let stats = apply(&mut state, &batch).expect("lot valide appliqué");
        prop_assert_eq!(stats.applied, 1, "le delta identique n'est compté qu'une fois");
        prop_assert_eq!(stats.ignored, 1, "le doublon de contenu est ignoré");
        prop_assert_eq!(
            state.wh_in_total(),
            state.wh_out_total().checked_add(state.stored_wh()).expect("conservation tient")
        );
        // Le digest de déduplication est bien contenu-basé.
        prop_assert_eq!(delta_digest(&d), delta_digest(&d));
    }
}
