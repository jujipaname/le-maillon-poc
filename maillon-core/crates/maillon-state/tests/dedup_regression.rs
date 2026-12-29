//! Test de régression déterministe — décisions de déduplication de
//! `State::record_reading` sur un état concret (cas minimal) :
//!
//! 1. premier relevé `(m-0, 1)` au digest A => `Applied` ;
//! 2. même couple au digest B (contenu différent) => `ConflictingDuplicate`,
//!    et l'état est strictement inchangé ;
//! 3. réémission au digest A => `Ignored`, état strictement inchangé
//!    (pas de double crédit).
//!
//! Les mêmes règles sont vérifiées aléatoirement dans
//! `tests/proptests_state.rs` ; ce fichier fixe le cas minimal.

use maillon_crypto::{canonical_encode, Hash32};
use maillon_state::{MeterId, RecordOutcome, State, StateError};

fn digest(seed: u8) -> Hash32 {
    Hash32::from_array([seed; 32])
}

fn encoded(state: &State) -> Vec<u8> {
    canonical_encode(state).expect("encodage canonique de State")
}

#[test]
fn record_reading_dedup_decisions_on_concrete_state() {
    let mut state = State::genesis();
    let m = MeterId("m-0".into());
    let wh_in = 11_749_543_190_355_078_773; // tient dans u64

    // 1. Premier relevé : appliqué.
    let outcome = state.record_reading(&m, 1, digest(0), wh_in, 0);
    assert!(matches!(outcome, Ok(RecordOutcome::Applied)));
    assert_eq!(state.meter_seq(&m), 1);
    let after_apply = encoded(&state);

    // 2. Même couple, digest différent : rejet strictement atomique.
    let before = encoded(&state);
    let conflict = state.record_reading(&m, 1, digest(1), wh_in, 0);
    assert!(matches!(conflict, Err(StateError::ConflictingDuplicate { .. })));
    assert_eq!(encoded(&state), before, "doublon conflictuel : aucune mutation");

    // 3. Réémission au digest identique : Ignored, aucune mutation.
    let re = state.record_reading(&m, 1, digest(0), wh_in, 0);
    assert!(matches!(re, Ok(RecordOutcome::Ignored)));
    assert_eq!(encoded(&state), after_apply, "réémission : aucune mutation");
    assert_eq!(state.wh_in_total(), wh_in, "pas de double crédit");
}
