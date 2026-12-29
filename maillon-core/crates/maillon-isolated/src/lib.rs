//! maillon-isolated — mode Site Isolé P1 (plan §4).
//!
//! Un seul processus : registre de blocs chaînés signés ML-DSA-65 + BLAKE3,
//! aucun moteur BFT. La comptabilité et la déduplication passent par le même
//! `maillon-energy` / `maillon-state` que le futur mode BFT (vague B) : la
//! vague B branchera un adaptateur Malachite qui appellera exactement les
//! mêmes `EnergyApplier` / `State::verify_and_apply`.
//!
//! Scénario `energy_microgrid` : 12 compteurs (6 producteurs, 6 consommateurs),
//! 2 passerelles, 24 pas de 15 min simulées, coupure de 2 pas sur une
//! passerelle, resynchronisation avec réémission volontaire d'un paquet.
//!
//! Règles : aucun flottant dans les calculs (les métriques sont en u64 /
//! pourmille), `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]
#![deny(trivial_casts, trivial_numeric_casts)]

mod scenario;

pub use scenario::{
    run_energy_microgrid, verify_state, IsolatedError, IsolatedMetrics, ScenarioConfig,
    ScenarioReport, VerifyReport, GATEWAY_SEEDS, METERS_PER_GATEWAY, METER_SEEDS, OUTAGE_GATEWAY,
    OUTAGE_STEPS, STEP_SECONDS,
};
