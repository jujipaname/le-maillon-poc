//! maillon-gemma-bridge (chantier 3) — pont comportemental Gemma 4 →
//! **binaire réel `maillon-cli`**.
//!
//! - [`planner::Planner`] / [`planner::LlmBackend`] : traits de décision et
//!   de transport ;
//! - [`mock::MockPlanner`] : mock LLM déterministe (CI, `--dry-run`) ;
//! - [`openai::OpenAiCompatPlanner`] : Gemma 4 réel via un serveur
//!   OpenAI-compatible (aucun réseau dans `cargo test` par défaut) ;
//! - [`runner::MaillonCliRunner`] : exécution du vrai binaire
//!   (`std::process::Command`, stdout/stderr capturés, code retour jamais
//!   masqué, timeout + kill) ;
//! - [`scenarios`] : 4 scénarios progressifs (`load-ramp`,
//!   `gateway-outage-resync`, `bft-node-failover`, `validator-rotation`)
//!   avec vérifications réelles des métriques JSON ;
//! - [`report`] : rapport JSON complet (décisions, argv, durées, checks,
//!   erreurs) ;
//! - [`bridge::Bridge`] : orchestration + écriture du rapport.
//!
//! Règles : `#![forbid(unsafe_code)]`, aucun appel réseau dans `cargo test`
//! par défaut, aucun secret en clair (clé API lue depuis une variable
//! d'environnement, jamais journalisée).

#![forbid(unsafe_code)]
#![deny(trivial_casts, trivial_numeric_casts)]

pub mod bridge;
pub mod error;
pub mod mock;
pub mod openai;
pub mod planner;
pub mod report;
pub mod runner;
pub mod scenarios;

pub use bridge::{Bridge, BridgeOptions};
pub use error::BridgeError;
pub use planner::{Action, LlmBackend, Planner, ScenarioState};
pub use report::BridgeReport;
pub use runner::MaillonCliRunner;
pub use scenarios::{
    ALL_SCENARIOS, FAST_SCENARIOS, GATEWAY_OUTAGE_RESYNC, LOAD_RAMP, BFT_NODE_FAILOVER,
    VALIDATOR_ROTATION,
};
