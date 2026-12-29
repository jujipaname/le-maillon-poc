//! maillon-bft — vague B : mode **Village BFT** du noyau P1.
//!
//! Branche le MÊME noyau d'état ([`maillon_state::State`] +
//! [`maillon_energy::EnergyApplier`]) sur le **vrai runtime de consensus
//! Malachite 0.5.0** (moteur `informalsystems-malachitebft-engine` + réseau
//! libp2p, signatures ML-DSA-65), sans contourner le consensus :
//!
//! - [`scenario`] : source déterministe des [`maillon_energy::EnergyBatch`]
//!   du scénario `energy_microgrid` (12 compteurs, 2 passerelles, 24 pas →
//!   **48 lots**), identique sur tous les nœuds (graines fixes, même formule
//!   que le mode Site Isolé) ;
//! - [`apply`] : le chemin d'application exact utilisé au `Decided` d'un
//!   bloc BFT : décode un payload canonique, le vérifie via
//!   `maillon-energy` (structure + signature de passerelle ML-DSA-65) puis
//!   l'applique au noyau d'état de manière idempotente. Un payload invalide
//!   ou une signature invalide n'est **jamais** appliqué ;
//! - [`parts`] : transport du payload dans les vraies parties de proposition
//!   Malachite (`ProposalData`, chunks u64) signées ML-DSA-65 par le
//!   proposeur — aucun contournement du consensus ;
//! - [`status`] : état publié par chaque nœud (hauteur, `state_root`,
//!   totaux, conservation, déduplication) pour le rapport E2E ;
//! - [`state`]/[`app`]/[`node`]/[`store`] : application Malachite (pattern
//!   `TestContext`/`MlDsa65Provider`/`ProtobufCodec`, app-channel) — binaire
//!   `maillon-bft-node` (CLI `testnet`/`init`/`start`) ;
//! - [`e2e`] : orchestration du scénario E2E réel 4 validateurs localhost
//!   (résilience 3/4 puis 2/4, reprise ValueSync, rejets) + métriques JSON.
//!
//! Règles : aucune logique d'état métier hors appel au noyau
//! `maillon-state`/`maillon-energy` ; transport Malachite/libp2p 100 % réel.

#![forbid(unsafe_code)]
#![deny(trivial_casts, trivial_numeric_casts)]

pub mod apply;
pub mod e2e;
pub mod epoch;
pub mod parts;
pub mod scenario;
pub mod status;

mod app;
pub mod config;
mod metrics;
pub mod node;
mod state;
mod store;
mod streaming;

pub use config::{load_config, Config};
pub use node::App;

use thiserror::Error;

/// Erreurs du crate `maillon-bft`.
#[derive(Debug, Error)]
pub enum BftError {
    /// Scénario déterministe invalide ou clé absente.
    #[error("scénario BFT invalide : {0}")]
    Scenario(String),

    /// Erreur du module énergie.
    #[error("énergie : {0}")]
    Energy(#[from] maillon_energy::EnergyError),

    /// Erreur de crypto.
    #[error("crypto : {0}")]
    Crypto(#[from] maillon_crypto::CryptoError),

    /// E/S.
    #[error("E/S : {0}")]
    Io(#[from] std::io::Error),

    /// JSON.
    #[error("JSON : {0}")]
    Json(#[from] serde_json::Error),

    /// Orchestration E2E (processus, réseau, assertions de scénario).
    #[error("E2E : {0}")]
    E2e(String),
}
