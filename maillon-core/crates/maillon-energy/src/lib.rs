//! maillon-energy — module énergie P1 (plan §3).
//!
//! Contenu :
//! - [`MeterReading`] : relevé canonique signé ML-DSA-65 par le compteur
//!   (`READING_DOMAIN`, encodage canonique postcard, entiers uniquement) ;
//! - [`MeterDelta`] : forme compacte on-chain ; digest de déduplication
//!   contenu-basé ([`delta_digest`]) ;
//! - [`EnergyBatch`] : lot par passerelle et par pas — racine Merkle BLAKE3
//!   des relevés signés (feuilles triées par `(meter_id, meter_seq)`),
//!   totaux, signature ML-DSA-65 de la passerelle ;
//! - [`Gateway`] : vérification des relevés (signature, séquence strictement
//!   croissante, déduplication idempotente), scellement d'un lot unique par
//!   pas et génération de **preuves d'inclusion** vérifiables par
//!   `maillon-crypto` ([`verify_batch_inclusion`]) ;
//! - [`EnergyApplier`] : application d'un lot au noyau [`State`] via le trait
//!   `PayloadApplier` — utilisé aussi bien par le mode Site Isolé que par le
//!   futur adaptateur BFT (vague B). Réémission d'un lot identique =>
//!   idempotente, zéro double crédit.
//!
//! Règles : aucun flottant, arithmétique vérifiée, conservation stricte
//! `wh_in_total == wh_out_total + stored_wh`.

#![forbid(unsafe_code)]
#![deny(trivial_casts, trivial_numeric_casts)]

mod applier;
mod batch;
mod gateway;
mod reading;

#[cfg(kani)]
mod proofs;

pub use applier::{ApplyStats, EnergyApplier};
pub use batch::{
    checked_totals_step, energy_leaf, verify_batch_inclusion, EnergyBatch, SealedBatch,
    BATCH_DOMAIN, ENERGY_LEAF_DOMAIN,
};
pub use gateway::Gateway;
pub use reading::{
    delta_digest, MeterDelta, MeterReading, READING_DIGEST_DOMAIN, READING_DOMAIN,
};

use thiserror::Error;

/// Erreurs du module énergie.
#[derive(Debug, Error)]
pub enum EnergyError {
    /// Signature ML-DSA-65 invalide (compteur ou passerelle).
    #[error("signature invalide ({context})")]
    InvalidSignature {
        /// Description du signataire attendu.
        context: String,
    },

    /// `meter_seq` non strictement croissante pour ce compteur.
    #[error("séquence non strictement croissante pour {meter} : attendu > {last}, obtenu {got}")]
    SequenceNotIncreasing {
        /// Identifiant du compteur.
        meter: String,
        /// Dernière séquence connue.
        last: u64,
        /// Séquence reçue.
        got: u64,
    },

    /// `(meter_id, meter_seq)` déjà consommé avec un contenu différent.
    #[error("doublon conflictuel : {meter}#{seq} déjà consommé avec un contenu différent")]
    ConflictingDuplicate {
        /// Identifiant du compteur.
        meter: String,
        /// Séquence du compteur.
        seq: u64,
    },

    /// Lot énergétique structurellement invalide.
    #[error("lot énergétique invalide : {0}")]
    InvalidBatch(String),

    /// Relevé structurellement invalide.
    #[error("relevé invalide : {0}")]
    InvalidReading(String),

    /// Passerelle absente du jeu de clés de confiance.
    #[error("passerelle inconnue : {0}")]
    UnknownSigner(String),

    /// Conservation rompue (transmise par le noyau d'état).
    #[error("conservation rompue")]
    ConservationBroken,

    /// Dépassement d'entier (u64) détecté lors d'une agrégation de totaux
    /// (`recompute_totals`, `check_structure`, scellement d'un lot).
    #[error("dépassement d'entier non signé (u64)")]
    Overflow,

    /// Erreur d'encodage canonique.
    #[error("encodage canonique invalide : {0}")]
    Encoding(#[from] maillon_crypto::CryptoError),

    /// Autre erreur du noyau d'état.
    #[error("erreur d'état : {0}")]
    State(String),
}
