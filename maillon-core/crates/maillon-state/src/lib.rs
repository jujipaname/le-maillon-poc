//! maillon-state — noyau d'état déterministe P1 (plan §2).
//!
//! Contenu :
//! - types entiers [`Amount`], [`Wh`], [`Height`], [`Timestamp`], [`StateRoot`]
//!   et identifiants [`MeterId`], [`AccountId`], [`BlockHash`] ;
//! - [`State`] ordonné (`BTreeMap`) : soldes Wh, séquences par compteur,
//!   vus `(meter_id, meter_seq) -> digest`, agrégats énergie, hauteur ;
//!   `state_root = BLAKE3(encodage canonique de l'état trié)` ;
//! - [`Block`] déterministe chaîné et signé ML-DSA-65 ;
//! - journal append-only d'enregistrements hachés BLAKE3
//!   (`prev_hash` + `record_hash`) et snapshot atomique (`tmp` + `rename`),
//!   reprise à froid par rejeu complet vérifié ([`open_and_verify`]) ;
//! - trait [`PayloadApplier`] : permet au futur adaptateur BFT (vague B) —
//!   et à `maillon-energy` — d'appliquer un payload déjà ordonné/finalisé,
//!   sans que ce crate ne dépende de Malachite ou du module énergie.
//!
//! Règles : aucun flottant, arithmétique vérifiée (`checked_*`), aucun accès
//! réseau, `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]
#![deny(trivial_casts, trivial_numeric_casts)]

mod block;
mod journal;
mod state;
mod types;

#[cfg(kani)]
mod proofs;

pub use block::{Block, BLOCK_HEADER_DOMAIN, BLOCK_HASH_DOMAIN};
pub use journal::{
    open_and_verify, write_snapshot, Journal, JournalRecord, Payload, PayloadApplier,
    JOURNAL_DIR_NAME, SNAPSHOT_FILE_NAME,
};
pub use state::{
    checked_credit, checked_debit, dedup_gate, record_reading_arithmetic, GateDecision, Insufficient,
    State,
};
pub use types::{
    AccountId, Amount, BlockHash, Height, MeterId, RecordOutcome, StateRoot, Timestamp, Wh,
    meter_account,
};

use maillon_crypto::CryptoError;
use thiserror::Error;

/// Erreurs du noyau d'état.
#[derive(Debug, Error)]
pub enum StateError {
    /// Encodage/décodage canonique invalide.
    #[error("encodage canonique invalide : {0}")]
    Encoding(#[from] CryptoError),

    /// Débit supérieur au solde : jamais de solde négatif.
    #[error("solde insuffisant pour {account} : disponible {available}, demandé {requested}")]
    InsufficientBalance {
        /// Compte concerné.
        account: String,
        /// Solde disponible (Wh).
        available: u64,
        /// Montant demandé (Wh).
        requested: u64,
    },

    /// Dépassement d'entier (u64) détecté par l'arithmétique vérifiée.
    #[error("dépassement d'entier non signé (u64)")]
    Overflow,

    /// Conservation rompue : consommation supérieure au stock disponible.
    #[error(
        "conservation rompue : wh_in_total={wh_in_total}, wh_out_total={wh_out_total}, \
         l'opération dépasserait le stock disponible"
    )]
    ConservationBroken {
        /// Total Wh injectés.
        wh_in_total: u64,
        /// Total Wh sortis.
        wh_out_total: u64,
    },

    /// `(meter_id, meter_seq)` déjà vu avec un contenu différent.
    #[error(
        "doublon conflictuel : {meter}#{seq} déjà consommé avec un digest différent"
    )]
    ConflictingDuplicate {
        /// Identifiant du compteur.
        meter: String,
        /// Séquence du compteur.
        seq: u64,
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

    /// Chaînage invalide (hauteur ou hash parent).
    #[error(
        "chaînage invalide : hauteur attendue {expected_height}, parent attendu {expected_parent}, \
         bloc annonce hauteur {got_height} et parent {got_parent}"
    )]
    ChainMismatch {
        /// Hauteur attendue d'après l'état courant.
        expected_height: u64,
        /// Hash parent attendu d'après l'état courant.
        expected_parent: String,
        /// Hauteur annoncée par le bloc.
        got_height: u64,
        /// Hash parent annoncé par le bloc.
        got_parent: String,
    },

    /// Signature ML-DSA-65 du bloc invalide.
    #[error("signature de bloc invalide")]
    BadSignature,

    /// `payload_root` ne correspond pas au payload canonique.
    #[error("payload_root invalide : le payload ne correspond pas à son hash")]
    PayloadRootMismatch {
        /// Hash attendu (BLAKE3 du payload canonique).
        expected: String,
        /// Hash annoncé par le bloc.
        got: String,
    },

    /// `state_root` du bloc ne correspond pas à l'état après application.
    #[error("state_root du bloc invalide : attendu {expected}, obtenu {got}")]
    StateRootMismatch {
        /// Racine recalculée après application du payload.
        expected: String,
        /// Racine annoncée par le bloc.
        got: String,
    },

    /// Payload applicatif refusé par la couche applicative.
    #[error("payload applicatif invalide : {0}")]
    InvalidPayload(String),

    /// Signataire absent du jeu de clés de confiance.
    #[error("signataire inconnu : {0}")]
    UnknownSigner(String),

    /// Journal corrompu (hash, chaînage, longueur ou canonique).
    #[error("journal corrompu : {0}")]
    CorruptedJournal(String),

    /// Snapshot incohérent avec le rejeu du journal.
    #[error("snapshot incohérent : {0}")]
    SnapshotMismatch(String),

    /// Erreur système de fichiers.
    #[error("E/S : {0}")]
    Io(#[from] std::io::Error),
}
