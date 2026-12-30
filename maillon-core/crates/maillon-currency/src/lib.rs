//! maillon-currency — socle monnaie locale P1 (mode test, sans euros réels).
//!
//! Contenu :
//! - types [`Units`] (micro-MDS, 1 MDS = [`UNITS_PER_MDS`]), [`Role`],
//!   identifiants [`TrancheId`]/[`TxId`] et tranches datées [`Tranche`] ;
//! - transactions signées ML-DSA-65 [`CurrencyTx`] (domaines dédiés
//!   [`TX_DOMAIN`]/[`TX_ID_DOMAIN`]), identifiant canonique [`tx_id_of`] ;
//! - helpers purs prouvés par Kani : [`carence_gate`], [`unlock_time`],
//!   [`net_amount`] ([`mul_bps`] reste hors Kani : multiplication 64×64
//!   symbolique saturant CBMC — couvert par tests unitaires + proptest) ;
//! - grand livre déterministe [`CurrencyLedger`] : tranches datées FIFO,
//!   carence, frais en points de base, application atomique (staging) et
//!   racine propre [`LEDGER_ROOT_DOMAIN`].
//!
//! Règles : aucun flottant, arithmétique vérifiée (`checked_*`), aucun
//! accès réseau, `#![forbid(unsafe_code)]`, encodage canonique postcard +
//! BLAKE3 via `maillon-crypto`, signatures ML-DSA-65 via `maillon-crypto`.

#![forbid(unsafe_code)]
#![deny(trivial_casts, trivial_numeric_casts)]

mod helpers;
mod ledger;
mod scenario;
mod types;
mod tx;

#[cfg(kani)]
mod proofs;

pub use helpers::{
    carence_gate, mul_bps, net_amount, unlock_time, BPS_DENOMINATOR, CarenceDecision,
};
pub use ledger::{
    CurrencyContent, CurrencyLedger, LedgerAccount, LedgerEffect, DEFAULT_FEE_BPS,
    LEDGER_ROOT_DOMAIN,
};
pub use types::{Role, Tranche, TrancheId, TxId, Units, UNITS_PER_MDS};
pub use scenario::{run_currency_ong, CurrencyMetrics};
pub use tx::{tx_id_of, CurrencyTx, CurrencyTxKind, TxBody, TX_DOMAIN, TX_ID_DOMAIN};

use thiserror::Error;

/// Erreurs du socle monnaie locale.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CurrencyError {
    /// Compte absent du grand livre (émetteur ou destinataire).
    #[error("compte inconnu : {0}")]
    UnknownAccount(String),
    /// Signature ML-DSA-65 du corps invalide (corps altéré ou mauvaise clé).
    #[error("signature de transaction invalide")]
    InvalidSignature,
    /// Nonce séquentiel non attendu (rejeu ou transaction manquante).
    #[error("nonce invalide : attendu {expected}, obtenu {got}")]
    NonceMismatch {
        /// Nonce attendu par le grand livre.
        expected: u64,
        /// Nonce porté par la transaction.
        got: u64,
    },
    /// Montant nul interdit.
    #[error("montant nul interdit")]
    ZeroAmount,
    /// Transfert vers soi-même interdit.
    #[error("transfert vers soi-même interdit")]
    SelfTransfer,
    /// Solde total insuffisant (carence incluse).
    #[error("solde insuffisant : disponible {available}, demandé {requested}")]
    InsufficientBalance {
        /// Solde total disponible (tranches débloquées + verrouillées).
        available: u64,
        /// Montant demandé.
        requested: u64,
    },
    /// Part demandée couverte seulement par des tranches verrouillées
    /// (carence : reconversion refusée, paiement local autorisé).
    #[error("part verrouillée (carence) : éligible {eligible}, demandé {requested}")]
    LockedBalance {
        /// Part débloquée (carence passée).
        eligible: u64,
        /// Montant demandé.
        requested: u64,
    },
    /// Émission par un compte non `Association`.
    #[error("émission non autorisée pour {0}")]
    UnauthorizedMint(String),
    /// Compte déjà enregistré dans le grand livre.
    #[error("compte déjà enregistré : {0}")]
    DuplicateAccount(String),
    /// Durée de carence négative.
    #[error("durée de carence invalide (négative) : {0}")]
    InvalidLockDuration(i64),
    /// Points de base supérieurs au dénominateur (`BPS_DENOMINATOR`).
    #[error("frais en points de base invalides : {0}")]
    InvalidFeeBps(u64),
    /// Dépassement d'entier détecté par l'arithmétique vérifiée.
    #[error("dépassement d'entier (u64/i64)")]
    Overflow,
    /// Invariant de conservation rompu (ne doit jamais se produire).
    #[error("conservation rompue : minted_total != Σ soldes + burned_total")]
    ConservationBroken,
}
