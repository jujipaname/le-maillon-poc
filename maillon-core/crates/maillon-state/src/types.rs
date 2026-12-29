//! Types entiers et identifiants du noyau d'état.
//!
//! Tous les types sont des newtypes transparents (sérialisation canonique
//! postcard) : aucun flottant, arithmétique vérifiée côté [`State`].

use maillon_crypto::Hash32;
use serde::{Deserialize, Serialize};

/// Montant générique (u64).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Amount(pub u64);

/// Énergie en wattheures (u64).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Wh(pub u64);

/// Hauteur de bloc (u64, commence à 1 ; 0 = genesis).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Height(pub u64);

/// Horodatage en secondes (i64, peut précéder l'époque).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Timestamp(pub i64);

/// Racine d'état : `BLAKE3(encodage canonique de l'état trié)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct StateRoot(pub Hash32);

/// Identifiant de compteur d'énergie (chaîne canonique, ex. `m-01`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MeterId(pub String);

/// Identifiant de compte Wh (chaîne canonique, ex. `act/m-01`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AccountId(pub String);

/// Hash de bloc (`BlockHash` = `Hash32` du bloc canonique complet).
pub type BlockHash = Hash32;

/// Compte associé à un compteur d'énergie (règle d'adressage du noyau).
pub fn meter_account(meter: &MeterId) -> AccountId {
    AccountId(format!("act/{}", meter.0))
}

/// Résultat de l'enregistrement d'un relevé : appliqué ou ignoré (doublon
/// idempotent au digest identique).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordOutcome {
    /// Relevé appliqué (première occurrence).
    Applied,
    /// Relevé ignoré sans mutation (déjà vu avec le même digest).
    Ignored,
}

impl RecordOutcome {
    /// `true` si le relevé a été ignoré (idempotence).
    pub fn is_ignored(&self) -> bool {
        matches!(self, RecordOutcome::Ignored)
    }
}
