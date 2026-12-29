//! Types de base de la monnaie locale : unités (micro-MDS), rôles,
//! identifiants et tranches datées.
//!
//! Règles : aucun flottant, arithmétique vérifiée côté grand livre
//! ([`crate::ledger`]), encodage canonique postcard (transparence serde).

use serde::{Deserialize, Serialize};

/// Montant en unités (micro-MDS) : 1 MDS = [`UNITS_PER_MDS`] unités.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Units(pub u64);

/// 1 MDS = 1 000 000 unités (6 décimales, comme le P0).
pub const UNITS_PER_MDS: u64 = 1_000_000;

/// Rôle d'un compte : seuls les comptes [`Role::Association`]
/// (trésorerie/émetteur ONG) peuvent émettre (`Mint`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Role {
    /// Citoyen (portefeuille simple).
    Citizen,
    /// Commerçant local (paiements + reconversion).
    Merchant,
    /// Association émettrice (trésorerie, `Mint` autorisé).
    Association,
}

/// Identifiant de tranche (chaîne canonique : `"{tx_id}:0"`, `"{id}:rest:{tx_id}"`,
/// `"{tx_id}:out:{index}"`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TrancheId(pub String);

/// Identifiant de transaction : hex de `BLAKE3(hash_domain(TX_ID_DOMAIN, corps))`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TxId(pub String);

/// Tranche datée d'un solde : montant émis à `minted_at_ms`, débloqué
/// à partir de `unlock_at_ms` (carence). L'ordre FIFO est
/// `(unlock_at_ms, minted_at_ms, id)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tranche {
    /// Identifiant de la tranche.
    pub id: TrancheId,
    /// Montant restant de la tranche.
    pub amount: Units,
    /// Horodatage d'émission (ms, epoch Unix).
    pub minted_at_ms: i64,
    /// Horodatage de déblocage (ms, epoch Unix) : carence.
    pub unlock_at_ms: i64,
    /// Transaction d'émission d'origine (traçabilité des métadonnées).
    pub origin_tx_id: TxId,
}
