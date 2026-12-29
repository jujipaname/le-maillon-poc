//! Transactions monnaie locale signées ML-DSA-65 : corps canonique, domaine
//! dédié `TX_DOMAIN`, identifiant `tx_id = hex(BLAKE3(hash_domain(
//! TX_ID_DOMAIN, corps canonique)))` — hash sans cercle (la signature et le
//! `tx_id` ne sont pas dans le corps signé). Vérification contre la clé
//! publique enregistrée du compte `from` (grand livre, [`crate::ledger`]).

use maillon_crypto::{canonical_encode, hash_domain, Hash32, PublicKey, SecretKey, Signature};
use maillon_state::AccountId;
use serde::{Deserialize, Serialize};

use crate::types::{TxId, Units};

/// Domaine de signature des transactions monnaie locale.
pub const TX_DOMAIN: &str = "le-maillon/currency-tx/v1";
/// Domaine du digest `tx_id` (séparé du domaine de signature).
pub const TX_ID_DOMAIN: &str = "le-maillon/currency-tx-id/v1";

/// Contenu de la transaction : émission, paiement local ou reconversion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CurrencyTxKind {
    /// Émission par une [`crate::types::Role::Association`] : crée une tranche
    /// datée pour `to` (carence `lock_duration_ms`).
    Mint {
        /// Compte destinataire de la tranche.
        to: AccountId,
        /// Montant brut émis.
        amount: Units,
        /// Durée de carence (ms, >= 0).
        lock_duration_ms: i64,
    },
    /// Paiement local : autorisé même avant déblocage (métadonnées de
    /// tranche conservées).
    Transfer {
        /// Compte destinataire.
        to: AccountId,
        /// Montant transféré.
        amount: Units,
    },
    /// Reconversion : n'utilise que les tranches débloquées
    /// (`unlock_at_ms <= now_ms`), frais en points de base, sans euros réels.
    Reconvert {
        /// Montant brut reconvertis (brûlé).
        amount: Units,
    },
}

/// Corps signé d'une transaction (le `tx_id` lie ce corps exactement).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxBody {
    /// Compte émetteur (clé publique vérifiée par le grand livre).
    pub from: AccountId,
    /// Contenu de la transaction.
    pub kind: CurrencyTxKind,
    /// Horodatage de création (ms, epoch Unix).
    pub created_at_ms: i64,
    /// Nonce séquentiel du compte émetteur (à partir de 0).
    pub nonce: u64,
}

/// Transaction complète : corps + signature ML-DSA-65 (3309 o).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurrencyTx {
    /// Corps signé.
    pub body: TxBody,
    /// Signature ML-DSA-65 sur le corps canonique sous [`TX_DOMAIN`].
    pub signature: Signature,
}

/// Hex minuscule 64 caractères d'un [`Hash32`] (aucune dépendance `hex`
/// côté crate, encodage manuel).
pub fn hex32(hash: &Hash32) -> String {
    hash.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

/// Identifiant canonique d'un corps de transaction :
/// `TxId(hex(hash_domain(TX_ID_DOMAIN, encodage canonique du corps)))`.
pub fn tx_id_of(body: &TxBody) -> TxId {
    let bytes = canonical_encode(body).expect("encodage canonique infaillible pour TxBody");
    TxId(hex32(&hash_domain(TX_ID_DOMAIN, &bytes)))
}

impl CurrencyTx {
    /// Signe le corps canonique sous [`TX_DOMAIN`] avec la clé privée
    /// (variante ML-DSA déterministe : même corps => même signature).
    pub fn sign(body: TxBody, key: &SecretKey) -> CurrencyTx {
        let bytes = canonical_encode(&body).expect("encodage canonique infaillible pour TxBody");
        let signature = key.sign(TX_DOMAIN, &bytes);
        CurrencyTx { body, signature }
    }

    /// Identifiant canonique de la transaction (lie le corps exactement).
    pub fn tx_id(&self) -> TxId {
        tx_id_of(&self.body)
    }

    /// Vérifie la signature du corps canonique contre la clé publique
    /// donnée (faux si le corps ou la signature est altéré).
    pub fn verify_signature(&self, key: &PublicKey) -> bool {
        let Ok(bytes) = canonical_encode(&self.body) else {
            return false;
        };
        PublicKey::verify(TX_DOMAIN, &bytes, key, &self.signature)
    }
}
