//! [`MeterReading`] : relevé canonique signé par le compteur, et
//! [`MeterDelta`] : forme compacte transmise on-chain.

use maillon_crypto::{hash_domain, SecretKey, Signature};
use maillon_state::MeterId;
use serde::{Deserialize, Serialize};

/// Domaine de signature d'un relevé (versionné).
pub const READING_DOMAIN: &str = "le-maillon/energy-reading/v1";
/// Domaine du digest de déduplication d'un relevé.
pub const READING_DIGEST_DOMAIN: &str = "le-maillon/energy-delta/v1";

/// Vue canonique signée d'un relevé (sans la signature) : ordre de champs fixe,
/// entiers uniquement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ReadingView<'a> {
    meter_id: &'a MeterId,
    meter_seq: u64,
    timestamp: i64,
    wh_in: u64,
    wh_out: u64,
}

/// Relevé signé émis par un compteur d'énergie.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeterReading {
    /// Identifiant du compteur.
    pub meter_id: MeterId,
    /// Séquence strictement croissante du compteur (>= 1).
    pub meter_seq: u64,
    /// Horodatage (secondes).
    pub timestamp: i64,
    /// Wh injectés (production).
    pub wh_in: u64,
    /// Wh sortis (consommation).
    pub wh_out: u64,
    /// Signature ML-DSA-65 du compteur (3309 octets) sur la vue canonique.
    pub signature: Signature,
}

impl MeterReading {
    /// Signe un relevé avec la clé du compteur (domaine versionné).
    pub fn sign(
        meter_id: &str,
        meter_seq: u64,
        timestamp: i64,
        wh_in: u64,
        wh_out: u64,
        key: &SecretKey,
    ) -> MeterReading {
        let view = ReadingView {
            meter_id: &MeterId(meter_id.to_string()),
            meter_seq,
            timestamp,
            wh_in,
            wh_out,
        };
        let bytes =
            maillon_crypto::canonical_encode(&view).expect("encodage canonique infaillible");
        MeterReading {
            meter_id: MeterId(meter_id.to_string()),
            meter_seq,
            timestamp,
            wh_in,
            wh_out,
            signature: key.sign(READING_DOMAIN, &bytes),
        }
    }

    /// Octets canoniques signés (vue sans signature).
    pub fn signed_bytes(&self) -> Vec<u8> {
        let view = ReadingView {
            meter_id: &self.meter_id,
            meter_seq: self.meter_seq,
            timestamp: self.timestamp,
            wh_in: self.wh_in,
            wh_out: self.wh_out,
        };
        maillon_crypto::canonical_encode(&view).expect("encodage canonique infaillible")
    }

    /// Vérifie la signature du relevé avec la clé publique du compteur.
    pub fn verify(&self, key: &maillon_crypto::PublicKey) -> bool {
        maillon_crypto::PublicKey::verify(READING_DOMAIN, &self.signed_bytes(), key, &self.signature)
    }

    /// Forme compacte on-chain du relevé.
    pub fn delta(&self) -> MeterDelta {
        MeterDelta {
            meter_id: self.meter_id.clone(),
            meter_seq: self.meter_seq,
            wh_in: self.wh_in,
            wh_out: self.wh_out,
        }
    }
}

/// Forme compacte d'un relevé, transmise on-chain dans un [`EnergyBatch`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MeterDelta {
    /// Identifiant du compteur.
    pub meter_id: MeterId,
    /// Séquence du compteur.
    pub meter_seq: u64,
    /// Wh injectés.
    pub wh_in: u64,
    /// Wh sortis.
    pub wh_out: u64,
}

/// Digest de déduplication contenu-basé d'un relevé : deux relevés avec le
/// même `(meter_id, meter_seq, wh_in, wh_out)` partagent le même digest
/// (idempotence de resynchronisation) ; un contenu différent produit un
/// digest différent (doublon conflictuel).
pub fn delta_digest(delta: &MeterDelta) -> maillon_crypto::Hash32 {
    let bytes =
        maillon_crypto::canonical_encode(delta).expect("encodage canonique infaillible");
    hash_domain(READING_DIGEST_DOMAIN, &bytes)
}
