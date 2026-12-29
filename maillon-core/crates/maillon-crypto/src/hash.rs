//! BLAKE3 : [`Hash32`] (32 octets), [`hash32`] (hachage brut) et
//! [`hash_domain`] (séparation de domaines applicatifs).
//!
//! Séparation de domaines sans ambiguïté de concaténation : le flux haché est
//! `len(domain) en u32 LE || domain || 0x00 || bytes`. La longueur explicite
//! du domaine garantit qu'aucune paire (domaine, bytes) différente ne produit
//! le même flux (pas de collision par glissement de préfixe).

use blake3::Hasher;
use serde::{Deserialize, Serialize};

/// Hash BLAKE3 de 32 octets. Ordre total déterministe (utile pour les
/// `BTreeMap` de `maillon-state`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Hash32(#[serde(with = "serde_hex")] [u8; 32]);

impl Hash32 {
    /// Hash nul (utilisé comme parent du premier enregistrement du journal).
    pub const ZERO: Hash32 = Hash32([0u8; 32]);

    /// Octets bruts.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Copie des octets.
    pub fn to_vec(&self) -> Vec<u8> {
        self.0.to_vec()
    }

    /// Construit depuis 32 octets exactement.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let arr: [u8; 32] = bytes.try_into().ok()?;
        Some(Hash32(arr))
    }

    /// Construction interne depuis un tableau connu.
    pub const fn from_array(bytes: [u8; 32]) -> Self {
        Hash32(bytes)
    }
}

impl core::fmt::Debug for Hash32 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Hash32({})", hex::encode(self.0))
    }
}

impl core::fmt::Display for Hash32 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", hex::encode(self.0))
    }
}

/// Hache des octets bruts avec BLAKE3 (32 octets de sortie).
pub fn hash32(bytes: &[u8]) -> Hash32 {
    let mut hasher = Hasher::new();
    hasher.update(bytes);
    Hash32(hasher.finalize().into())
}

/// Hache des octets avec un domaine applicatif (`le-maillon/<objet>/vN`).
pub fn hash_domain(domain: &str, bytes: &[u8]) -> Hash32 {
    let mut hasher = Hasher::new();
    hasher.update(&(domain.len() as u32).to_le_bytes());
    hasher.update(domain.as_bytes());
    hasher.update(&[0u8]);
    hasher.update(bytes);
    Hash32(hasher.finalize().into())
}

mod serde_hex {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        hex::serialize(v, s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let s: String = String::deserialize(d)?;
        let bytes = hex::decode(s).map_err(serde::de::Error::custom)?;
        bytes
            .try_into()
            .map_err(|_| serde::de::Error::custom("hash32 doit faire 32 octets"))
    }
}
