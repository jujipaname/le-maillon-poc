//! ML-DSA-65 (FIPS 204 final, crate `ml-dsa` 0.1.x RustCrypto).
//!
//! - graine de clé privée : 32 octets (`MLDSA65_PRIVATE_SEED_LEN`), la clé
//!   étendue est reconstruite de manière déterministe (KeyGen_internal) ;
//! - clé publique : 1952 octets (`MLDSA65_PUBLIC_KEY_LEN`) ;
//! - signature : 3309 octets (`MLDSA65_SIGNATURE_LEN`), variante déterministe.
//!
//! Le domaine applicatif fait partie du message signé : [`SecretKey::sign`]
//! signe le digest [`hash_domain`](crate::hash_domain) du message, et
//! [`PublicKey::verify`] reçoit le même domaine. Deux domaines différents
//! rendent des signatures intransférables.

use ml_dsa::{
    KeyExport, KeyInit, Keypair, MlDsa65 as MlDsa65Params, Signature as MlDsaRawSignature, Signer,
    SigningKey, Verifier, VerifyingKey,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::hash::{hash_domain, Hash32};
use crate::CryptoError;

/// Longueur de la graine de clé privée ML-DSA-65 (32 octets).
pub const MLDSA65_PRIVATE_SEED_LEN: usize = 32;
/// Longueur de la clé publique ML-DSA-65 encodée (1952 octets).
pub const MLDSA65_PUBLIC_KEY_LEN: usize = 1952;
/// Longueur de la signature ML-DSA-65 encodée (3309 octets).
pub const MLDSA65_SIGNATURE_LEN: usize = 3309;

/// Signature ML-DSA-65 encodée (3309 octets exactement).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Signature {
    bytes: Vec<u8>,
}

impl core::fmt::Debug for Signature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Signature")
            .field("len", &self.bytes.len())
            .finish()
    }
}

impl Serialize for Signature {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        hex::serialize(&self.bytes, serializer)
    }
}

impl<'de> Deserialize<'de> for Signature {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes: Vec<u8> = hex::deserialize(deserializer)?;
        if bytes.len() != MLDSA65_SIGNATURE_LEN {
            return Err(serde::de::Error::custom(format!(
                "signature ML-DSA-65 doit faire {MLDSA65_SIGNATURE_LEN} octets"
            )));
        }
        Ok(Signature { bytes })
    }
}

impl Signature {
    /// Octets encodés (3309).
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Copie des octets encodés (3309).
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// Construit depuis 3309 octets exactement (longueur stricte).
    pub fn from_bytes(bytes: Vec<u8>) -> Signature {
        debug_assert_eq!(bytes.len(), MLDSA65_SIGNATURE_LEN);
        Signature { bytes }
    }

    /// Encode 3309 octets en `Signature` (longueur stricte).
    pub fn try_from_bytes(bytes: &[u8]) -> Result<Signature, CryptoError> {
        if bytes.len() != MLDSA65_SIGNATURE_LEN {
            return Err(CryptoError::WrongLength {
                expected: MLDSA65_SIGNATURE_LEN,
                actual: bytes.len(),
            });
        }
        Ok(Signature {
            bytes: bytes.to_vec(),
        })
    }
}

/// Clé publique ML-DSA-65 (1952 octets encodés).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PublicKey {
    bytes: Vec<u8>,
}

impl core::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PublicKey")
            .field("len", &self.bytes.len())
            .finish()
    }
}

impl Serialize for PublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        hex::serialize(&self.bytes, serializer)
    }
}

impl<'de> Deserialize<'de> for PublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes: Vec<u8> = hex::deserialize(deserializer)?;
        PublicKey::decode(&bytes).map_err(serde::de::Error::custom)
    }
}

impl PublicKey {
    /// Octets encodés (1952).
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Copie des octets encodés (1952).
    pub fn to_vec(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// Identifiant court et déterministe de la clé : `Hash32` des octets de la
    /// clé publique (utilisé comme `signer_id` dans les blocs/journaux).
    pub fn id(&self) -> Hash32 {
        hash_domain("le-maillon/key-id/v1", &self.bytes)
    }

    /// Décode une clé publique depuis 1952 octets (structure validée par ml-dsa).
    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != MLDSA65_PUBLIC_KEY_LEN {
            return Err(CryptoError::WrongLength {
                expected: MLDSA65_PUBLIC_KEY_LEN,
                actual: bytes.len(),
            });
        }
        VerifyingKey::<MlDsa65Params>::new_from_slice(bytes)
            .map_err(|e| CryptoError::MlDsa(e.to_string()))?;
        Ok(PublicKey {
            bytes: bytes.to_vec(),
        })
    }

    /// Vérifie `msg` signé sous `domain` contre la signature encodée.
    pub fn verify(domain: &str, msg: &[u8], key: &PublicKey, sig: &Signature) -> bool {
        let Ok(vk) = VerifyingKey::<MlDsa65Params>::new_from_slice(&key.bytes) else {
            return false;
        };
        let Ok(raw) = MlDsaRawSignature::<MlDsa65Params>::try_from(sig.bytes.as_slice()) else {
            return false;
        };
        let digest = hash_domain(domain, msg);
        vk.verify(digest.as_bytes(), &raw).is_ok()
    }
}

/// Clé privée ML-DSA-65 (graine 32 octets + clé étendue en mémoire).
///
/// La variante de signature utilisée est la variante **déterministe** de
/// ML-DSA : même graine + même message + même domaine => même signature.
pub struct SecretKey {
    inner: SigningKey<MlDsa65Params>,
}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Ne jamais afficher la graine.
        f.debug_struct("SecretKey")
            .field("seed_len", &MLDSA65_PRIVATE_SEED_LEN)
            .finish()
    }
}

impl SecretKey {
    /// Charge une clé privée depuis une graine de 32 octets
    /// (ML-DSA.KeyGen_internal, FIPS 204, déterministe). Longueur stricte.
    pub fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        if seed.len() != MLDSA65_PRIVATE_SEED_LEN {
            return Err(CryptoError::WrongLength {
                expected: MLDSA65_PRIVATE_SEED_LEN,
                actual: seed.len(),
            });
        }
        let seed: &[u8; MLDSA65_PRIVATE_SEED_LEN] = seed
            .try_into()
            .expect("longueur vérifiée ci-dessus");
        SigningKey::<MlDsa65Params>::new_from_slice(seed)
            .map(|inner| SecretKey { inner })
            .map_err(|e| CryptoError::MlDsa(e.to_string()))
    }

    /// Graine de la clé privée (32 octets — matériel sensible).
    pub fn to_seed(&self) -> [u8; MLDSA65_PRIVATE_SEED_LEN] {
        self.inner.to_seed().into()
    }

    /// Clé publique associée (1952 octets).
    pub fn public_key(&self) -> PublicKey {
        let vk = self.inner.verifying_key();
        let bytes = vk.to_bytes().to_vec();
        debug_assert_eq!(bytes.len(), MLDSA65_PUBLIC_KEY_LEN);
        PublicKey { bytes }
    }

    /// Signe `msg` sous `domain` : le message signé est le digest
    /// `hash_domain(domain, msg)` (32 octets), variante déterministe ML-DSA.
    pub fn sign(&self, domain: &str, msg: &[u8]) -> Signature {
        let digest = hash_domain(domain, msg);
        let raw = self
            .inner
            .try_sign(digest.as_bytes())
            .expect("signature ML-DSA-65 infaillible pour un message valide");
        let encoded = raw.encode();
        debug_assert_eq!(encoded.len(), MLDSA65_SIGNATURE_LEN);
        Signature {
            bytes: encoded.to_vec(),
        }
    }
}
