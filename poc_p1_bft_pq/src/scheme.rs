//! Schéma de signature ML-DSA-65 (FIPS 204) implémentant le trait Malachite
//! `malachitebft_core_types::SigningScheme` (crate `informalsystems-malachitebft-core-types` 0.5.0).
//!
//! Tailles FIPS 204 pour ML-DSA-65 :
//! - signature encodée : **3309 octets** ;
//! - clé publique : **1952 octets** ;
//! - graine (seed) de clé privée : **32 octets**.

use core::fmt;

use malachitebft_core_types::SigningScheme;
use ml_dsa::{Keypair, KeyExport, KeyInit, MlDsa65, Signature, Signer, SigningKey, Verifier, VerifyingKey};

pub const MLDSA65_SIGNATURE_LEN: usize = 3309;
pub const MLDSA65_PUBLIC_KEY_LEN: usize = 1952;
pub const MLDSA65_PRIVATE_SEED_LEN: usize = 32;

/// Erreur de décodage d'une signature ML-DSA-65 (affichable, requis par le trait).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MlDsaDecodingError {
    /// Longueur encodée incorrecte (attendu : 3309 octets pour ML-DSA-65).
    WrongLength { expected: usize, actual: usize },
    /// Erreur remontée par la crate `ml-dsa` lors du décodage.
    Crypto(String),
}

impl fmt::Display for MlDsaDecodingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MlDsaDecodingError::WrongLength { expected, actual } => write!(
                f,
                "signature ML-DSA-65 invalide : longueur {actual} octets, attendu {expected} (FIPS 204, ML-DSA-65 = 3309 octets)"
            ),
            MlDsaDecodingError::Crypto(e) => write!(f, "signature ML-DSA-65 invalide : décodage refusé ({e})"),
        }
    }
}

impl std::error::Error for MlDsaDecodingError {}

/// Signature ML-DSA-65 encodée (3309 octets exactement).
/// Wrapper `Eq + Ord + Send + Sync` requis par le trait `SigningScheme`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct MlDsaSignature {
    bytes: Vec<u8>,
}

impl fmt::Debug for MlDsaSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaSignature")
            .field("len", &self.bytes.len())
            .field("head_hex", &hex_head(&self.bytes))
            .finish()
    }
}

impl MlDsaSignature {
    /// Octets encodés (3309).
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

fn hex_head(b: &[u8]) -> String {
    b.iter().take(8).map(|x| format!("{x:02x}")).collect()
}

/// Clé publique ML-DSA-65 encodée (1952 octets exactement).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct MlDsaPublicKey {
    bytes: Vec<u8>,
}

impl fmt::Debug for MlDsaPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaPublicKey")
            .field("len", &self.bytes.len())
            .field("head_hex", &hex_head(&self.bytes))
            .finish()
    }
}

impl MlDsaPublicKey {
    /// Octets encodés de la clé publique (1952).
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Décode vers la `VerifyingKey` ml-dsa sous-jacente.
    pub fn verifying_key(&self) -> Result<VerifyingKey<MlDsa65>, MlDsaDecodingError> {
        if self.bytes.len() != MLDSA65_PUBLIC_KEY_LEN {
            return Err(MlDsaDecodingError::WrongLength {
                expected: MLDSA65_PUBLIC_KEY_LEN,
                actual: self.bytes.len(),
            });
        }
        VerifyingKey::<MlDsa65>::new_from_slice(&self.bytes).map_err(|e| MlDsaDecodingError::Crypto(e.to_string()))
    }

    /// Vérifie `msg` contre une signature encodée ML-DSA-65.
    pub fn verify(&self, msg: &[u8], sig: &MlDsaSignature) -> bool {
        let Ok(vk) = self.verifying_key() else {
            return false;
        };
        let Ok(dsig) = Signature::<MlDsa65>::try_from(sig.bytes.as_slice()) else {
            return false;
        };
        vk.verify(msg, &dsig).is_ok()
    }

    /// Décode une clé publique depuis 1952 octets.
    pub fn decode(bytes: &[u8]) -> Result<Self, MlDsaDecodingError> {
        if bytes.len() != MLDSA65_PUBLIC_KEY_LEN {
            return Err(MlDsaDecodingError::WrongLength {
                expected: MLDSA65_PUBLIC_KEY_LEN,
                actual: bytes.len(),
            });
        }
        // Valide la structure via la reconstruction de la clé.
        VerifyingKey::<MlDsa65>::new_from_slice(bytes).map_err(|e| MlDsaDecodingError::Crypto(e.to_string()))?;
        Ok(MlDsaPublicKey { bytes: bytes.to_vec() })
    }
}

/// Clé privée ML-DSA-65 (graine 32 octets + clé étendue en mémoire).
#[derive(Clone)]
pub struct MlDsaPrivateKey {
    inner: SigningKey<MlDsa65>,
}

impl fmt::Debug for MlDsaPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Ne JAMAIS afficher la graine.
        f.debug_struct("MlDsaPrivateKey").field("seed_len", &MLDSA65_PRIVATE_SEED_LEN).finish()
    }
}

impl MlDsaPrivateKey {
    /// Génère la clé de manière déterministe à partir d'une graine de 32 octets
    /// (ML-DSA.KeyGen_internal, FIPS 204) — reproductibilité des mesures garantie.
    pub fn from_seed(seed: &[u8]) -> Result<Self, MlDsaDecodingError> {
        if seed.len() != MLDSA65_PRIVATE_SEED_LEN {
            return Err(MlDsaDecodingError::WrongLength {
                expected: MLDSA65_PRIVATE_SEED_LEN,
                actual: seed.len(),
            });
        }
        SigningKey::<MlDsa65>::new_from_slice(seed)
            .map(|inner| MlDsaPrivateKey { inner })
            .map_err(|e| MlDsaDecodingError::Crypto(e.to_string()))
    }

    /// Clé publique associée (1952 octets).
    pub fn public_key(&self) -> MlDsaPublicKey {
        let vk = self.inner.verifying_key();
        let encoded = vk.to_bytes();
        let bytes = encoded.to_vec();
        debug_assert_eq!(bytes.len(), MLDSA65_PUBLIC_KEY_LEN);
        MlDsaPublicKey { bytes }
    }

    /// Signe `msg` (variante déterministe de ML-DSA, contexte vide) et renvoie
    /// les 3309 octets encodés.
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, MlDsaDecodingError> {
        let sig = self
            .inner
            .try_sign(msg)
            .map_err(|e| MlDsaDecodingError::Crypto(e.to_string()))?;
        let encoded = sig.encode();
        let bytes = encoded.to_vec();
        debug_assert_eq!(bytes.len(), MLDSA65_SIGNATURE_LEN);
        Ok(bytes)
    }

    /// Graine de la clé privée (32 octets, matérialisation sensible).
    pub fn to_seed(&self) -> Vec<u8> {
        self.inner.to_bytes().to_vec()
    }
}

/// Schéma de signature ML-DSA-65 pour Malachite.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlDsa65Scheme;

impl SigningScheme for MlDsa65Scheme {
    type DecodingError = MlDsaDecodingError;
    type Signature = MlDsaSignature;
    type PublicKey = MlDsaPublicKey;
    type PrivateKey = MlDsaPrivateKey;

    /// Décode une signature depuis les octets du réseau (longueur stricte 3309).
    fn decode_signature(bytes: &[u8]) -> Result<Self::Signature, Self::DecodingError> {
        if bytes.len() != MLDSA65_SIGNATURE_LEN {
            return Err(MlDsaDecodingError::WrongLength {
                expected: MLDSA65_SIGNATURE_LEN,
                actual: bytes.len(),
            });
        }
        // Contrôle que la crate ml-dsa accepte de re-décoder la structure.
        Signature::<MlDsa65>::try_from(bytes).map_err(|e| MlDsaDecodingError::Crypto(e.to_string()))?;
        Ok(MlDsaSignature {
            bytes: bytes.to_vec(),
        })
    }

    /// Encode une signature vers les octets du réseau.
    fn encode_signature(signature: &Self::Signature) -> Vec<u8> {
        signature.bytes.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scheme::{MlDsa65Scheme, MlDsaDecodingError, MLDSA65_SIGNATURE_LEN};
    use malachitebft_core_types::SigningScheme;

    #[test]
    fn decode_signature_rejects_wrong_length_with_display_error() {
        let short = vec![0u8; MLDSA65_SIGNATURE_LEN - 1];
        let err = MlDsa65Scheme::decode_signature(&short).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("3309"), "message Display attendu, obtenu : {msg}");
        let long = vec![0u8; MLDSA65_SIGNATURE_LEN + 1];
        assert!(matches!(
            MlDsa65Scheme::decode_signature(&long).unwrap_err(),
            MlDsaDecodingError::WrongLength { .. }
        ));
    }

    #[test]
    fn tampered_signature_still_decodes_but_fails_verification() {
        let sk = MlDsaPrivateKey::from_seed(&[9u8; 32]).expect("seed");
        let msg = b"tamper";
        let mut sig = sk.sign(msg).expect("sig");
        sig[0] ^= 0x01;
        let decoded = MlDsa65Scheme::decode_signature(&sig).expect("longueur correcte");
        assert!(!sk.public_key().verify(msg, &decoded), "signature modifiée doit échouer");
    }
}
