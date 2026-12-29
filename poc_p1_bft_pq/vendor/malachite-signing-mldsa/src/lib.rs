//! ML-DSA-65 (FIPS 204) signing scheme for the Malachite BFT consensus engine.
//!
//! Ce crate est l'adaptation post-quantique de `informalsystems-malachitebft-signing-ed25519`
//! 0.5.0 : il expose la même API (schéma [`MlDsa65`] implémentant le trait
//! `malachitebft_core_types::SigningScheme`, types [`Signature`], [`PublicKey`],
//! [`PrivateKey`], features `rand` et `serde`) mais repose sur la crate
//! `ml-dsa` 0.1.x (RustCrypto, FIPS 204 final), paramètre ML-DSA-65 :
//!
//! - signature encodée : **3309 octets** (Ed25519 : 64) ;
//! - clé publique : **1952 octets** (Ed25519 : 32) ;
//! - graine de clé privée : **32 octets** (comme Ed25519).
//!
//! La variante de signature utilisée est la variante **déterministe** de
//! ML-DSA (contexte vide), ce qui rend les exécutions reproductibles.
//!
//! NOTE de périmètre (honnêteté) : crate de signature du PoC P1, non audité,
//! non publiée ; le consensus Malachite reste identique (moteur non modifié,
//! seul le schéma de signature est branché).

#![forbid(unsafe_code)]
#![deny(trivial_casts, trivial_numeric_casts)]
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

use core::fmt;

use malachitebft_core_types::SigningScheme;
use ml_dsa::{
    KeyExport, KeyInit, Keypair, MlDsa65 as MlDsa65Params, Signature as MlDsaRawSignature, Signer,
    SigningKey, Verifier, VerifyingKey,
};

pub const MLDSA65_SIGNATURE_LEN: usize = 3309;
pub const MLDSA65_PUBLIC_KEY_LEN: usize = 1952;
pub const MLDSA65_PRIVATE_SEED_LEN: usize = 32;

#[cfg(feature = "rand")]
use rand::{CryptoRng, RngCore};

/// Erreur de décodage d'une signature ML-DSA-65 (affichable, requis par le trait).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodingError {
    /// Longueur encodée incorrecte (attendu : 3309 octets pour ML-DSA-65).
    WrongLength {
        expected: usize,
        actual: usize,
    },
    /// Erreur remontée par la crate `ml-dsa` lors du décodage.
    Crypto(String),
}

impl fmt::Display for DecodingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodingError::WrongLength { expected, actual } => write!(
                f,
                "signature ML-DSA-65 invalide : longueur {actual} octets, attendu {expected} (FIPS 204, ML-DSA-65 = 3309 octets)"
            ),
            DecodingError::Crypto(e) => write!(
                f,
                "signature ML-DSA-65 invalide : décodage refusé ({e})"
            ),
        }
    }
}

impl std::error::Error for DecodingError {}

/// Signature ML-DSA-65 encodée (3309 octets exactement).
/// Wrapper `Eq + Ord + Send + Sync` requis par le trait `SigningScheme`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Signature {
    bytes: Vec<u8>,
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signature")
            .field("len", &self.bytes.len())
            .finish()
    }
}

impl Signature {
    /// Octets encodés (3309).
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Octets encodés (3309), par valeur.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// Signature de test (3309 octets à zéro) — uniquement pour les tests.
    pub fn test() -> Self {
        Self {
            bytes: vec![0u8; MLDSA65_SIGNATURE_LEN],
        }
    }
}

impl TryFrom<&[u8]> for Signature {
    type Error = DecodingError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        if bytes.len() != MLDSA65_SIGNATURE_LEN {
            return Err(DecodingError::WrongLength {
                expected: MLDSA65_SIGNATURE_LEN,
                actual: bytes.len(),
            });
        }
        // NOTE : même sémantique que `informalsystems-malachitebft-signing-ed25519`
        // (cf. `Signature::try_from` upstream) : le décodage vérifie la
        // longueur/type, PAS la validité cryptographique. Une signature de
        // bonne longueur mais invalide se décode et échoue à la vérification
        // (testé). La re-décode ML-DSA stricte est faite à la vérification.
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }
}

/// Clé publique ML-DSA-65 encodée (1952 octets exactement).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PublicKey {
    bytes: Vec<u8>,
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicKey").field("len", &self.bytes.len()).finish()
    }
}

impl PublicKey {
    /// Octets encodés de la clé publique (1952).
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Décode vers la `VerifyingKey` ml-dsa sous-jacente.
    pub fn verifying_key(&self) -> Result<VerifyingKey<MlDsa65Params>, DecodingError> {
        if self.bytes.len() != MLDSA65_PUBLIC_KEY_LEN {
            return Err(DecodingError::WrongLength {
                expected: MLDSA65_PUBLIC_KEY_LEN,
                actual: self.bytes.len(),
            });
        }
        VerifyingKey::<MlDsa65Params>::new_from_slice(&self.bytes)
            .map_err(|e| DecodingError::Crypto(e.to_string()))
    }

    /// Vérifie `msg` contre une signature encodée ML-DSA-65.
    pub fn verify(&self, msg: &[u8], sig: &Signature) -> bool {
        let Ok(vk) = self.verifying_key() else {
            return false;
        };
        let Ok(raw) = MlDsaRawSignature::<MlDsa65Params>::try_from(sig.bytes.as_slice()) else {
            return false;
        };
        vk.verify(msg, &raw).is_ok()
    }

    /// Décode une clé publique depuis 1952 octets.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodingError> {
        if bytes.len() != MLDSA65_PUBLIC_KEY_LEN {
            return Err(DecodingError::WrongLength {
                expected: MLDSA65_PUBLIC_KEY_LEN,
                actual: bytes.len(),
            });
        }
        // Valide la structure via la reconstruction de la clé.
        VerifyingKey::<MlDsa65Params>::new_from_slice(bytes)
            .map_err(|e| DecodingError::Crypto(e.to_string()))?;
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }

    /// Construit une clé publique depuis ses 1952 octets déjà validés.
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        debug_assert_eq!(bytes.len(), MLDSA65_PUBLIC_KEY_LEN);
        Self { bytes }
    }
}

/// Clé privée ML-DSA-65 (graine 32 octets + clé étendue en mémoire).
#[derive(Clone)]
pub struct PrivateKey {
    inner: SigningKey<MlDsa65Params>,
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Ne JAMAIS afficher la graine.
        f.debug_struct("PrivateKey")
            .field("seed_len", &MLDSA65_PRIVATE_SEED_LEN)
            .finish()
    }
}

impl PrivateKey {
    /// Génère la clé de manière déterministe à partir d'une graine de 32 octets
    /// (ML-DSA.KeyGen_internal, FIPS 204) — reproductibilité des mesures garantie.
    pub fn from_seed(seed: &[u8]) -> Result<Self, DecodingError> {
        if seed.len() != MLDSA65_PRIVATE_SEED_LEN {
            return Err(DecodingError::WrongLength {
                expected: MLDSA65_PRIVATE_SEED_LEN,
                actual: seed.len(),
            });
        }
        SigningKey::<MlDsa65Params>::new_from_slice(seed)
            .map(|inner| Self { inner })
            .map_err(|e| DecodingError::Crypto(e.to_string()))
    }

    /// Clé publique associée (1952 octets).
    pub fn public_key(&self) -> PublicKey {
        let vk = self.inner.verifying_key();
        let bytes = vk.to_bytes().to_vec();
        debug_assert_eq!(bytes.len(), MLDSA65_PUBLIC_KEY_LEN);
        PublicKey { bytes }
    }

    /// Signe `msg` (variante déterministe de ML-DSA, contexte vide) et renvoie
    /// les 3309 octets encodés.
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, DecodingError> {
        let sig = self
            .inner
            .try_sign(msg)
            .map_err(|e| DecodingError::Crypto(e.to_string()))?;
        let encoded = sig.encode();
        let bytes = encoded.to_vec();
        debug_assert_eq!(bytes.len(), MLDSA65_SIGNATURE_LEN);
        Ok(bytes)
    }

    /// Graine de la clé privée (32 octets, matérialisation sensible).
    pub fn to_seed(&self) -> Vec<u8> {
        self.inner.to_seed().to_vec()
    }

    /// Clé ml-dsa sous-jacente.
    pub fn inner(&self) -> &SigningKey<MlDsa65Params> {
        &self.inner
    }
}

#[cfg(feature = "rand")]
impl PrivateKey {
    /// Génère une clé aléatoire à partir d'un RNG cryptographique
    /// (équivalent `PrivateKey::generate` de la crate Ed25519).
    pub fn generate<R>(rng: &mut R) -> Self
    where
        R: RngCore + CryptoRng,
    {
        let mut seed = [0u8; MLDSA65_PRIVATE_SEED_LEN];
        rng.fill_bytes(&mut seed);
        // La graine fait exactement 32 octets : le décodage ne peut pas échouer.
        Self::from_seed(&seed).expect("graine de 32 octets valide")
    }
}

/// Schéma de signature ML-DSA-65 pour Malachite.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MlDsa65;

impl SigningScheme for MlDsa65 {
    type DecodingError = DecodingError;

    type Signature = Signature;
    type PublicKey = PublicKey;
    type PrivateKey = PrivateKey;

    /// Décode une signature depuis les octets du réseau (longueur stricte 3309).
    fn decode_signature(bytes: &[u8]) -> Result<Self::Signature, Self::DecodingError> {
        Signature::try_from(bytes)
    }

    /// Encode une signature vers les octets du réseau.
    fn encode_signature(signature: &Self::Signature) -> Vec<u8> {
        signature.bytes.clone()
    }
}

impl MlDsa65 {
    /// Génère une clé privée aléatoire (raccourci, cf. `Ed25519::generate_keypair`).
    #[cfg(feature = "rand")]
    pub fn generate_keypair<R>(rng: &mut R) -> PrivateKey
    where
        R: RngCore + CryptoRng,
    {
        PrivateKey::generate(rng)
    }
}

#[cfg(feature = "serde")]
mod serializers {
    use hex;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::{DecodingError, MLDSA65_PRIVATE_SEED_LEN, MLDSA65_PUBLIC_KEY_LEN, MLDSA65_SIGNATURE_LEN, PrivateKey, PublicKey, Signature};

    fn to_hex(bytes: &[u8]) -> String {
        hex::encode(bytes)
    }

    fn from_hex(s: &str, expected: usize) -> Result<Vec<u8>, DecodingError> {
        let bytes = hex::decode(s).map_err(|e| DecodingError::Crypto(e.to_string()))?;
        if bytes.len() != expected {
            return Err(DecodingError::WrongLength {
                expected,
                actual: bytes.len(),
            });
        }
        Ok(bytes)
    }

    impl Serialize for Signature {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_str(&to_hex(&self.bytes))
        }
    }

    impl<'de> Deserialize<'de> for Signature {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let s = String::deserialize(deserializer)?;
            let bytes = from_hex(&s, MLDSA65_SIGNATURE_LEN)
                .map_err(serde::de::Error::custom)?;
            Ok(Self { bytes })
        }
    }

    impl Serialize for PublicKey {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_str(&to_hex(&self.bytes))
        }
    }

    impl<'de> Deserialize<'de> for PublicKey {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let s = String::deserialize(deserializer)?;
            let bytes = from_hex(&s, MLDSA65_PUBLIC_KEY_LEN)
                .map_err(serde::de::Error::custom)?;
            // Valide la structure côté ml-dsa.
            super::PublicKey::decode(&bytes).map_err(serde::de::Error::custom)
        }
    }

    impl Serialize for PrivateKey {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            // Seule la graine (32 octets) est persistée ; la clé étendue est
            // reconstruite de manière déterministe (FIPS 204, KeyGen_internal).
            serializer.serialize_str(&to_hex(&self.to_seed()))
        }
    }

    impl<'de> Deserialize<'de> for PrivateKey {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let s = String::deserialize(deserializer)?;
            let bytes = from_hex(&s, MLDSA65_PRIVATE_SEED_LEN)
                .map_err(serde::de::Error::custom)?;
            Self::from_seed(&bytes).map_err(serde::de::Error::custom)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn scheme_satisfies_malachite_signing_scheme_trait() {
        fn assert_scheme<T: SigningScheme>() {}
        assert_scheme::<MlDsa65>();
    }

    #[test]
    fn sizes_match_fips204_mldsa65() {
        let sk = PrivateKey::from_seed(&[7u8; 32]).expect("seed valide");
        assert_eq!(MLDSA65_PRIVATE_SEED_LEN, 32);
        assert_eq!(sk.public_key().as_bytes().len(), MLDSA65_PUBLIC_KEY_LEN);
        let sig = sk.sign(b"message de test").expect("signature");
        assert_eq!(sig.len(), MLDSA65_SIGNATURE_LEN);
        assert_eq!(MLDSA65_SIGNATURE_LEN, 3309);
        assert_eq!(MLDSA65_PUBLIC_KEY_LEN, 1952);
    }

    #[test]
    fn sign_verify_roundtrip_and_scheme_encoding() {
        let sk = PrivateKey::from_seed(&[42u8; 32]).expect("seed");
        let msg = b"vote prevote round 0";
        let sig_bytes = sk.sign(msg).expect("signature");
        let decoded = MlDsa65::decode_signature(&sig_bytes).expect("decodable");
        let reencoded = MlDsa65::encode_signature(&decoded);
        assert_eq!(reencoded, sig_bytes);
        assert!(sk.public_key().verify(msg, &decoded));
    }

    #[test]
    fn deterministic_signing_same_seed_same_message() {
        let a = PrivateKey::from_seed(&[1u8; 32]).expect("seed");
        let b = PrivateKey::from_seed(&[1u8; 32]).expect("seed");
        let sa = a.sign(b"msg").expect("sig");
        let sb = b.sign(b"msg").expect("sig");
        // Signer `Signer` de ml-dsa utilise la variante déterministe (contexte vide).
        assert_eq!(sa, sb);
    }

    #[test]
    fn decode_signature_rejects_wrong_length_with_display_error() {
        let short = vec![0u8; MLDSA65_SIGNATURE_LEN - 1];
        let err = MlDsa65::decode_signature(&short).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("3309"), "message Display attendu, obtenu : {msg}");
        let long = vec![0u8; MLDSA65_SIGNATURE_LEN + 1];
        assert!(matches!(
            MlDsa65::decode_signature(&long).unwrap_err(),
            DecodingError::WrongLength { .. }
        ));
    }

    #[test]
    fn tampered_signature_still_decodes_but_fails_verification() {
        let sk = PrivateKey::from_seed(&[9u8; 32]).expect("seed");
        let msg = b"tamper";
        let mut sig = sk.sign(msg).expect("sig");
        sig[0] ^= 0x01;
        let decoded = MlDsa65::decode_signature(&sig).expect("longueur correcte");
        assert!(!sk.public_key().verify(msg, &decoded), "signature modifiée doit échouer");
    }

    #[test]
    fn key_generation_from_rng_is_wellformed() {
        use rand::SeedableRng;
        let mut rng = rand::rngs::StdRng::seed_from_u64(0x51);
        let sk = PrivateKey::generate(&mut rng);
        let msg = b"generated";
        let sig = sk.sign(msg).expect("sig");
        let decoded = MlDsa65::decode_signature(&sig).expect("decodable");
        assert!(sk.public_key().verify(msg, &decoded));
    }

    #[cfg(feature = "serde")]
    #[test]
    fn serde_roundtrip_hex() {
        let sk = PrivateKey::from_seed(&[3u8; 32]).expect("seed");
        let sig_bytes = sk.sign(b"serde").expect("sig");
        let sig: Signature = MlDsa65::decode_signature(&sig_bytes).expect("decodable");
        let json = serde_json::to_string(&sig).expect("json");
        assert_eq!(json.len(), 2 + 2 * MLDSA65_SIGNATURE_LEN);
        let back: Signature = serde_json::from_str(&json).expect("back");
        assert_eq!(back, sig);

        let pk_json = serde_json::to_string(&sk.public_key()).expect("json");
        let pk_back: PublicKey = serde_json::from_str(&pk_json).expect("back");
        assert_eq!(pk_back.as_bytes().len(), MLDSA65_PUBLIC_KEY_LEN);

        let sk_json = serde_json::to_string(&sk).expect("json");
        let sk_back: PrivateKey = serde_json::from_str(&sk_json).expect("back");
        assert_eq!(sk_back.sign(b"serde").expect("sig"), sig_bytes);
    }
}
