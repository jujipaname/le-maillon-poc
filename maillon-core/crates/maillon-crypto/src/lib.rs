//! maillon-crypto — primitives du noyau P1 (plan docs/PLAN_P1_CORE_ENERGY.md §1).
//!
//! Contenu :
//! - ML-DSA-65 (FIPS 204, crate `ml-dsa` RustCrypto) : clé privée par graine
//!   de 32 o, clé publique 1952 o, signature 3309 o, signature/vérification
//!   avec domaine applicatif ;
//! - BLAKE3 : [`Hash32`], [`hash32`], [`hash_domain`] (séparation de domaines
//!   sans ambiguïté de concaténation) ;
//! - arbre de Merkle BLAKE3 ordonné + preuves d'inclusion vérifiables
//!   ([`MerkleTree`], [`MerkleProof`], [`verify_inclusion`]) ;
//! - encodage canonique binaire ([`postcard`]) : même valeur => mêmes octets.
//!
//! Règles : aucun flottant, aucun trait (network), aucune dépendance projet,
//! `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]
#![deny(trivial_casts, trivial_numeric_casts)]

mod encoding;
mod hash;
mod keys;
mod merkle;

pub use encoding::{canonical_decode, canonical_encode};
pub use hash::{hash32, hash_domain, Hash32};
pub use keys::{
    PublicKey, SecretKey, Signature, MLDSA65_PRIVATE_SEED_LEN, MLDSA65_PUBLIC_KEY_LEN,
    MLDSA65_SIGNATURE_LEN,
};
pub use merkle::{verify_inclusion, MerkleProof, MerkleTree};

use thiserror::Error;

/// Erreurs de `maillon-crypto`.
#[derive(Debug, Error)]
pub enum CryptoError {
    /// Longueur d'octets inattendue (clé, graine, signature…).
    #[error("longueur invalide : attendu {expected} octets, obtenu {actual}")]
    WrongLength {
        /// Longueur attendue.
        expected: usize,
        /// Longueur reçue.
        actual: usize,
    },
    /// Erreur interne de la crate `ml-dsa` (FIPS 204).
    #[error("erreur ml-dsa : {0}")]
    MlDsa(String),
    /// Erreur d'encodage/décodage canonique (postcard).
    #[error("encodage canonique invalide : {0}")]
    Encoding(String),
}
