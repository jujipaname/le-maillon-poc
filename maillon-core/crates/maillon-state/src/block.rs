//! [`Block`] : bloc déterministe chaîné et signé ML-DSA-65 (plan §2).
//!
//! - hash du bloc = `BLAKE3(BLOCK_HASH_DOMAIN ‖ bloc canonique complet)` ;
//! - signature = ML-DSA-65 sur `BLAKE3(BLOCK_HEADER_DOMAIN ‖ en-tête canonique)`
//!   où l'en-tête exclut la signature (pas d'auto-référence) ;
//! - `payload_root = BLAKE3(payload canonique)` ;
//! - `state_root` = racine de l'état après application du payload.
//!
//! Les champs sont publics pour permettre la construction de blocs falsifiés
//! dans les tests de vérification ; toute construction honnête passe par
//! [`Block::sign_and_build`].

use maillon_crypto::{hash32, hash_domain, Hash32, SecretKey};
use serde::{Deserialize, Serialize};

use crate::StateError;

/// Domaine de signature de l'en-tête de bloc.
pub const BLOCK_HEADER_DOMAIN: &str = "le-maillon/block-header/v1";
/// Domaine de hachage du bloc complet.
pub const BLOCK_HASH_DOMAIN: &str = "le-maillon/block/v1";

/// Bloc déterministe : hauteur, hash parent, payload canonique, racines,
/// horodatage, signataire, signature ML-DSA-65.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    /// Hauteur du bloc (genesis suivie => 1).
    pub height: u64,
    /// Hash du bloc parent (`Hash32::ZERO` pour le premier bloc).
    pub prev_hash: Hash32,
    /// Payload applicatif canonique (ex. lots énergie postcard).
    pub payload: Vec<u8>,
    /// `BLAKE3(payload)`.
    pub payload_root: Hash32,
    /// Racine d'état après application du payload.
    pub state_root: Hash32,
    /// Horodatage (secondes).
    pub timestamp: i64,
    /// Identifiant de la clé publique signataire (`PublicKey::id()`).
    pub signer: Hash32,
    /// Signature ML-DSA-65 (3309 octets) sur l'en-tête canonique.
    pub signature: Vec<u8>,
}

/// Vue sérialisable de l'en-tête (sans signature) : ordre de champs fixe.
#[derive(Debug, Serialize)]
struct HeaderView<'a> {
    height: u64,
    prev_hash: Hash32,
    payload_root: Hash32,
    state_root: Hash32,
    timestamp: i64,
    signer: Hash32,
    #[serde(skip)]
    _marker: std::marker::PhantomData<&'a ()>,
}

/// Vue sérialisable du bloc complet (avec signature).
#[derive(Debug, Serialize)]
struct FullView<'a> {
    block: &'a Block,
    #[serde(skip)]
    _marker: std::marker::PhantomData<&'a ()>,
}

impl Block {
    /// Construit, signe et scelle un bloc déterministe.
    pub fn sign_and_build(
        height: u64,
        prev_hash: Hash32,
        payload: Vec<u8>,
        state_root: Hash32,
        timestamp: i64,
        key: &SecretKey,
    ) -> Block {
        let payload_root = hash32(&payload);
        let signer = key.public_key().id();
        let unsigned = HeaderView {
            height,
            prev_hash,
            payload_root,
            state_root,
            timestamp,
            signer,
            _marker: std::marker::PhantomData,
        };
        let header_bytes =
            maillon_crypto::canonical_encode(&unsigned).expect("encodage canonique infaillible");
        let signature = key
            .sign(BLOCK_HEADER_DOMAIN, &header_bytes)
            .to_bytes();
        Block {
            height,
            prev_hash,
            payload,
            payload_root,
            state_root,
            timestamp,
            signer,
            signature,
        }
    }

    /// Octets canoniques de l'en-tête signé (sans la signature).
    pub fn canonical_header_bytes(&self) -> Vec<u8> {
        let unsigned = HeaderView {
            height: self.height,
            prev_hash: self.prev_hash,
            payload_root: self.payload_root,
            state_root: self.state_root,
            timestamp: self.timestamp,
            signer: self.signer,
            _marker: std::marker::PhantomData,
        };
        maillon_crypto::canonical_encode(&unsigned).expect("encodage canonique infaillible")
    }

    /// Octets canoniques du bloc complet (avec signature).
    pub fn canonical_bytes(&self) -> Vec<u8> {
        maillon_crypto::canonical_encode(&FullView { block: self, _marker: std::marker::PhantomData })
            .expect("encodage canonique infaillible")
    }

    /// Hash du bloc : `BLAKE3(BLOCK_HASH_DOMAIN ‖ bloc canonique complet)`.
    pub fn hash(&self) -> Hash32 {
        hash_domain(BLOCK_HASH_DOMAIN, &self.canonical_bytes())
    }

    /// Cohérence interne : `payload_root == BLAKE3(payload)`.
    pub fn check_integrity(&self) -> Result<(), StateError> {
        let expected = hash32(&self.payload);
        if expected != self.payload_root {
            return Err(StateError::PayloadRootMismatch {
                expected: expected.to_string(),
                got: self.payload_root.to_string(),
            });
        }
        Ok(())
    }

    /// Recalcule et remplace la signature du bloc (utilisé après modification
    /// des champs d'en-tête ; le mode honnête passe par `sign_and_build`).
    pub fn sign_header(&mut self, key: &SecretKey) {
        self.signer = key.public_key().id();
        let header = self.canonical_header_bytes();
        self.signature = key.sign(BLOCK_HEADER_DOMAIN, &header).to_bytes();
    }
}
