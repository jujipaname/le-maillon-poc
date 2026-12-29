//! Encodage canonique binaire (postcard) : même valeur => mêmes octets, sur
//! toutes les plateformes.
//!
//! Postcard est déterministe pour les types utilisés dans `maillon-core` :
//! entiers en varint LE, longueur des séquences en varint, `BTreeMap` itéré
//! dans l'ordre trié. Toute structure destinée à être hachée ou signée doit
//! passer par [`canonical_encode`].

use serde::{de::DeserializeOwned, Serialize};

use crate::CryptoError;

/// Encode une valeur en octets canoniques (postcard).
pub fn canonical_encode<T: Serialize>(value: &T) -> Result<Vec<u8>, CryptoError> {
    postcard::to_allocvec(value).map_err(|e| CryptoError::Encoding(e.to_string()))
}

/// Décode une valeur depuis des octets canoniques (postcard, stricte).
pub fn canonical_decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, CryptoError> {
    postcard::from_bytes(bytes).map_err(|e| CryptoError::Encoding(e.to_string()))
}
