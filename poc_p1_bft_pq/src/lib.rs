//! Mini-PoC P1 — ML-DSA-65 (FIPS 204) branché sur le **runtime Malachite 0.5.0 complet**.
//!
//! Ce qui est intégré au réel :
//! - le trait **Malachite** `SigningScheme` (v0.5.0) implémenté par [`scheme::MlDsa65Scheme`]
//!   (ré-export de la crate vendorisée `malachite-signing-mldsa`), vérifié au
//!   moment de la compilation via `assert_signing_scheme::<MlDsa65Scheme>()` ;
//! - signatures ML-DSA-65 de 3309 octets, clés publiques de 1952 octets ;
//! - le **runtime Malachite complet** (`runtime/`, app "channel" upstream) :
//!   machine d'états du moteur `informalsystems-malachitebft-engine`, gossip
//!   libp2p, `TestContext` et `MlDsa65Provider` branchés dans les crates
//!   vendorisées — 4 et 7 nœuds réels sur `127.0.0.1`, ≥ 20 blocs finalisés,
//!   tests de résilience (voir `runtime/tests/network_p1.rs` et
//!   `metrics_runtime.json`).

pub mod harness;
pub mod scheme;

/// Assertion compile-time : `MlDsa65Scheme` est bien un `SigningScheme` Malachite.
pub const fn assert_signing_scheme<T: malachitebft_core_types::SigningScheme>() {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scheme::{MlDsa65Scheme, MlDsaPrivateKey, MLDSA65_PRIVATE_SEED_LEN};
    use crate::scheme::{MLDSA65_PUBLIC_KEY_LEN, MLDSA65_SIGNATURE_LEN};
    use malachitebft_core_types::SigningScheme;

    #[test]
    fn mldsa65_scheme_satisfies_malachite_signing_scheme_trait() {
        assert_signing_scheme::<MlDsa65Scheme>();
    }

    #[test]
    fn sizes_match_fips204_mldsa65() {
        let sk = MlDsaPrivateKey::from_seed(&[7u8; 32]).expect("seed valide");
        assert_eq!(MLDSA65_PRIVATE_SEED_LEN, 32);
        assert_eq!(sk.public_key().as_bytes().len(), MLDSA65_PUBLIC_KEY_LEN);
        let sig = sk.sign(b"message de test").expect("signature");
        assert_eq!(sig.len(), MLDSA65_SIGNATURE_LEN);
        assert_eq!(MLDSA65_SIGNATURE_LEN, 3309);
        assert_eq!(MLDSA65_PUBLIC_KEY_LEN, 1952);
    }

    #[test]
    fn sign_verify_roundtrip_and_scheme_encoding() {
        let sk = MlDsaPrivateKey::from_seed(&[42u8; 32]).expect("seed");
        let msg = b"vote prevote round 0";
        let sig_bytes = sk.sign(msg).expect("signature");
        let decoded = MlDsa65Scheme::decode_signature(&sig_bytes).expect("decodable");
        let reencoded = MlDsa65Scheme::encode_signature(&decoded);
        assert_eq!(reencoded, sig_bytes);
        assert!(sk.public_key().verify(msg, &decoded));
    }

    #[test]
    fn deterministic_signing_same_seed_same_message() {
        let a = MlDsaPrivateKey::from_seed(&[1u8; 32]).expect("seed");
        let b = MlDsaPrivateKey::from_seed(&[1u8; 32]).expect("seed");
        let sa = a.sign(b"msg").expect("sig");
        let sb = b.sign(b"msg").expect("sig");
        // Signer `Signer` de ml-dsa utilise la variante déterministe (contexte vide).
        assert_eq!(sa, sb);
    }
}
