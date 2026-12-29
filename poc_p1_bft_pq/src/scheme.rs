//! Schéma de signature ML-DSA-65 (FIPS 204) implémentant le trait Malachite
//! `malachitebft_core_types::SigningScheme` (crate `informalsystems-malachitebft-core-types` 0.5.0).
//!
//! Depuis l'intégration du runtime réseau réel, l'implémentation vit dans le
//! crate vendorisé [`malachitebft-signing-mldsa`](https://github.com/informalsystems/malachite)
//! (`vendor/malachite-signing-mldsa`), qui est la même implémentation branchée
//! dans le `TestContext` Malachite (vendor/malachite-test) et le runtime
//! (`runtime/`). Ce module en est le ré-export : tous les tests existants
//! (schéma, harnais local, négatifs) continuent de vérifier cette API.
//!
//! Tailles FIPS 204 pour ML-DSA-65 :
//! - signature encodée : **3309 octets** ;
//! - clé publique : **1952 octets** ;
//! - graine (seed) de clé privée : **32 octets**.

pub use malachitebft_signing_mldsa::{
    DecodingError as MlDsaDecodingError, MlDsa65 as MlDsa65Scheme, PrivateKey as MlDsaPrivateKey,
    PublicKey as MlDsaPublicKey, Signature as MlDsaSignature, MLDSA65_PRIVATE_SEED_LEN,
    MLDSA65_PUBLIC_KEY_LEN, MLDSA65_SIGNATURE_LEN,
};

/// Assertion compile-time : `MlDsa65Scheme` est bien un `SigningScheme` Malachite.
pub const fn assert_signing_scheme<T: malachitebft_core_types::SigningScheme>() {}

#[cfg(test)]
mod tests {
    use super::*;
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

    #[test]
    fn decode_signature_rejects_wrong_length_with_display_error() {
        let short = vec![0u8; MLDSA65_SIGNATURE_LEN - 1];
        let err = MlDsa65Scheme::decode_signature(&short).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("3309"), "message Display attendu, obtenu : {msg}");
        assert!(msg.contains("ML-DSA-65"), "message Display attendu, obtenu : {msg}");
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
