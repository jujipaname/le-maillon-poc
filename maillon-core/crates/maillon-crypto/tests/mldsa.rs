//! Tests TDD maillon-crypto — ML-DSA-65 (FIPS 204) : tailles, signature/vérification
//! avec domaine applicatif, rejet de signatures mutées, chargement par graine.

use maillon_crypto::{CryptoError, PublicKey, SecretKey, Signature, MLDSA65_PRIVATE_SEED_LEN, MLDSA65_PUBLIC_KEY_LEN, MLDSA65_SIGNATURE_LEN};

#[test]
fn fips204_sizes_mldsa65() {
    assert_eq!(MLDSA65_PRIVATE_SEED_LEN, 32);
    assert_eq!(MLDSA65_PUBLIC_KEY_LEN, 1952);
    assert_eq!(MLDSA65_SIGNATURE_LEN, 3309);

    let sk = SecretKey::from_seed(&[7u8; 32]).expect("seed 32 o");
    assert_eq!(sk.public_key().as_bytes().len(), MLDSA65_PUBLIC_KEY_LEN);
    let sig = sk.sign("le-maillon/test/v1", b"message");
    assert_eq!(sig.as_bytes().len(), MLDSA65_SIGNATURE_LEN);
}

#[test]
fn sign_verify_roundtrip_with_domain() {
    let sk = SecretKey::from_seed(&[42u8; 32]).expect("seed");
    let pk = sk.public_key();
    let msg = b"releve compteur m-01";

    let sig = sk.sign("le-maillon/energy-reading/v1", msg);
    assert!(PublicKey::verify("le-maillon/energy-reading/v1", msg, &pk, &sig));
}

#[test]
fn wrong_domain_fails_verification() {
    let sk = SecretKey::from_seed(&[42u8; 32]).expect("seed");
    let pk = sk.public_key();
    let msg = b"releve";
    let sig = sk.sign("le-maillon/energy-reading/v1", msg);
    // Le domaine fait partie du message signé : un autre domaine doit échouer.
    assert!(!PublicKey::verify("le-maillon/energy-batch/v1", msg, &pk, &sig));
    assert!(!PublicKey::verify("", msg, &pk, &sig));
}

#[test]
fn mutated_signature_rejected() {
    let sk = SecretKey::from_seed(&[9u8; 32]).expect("seed");
    let pk = sk.public_key();
    let msg = b"tamper";
    let mut raw = sk.sign("le-maillon/test/v1", msg).to_bytes();
    for flip_at in [0usize, 1_654, MLDSA65_SIGNATURE_LEN - 1] {
        raw[flip_at] ^= 0x01;
        let sig = Signature::from_bytes(raw.clone());
        assert!(!PublicKey::verify("le-maillon/test/v1", msg, &pk, &sig), "bit {flip_at}");
        raw[flip_at] ^= 0x01; // restaure
    }
}

#[test]
fn wrong_message_rejected() {
    let sk = SecretKey::from_seed(&[5u8; 32]).expect("seed");
    let pk = sk.public_key();
    let sig = sk.sign("le-maillon/test/v1", b"message original");
    assert!(!PublicKey::verify("le-maillon/test/v1", b"message falsifie", &pk, &sig));
}

#[test]
fn deterministic_same_seed_same_signature() {
    let a = SecretKey::from_seed(&[1u8; 32]).expect("seed");
    let b = SecretKey::from_seed(&[1u8; 32]).expect("seed");
    assert_eq!(a.public_key().as_bytes(), b.public_key().as_bytes());
    assert_eq!(
        a.sign("le-maillon/test/v1", b"msg").to_bytes(),
        b.sign("le-maillon/test/v1", b"msg").to_bytes(),
    );
}

#[test]
fn load_from_seed_matches_original_keypair() {
    let seed = [0xA5u8; 32];
    let sk1 = SecretKey::from_seed(&seed).expect("seed");
    let sk2 = SecretKey::from_seed(&seed).expect("seed");
    let msg = b"persist";
    let sig = sk1.sign("le-maillon/test/v1", msg);
    assert!(PublicKey::verify("le-maillon/test/v1", msg, &sk2.public_key(), &sig));
}

#[test]
fn wrong_seed_length_rejected() {
    assert!(matches!(
        SecretKey::from_seed(&[0u8; 31]),
        Err(CryptoError::WrongLength { .. })
    ));
    assert!(matches!(
        SecretKey::from_seed(&[0u8; 33]),
        Err(CryptoError::WrongLength { .. })
    ));
}

#[test]
fn public_key_decode_rejects_bad_length() {
    assert!(PublicKey::decode(&[0u8; 1951]).is_err());
    assert!(PublicKey::decode(&[0u8; 1953]).is_err());
    let sk = SecretKey::from_seed(&[3u8; 32]).expect("seed");
    let decoded = PublicKey::decode(sk.public_key().as_bytes()).expect("pk valide");
    assert_eq!(decoded.as_bytes(), sk.public_key().as_bytes());
}

#[test]
fn all_zero_signature_decodes_but_fails_verification() {
    let sk = SecretKey::from_seed(&[11u8; 32]).expect("seed");
    let pk = sk.public_key();
    let sig = Signature::from_bytes(vec![0u8; MLDSA65_SIGNATURE_LEN]);
    assert_eq!(sig.as_bytes().len(), MLDSA65_SIGNATURE_LEN);
    assert!(!PublicKey::verify("le-maillon/test/v1", b"msg", &pk, &sig));
}
