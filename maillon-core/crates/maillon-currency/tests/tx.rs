//! Tests de transaction monnaie locale : `tx_id` canonique, signature
//! ML-DSA-65 déterministe (domaine dédié) et aller-retour canonique.

use maillon_crypto::{canonical_decode, canonical_encode, SecretKey};
use maillon_state::AccountId;
use maillon_currency::{tx_id_of, CurrencyTx, CurrencyTxKind, TxBody, Units};

/// Clé de test : graine de 32 octets dérivée du `seed` (les graines du plan
/// — 101, 301, 401… — ne tiennent pas dans un `u8` seul, on encode en LE
/// dans les 2 premiers octets pour des clés distinctes et déterministes).
fn key(seed: u16) -> SecretKey {
    let mut bytes = [0u8; 32];
    bytes[..2].copy_from_slice(&seed.to_le_bytes());
    SecretKey::from_seed(&bytes).expect("clé")
}
fn body() -> TxBody {
    TxBody {
        from: AccountId("citoyen-1".into()),
        kind: CurrencyTxKind::Transfer { to: AccountId("commercant-1".into()), amount: Units(6_000_000) },
        created_at_ms: 1_700_000_000_000,
        nonce: 0,
    }
}

#[test]
fn tx_id_is_deterministic_and_binds_body() {
    let b = body();
    assert_eq!(tx_id_of(&b), tx_id_of(&b));
    assert_eq!(tx_id_of(&b).0.len(), 64);
    let mut other = b.clone();
    other.nonce = 1;
    assert_ne!(tx_id_of(&b), tx_id_of(&other));
}

#[test]
fn sign_and_verify_roundtrip_uses_mldsa65() {
    let sk = key(301);
    let tx = CurrencyTx::sign(body(), &sk);
    assert_eq!(tx.signature.as_bytes().len(), 3309);
    assert!(tx.verify_signature(&sk.public_key()));
    assert_eq!(tx.tx_id(), tx_id_of(&tx.body));
    // signature déterministe (variante ML-DSA déterministe de maillon-crypto)
    assert_eq!(tx.signature, CurrencyTx::sign(body(), &sk).signature);
}

#[test]
fn tampered_body_or_wrong_key_is_rejected() {
    let sk = key(301);
    let mut tx = CurrencyTx::sign(body(), &sk);
    assert!(!tx.verify_signature(&key(302).public_key()));
    tx.body.kind = CurrencyTxKind::Transfer { to: AccountId("commercant-2".into()), amount: Units(6_000_000) };
    assert!(!tx.verify_signature(&sk.public_key()));
}

#[test]
fn canonical_roundtrip_of_signed_tx() {
    let sk = key(301);
    let tx = CurrencyTx::sign(body(), &sk);
    let bytes = canonical_encode(&tx).expect("encode");
    let back: CurrencyTx = canonical_decode(&bytes).expect("decode");
    assert_eq!(back, tx);
}
