//! Tests d'intégration négatifs : un vote forgé, une signature ML-DSA-65 invalide,
//! une clé usurpée et un en-tête modifié doivent être rejetés.

use poc_p1_bft_pq::harness::{Header, Tx, Vote, VoteType, Validator, header_hash, txs_root};
use poc_p1_bft_pq::scheme::{MlDsa65Scheme, MLDSA65_SIGNATURE_LEN};
use malachitebft_core_types::SigningScheme;

#[test]
fn vote_forge_par_un_autre_validateur_est_rejete() {
    let honest = Validator::from_deterministic_seed(0);
    let attacker = Validator::from_deterministic_seed(999);
    let header = Header {
        height: 1,
        prev_hash: [0u8; 32],
        txs_root: txs_root(&[Tx::new(1, 0)]),
        proposer_id: 0,
        timestamp_ms: 0,
    };
    let forged = Vote {
        height: 1,
        round: 0,
        vote_type: VoteType::Prevote,
        block_hash: header_hash(&header),
        validator_id: honest.id,
    };
    let sig = attacker.sk.sign(&forged.to_sign_bytes()).expect("signature de l'attaquant");
    let decoded = MlDsa65Scheme::decode_signature(&sig).expect("longueur valide");
    assert!(
        !honest.pk.verify(&forged.to_sign_bytes(), &decoded),
        "un vote usurpé doit être rejeté par la vérification ML-DSA-65"
    );
}

#[test]
fn signature_modifiee_est_rejetee() {
    let v = Validator::from_deterministic_seed(1);
    let msg = b"LEMAILLON-VOTE-v1-forge";
    let mut sig = v.sk.sign(msg).expect("sig");
    sig[42] ^= 0x40;
    let decoded = MlDsa65Scheme::decode_signature(&sig).expect("longueur valide");
    assert!(!v.pk.verify(msg, &decoded));
}

#[test]
fn signature_invalide_de_mauvaise_longueur_produit_erreur_display() {
    let err = MlDsa65Scheme::decode_signature(&[0u8; MLDSA65_SIGNATURE_LEN - 1]).unwrap_err();
    let rendered = err.to_string();
    assert!(rendered.contains("3309"));
    assert!(rendered.contains("ML-DSA-65"));
}

#[test]
fn en_tete_modifie_apres_signature_est_rejete() {
    let proposer = Validator::from_deterministic_seed(0);
    let header = Header {
        height: 7,
        prev_hash: [3u8; 32],
        txs_root: txs_root(&[Tx::new(7, 0), Tx::new(7, 1)]),
        proposer_id: 0,
        timestamp_ms: 0,
    };
    let sig = proposer.sk.sign(&header.to_sign_bytes()).expect("sig");
    let mut forged_header = header.clone();
    forged_header.height = 8; // fraude sur la hauteur
    let decoded = MlDsa65Scheme::decode_signature(&sig).expect("decodable");
    assert!(!proposer.pk.verify(&forged_header.to_sign_bytes(), &decoded));
}

#[test]
fn sans_quorum_les_blocs_ne_sont_pas_finalises() {
    // 4 validateurs (quorum 3), seuls 2 honnêtes : aucun bloc ne doit être finalisé.
    let r = poc_p1_bft_pq::harness::run_network(4, 20, 2);
    assert_eq!(r.blocks_finalized, 0);
    assert_eq!(r.quorum, 3);
}
