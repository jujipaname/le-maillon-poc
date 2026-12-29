//! Tests TDD maillon-crypto — BLAKE3 : Hash32, domaines applicatifs,
//! déterminisme, arbre de Merkle ordonné et preuves d'inclusion (valides ET
//! falsifiées : sibling muté, feuille mutée, mauvais index, mauvaise racine,
//! leaf_count incohérent, nombre de siblings incohérent).

use maillon_crypto::{
    hash32, hash_domain, verify_inclusion, Hash32, MerkleProof, MerkleTree,
};

fn leaves(n: usize) -> Vec<Hash32> {
    (0..n).map(|i| hash32(format!("feuille-{i}").as_bytes())).collect()
}

// ---------------------------------------------------------------- BLAKE3 ---

#[test]
fn hash32_is_blake3_and_deterministic() {
    let a = hash32(b"abc");
    let b = hash32(b"abc");
    let c = hash32(b"abd");
    assert_eq!(a, b);
    assert_ne!(a, c);
    assert_eq!(a.as_bytes().len(), 32);
}

#[test]
fn hash_domain_separates_domains() {
    let msg = b"payload commun";
    let a = hash_domain("le-maillon/energy-reading/v1", msg);
    let b = hash_domain("le-maillon/energy-batch/v1", msg);
    let c = hash_domain("le-maillon/energy-reading/v1", msg);
    assert_eq!(a, c);
    assert_ne!(a, b, "domaines différents => hash différents");
    assert_ne!(a, hash32(msg), "hash avec domaine != hash brut");
    // Un domaine préfixé ne doit pas masquer un autre (pas d'ambiguïté de concaténation).
    assert_ne!(
        hash_domain("abc", b"def"),
        hash_domain("abcd", b"ef"),
    );
}

// ---------------------------------------------------------------- Merkle ---

#[test]
fn merkle_empty_tree_has_deterministic_root_and_no_proof() {
    let t1 = MerkleTree::from_leaves(vec![]);
    let t2 = MerkleTree::from_leaves(vec![]);
    assert_eq!(t1.root(), t2.root());
    assert!(t1.inclusion_proof(0).is_none());
    assert!(t1.inclusion_proof(usize::MAX).is_none());
}

#[test]
fn merkle_single_leaf_root_and_proof() {
    let leaf = hash32(b"unique");
    let t = MerkleTree::from_leaves(vec![leaf]);
    let proof = t.inclusion_proof(0).expect("preuve index 0");
    assert_eq!(proof.leaf_index, 0);
    assert_eq!(proof.leaf_count, 1);
    assert!(proof.siblings.is_empty());
    assert!(verify_inclusion(t.root(), leaf, &proof));
}

#[test]
fn merkle_power_of_two_all_indices_verify() {
    for n in [2usize, 4, 8, 16] {
        let ls = leaves(n);
        let t = MerkleTree::from_leaves(ls.clone());
        for i in 0..n {
            let proof = t.inclusion_proof(i).expect("preuve");
            assert!(
                verify_inclusion(t.root(), ls[i], &proof),
                "n={n} index={i}"
            );
        }
    }
}

#[test]
fn merkle_non_power_of_two_all_indices_verify() {
    for n in [3usize, 5, 6, 7, 9, 12, 13, 100, 288] {
        let ls = leaves(n);
        let t = MerkleTree::from_leaves(ls.clone());
        for i in 0..n {
            let proof = t.inclusion_proof(i).expect("preuve");
            assert!(
                verify_inclusion(t.root(), ls[i], &proof),
                "n={n} index={i}"
            );
        }
    }
}

#[test]
fn merkle_root_is_deterministic_and_order_sensitive() {
    let mut ls = leaves(16);
    let t1 = MerkleTree::from_leaves(ls.clone());
    let t2 = MerkleTree::from_leaves(ls.clone());
    assert_eq!(t1.root(), t2.root(), "même ordre => même racine");

    ls.swap(0, 15);
    let t3 = MerkleTree::from_leaves(ls);
    assert_ne!(t1.root(), t3.root(), "ordre différent => racine différente");
}

#[test]
fn merkle_proof_is_not_valid_for_wrong_leaf() {
    let ls = leaves(7);
    let t = MerkleTree::from_leaves(ls.clone());
    let proof = t.inclusion_proof(3).expect("preuve");
    assert!(verify_inclusion(t.root(), ls[3], &proof));
    assert!(!verify_inclusion(t.root(), ls[4], &proof), "feuille mutée/étrangère");
    assert!(!verify_inclusion(t.root(), hash32(b"forgee"), &proof));
}

#[test]
fn merkle_falsified_sibling_rejected() {
    let ls = leaves(6);
    let t = MerkleTree::from_leaves(ls.clone());
    let mut proof = t.inclusion_proof(2).expect("preuve");
    proof.siblings[0] = hash32(b"sibling mute");
    assert!(!verify_inclusion(t.root(), ls[2], &proof));
    // Dernier sibling muté aussi.
    let mut proof2 = t.inclusion_proof(2).expect("preuve");
    let last = proof2.siblings.len() - 1;
    proof2.siblings[last] = proof2.siblings[last]; // no-op pour clarté
    proof2.siblings[last] = hash32(b"dernier mute");
    assert!(!verify_inclusion(t.root(), ls[2], &proof2));
}

#[test]
fn merkle_wrong_index_rejected() {
    let ls = leaves(6);
    let t = MerkleTree::from_leaves(ls.clone());
    let proof_for_1 = t.inclusion_proof(1).expect("preuve");
    // Réutilise la preuve de l'index 1 en prétendant vérifier l'index 2.
    let forged = MerkleProof {
        leaf_index: 2,
        leaf_count: proof_for_1.leaf_count,
        siblings: proof_for_1.siblings.clone(),
    };
    assert!(!verify_inclusion(t.root(), ls[2], &forged));
    assert!(verify_inclusion(t.root(), ls[1], &proof_for_1));
}

#[test]
fn merkle_wrong_root_rejected() {
    let ls = leaves(6);
    let t = MerkleTree::from_leaves(ls.clone());
    let proof = t.inclusion_proof(0).expect("preuve");
    assert!(!verify_inclusion(hash32(b"mauvaise racine"), ls[0], &proof));
    assert!(!verify_inclusion(Hash32::ZERO, ls[0], &proof));
}

#[test]
fn merkle_inconsistent_leaf_count_rejected() {
    let ls = leaves(6);
    let t = MerkleTree::from_leaves(ls.clone());
    let proof = t.inclusion_proof(2).expect("preuve");
    for bad_count in [0usize, 1, 5, 7, 12] {
        let forged = MerkleProof {
            leaf_index: proof.leaf_index,
            leaf_count: bad_count,
            siblings: proof.siblings.clone(),
        };
        assert!(!verify_inclusion(t.root(), ls[2], &forged), "leaf_count={bad_count}");
    }
}

#[test]
fn merkle_wrong_sibling_count_rejected() {
    let ls = leaves(6);
    let t = MerkleTree::from_leaves(ls.clone());
    let proof = t.inclusion_proof(2).expect("preuve");
    // Trop peu de siblings : la marche ne reconstruit pas la racine.
    let mut truncated = proof.clone();
    truncated.siblings.pop();
    assert!(!verify_inclusion(t.root(), ls[2], &truncated));
    // Trop de siblings.
    let mut padded = proof.clone();
    padded.siblings.push(hash32(b"en trop"));
    assert!(!verify_inclusion(t.root(), ls[2], &padded));
}

#[test]
fn merkle_out_of_range_index_rejected() {
    let ls = leaves(6);
    let t = MerkleTree::from_leaves(ls.clone());
    assert!(t.inclusion_proof(6).is_none(), "index hors bornes");
    assert!(t.inclusion_proof(usize::MAX).is_none());

    let proof = t.inclusion_proof(0).expect("preuve");
    let forged = MerkleProof {
        leaf_index: 6, // >= leaf_count
        leaf_count: 6,
        siblings: proof.siblings.clone(),
    };
    assert!(!verify_inclusion(t.root(), ls[0], &forged));
}
