//! Arbre de Merkle BLAKE3 ordonné + preuves d'inclusion.
//!
//! Modèle (déterministe, résistant aux ambiguïtés de préimage de deuxième
//! ordre) :
//! - feuille : `N0 = H(0x00 || leaf_hash)` ;
//! - nœud interne : `Nk = H(0x01 || left || right)` ;
//! - arbre vide : racine = `H(0x02 || "le-maillon/merkle-empty/v1")` ;
//! - arbre non puissance de 2 : la dernière feuille est **dupliquée** au
//!   niveau 0 pour compléter la puissance de 2 (modèle Bitcoin, préfixes
//!   spécifiques par niveau). L'ordre des feuilles donné par l'appelant est
//!   significatif : le tri applicatif (ex. `(meter_id, meter_seq)`) est à sa
//!   charge (plan §3).
//!
//! Preuve : la marche de vérification reconstruit le nombre de niveaux à
//! partir de `leaf_count`, ce qui permet de rejeter toute preuve avec un
//! nombre de siblings incohérent, un index hors bornes ou un `leaf_count`
//! falsifié.

use serde::{Deserialize, Serialize};

use crate::hash::{hash32, Hash32};

/// Marqueur de racine d'arbre vide : `H(0x02 || "le-maillon/merkle-empty/v1")`.
fn empty_root() -> Hash32 {
    let mut buf = Vec::with_capacity(1 + 30);
    buf.push(0x02);
    buf.extend_from_slice(b"le-maillon/merkle-empty/v1");
    hash32(&buf)
}

/// Racine finale : `H(0x03 || leaf_count en u64 LE || noeud_racine)`.
/// Le nombre de feuilles fait partie de l'engagement : une preuve avec un
/// `leaf_count` falsifié est rejetée même si la profondeur coïncide.
fn committed_root(leaf_count: usize, node_root: Hash32) -> Hash32 {
    let mut buf = Vec::with_capacity(1 + 8 + 32);
    buf.push(0x03);
    buf.extend_from_slice(&(leaf_count as u64).to_le_bytes());
    buf.extend_from_slice(node_root.as_bytes());
    hash32(&buf)
}

fn leaf_node_hash(leaf: Hash32) -> Hash32 {
    let mut buf = Vec::with_capacity(33);
    buf.push(0x00);
    buf.extend_from_slice(leaf.as_bytes());
    hash32(&buf)
}

fn node_hash(left: Hash32, right: Hash32) -> Hash32 {
    let mut buf = Vec::with_capacity(65);
    buf.push(0x01);
    buf.extend_from_slice(left.as_bytes());
    buf.extend_from_slice(right.as_bytes());
    hash32(&buf)
}

/// Arbre de Merkle ordonné sur des feuilles déjà hachées ([`Hash32`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleTree {
    leaves: Vec<Hash32>,
    /// Niveaux de nœuds, du niveau 0 (hash de feuilles) jusqu'à la racine.
    levels: Vec<Vec<Hash32>>,
    root: Hash32,
}

impl MerkleTree {
    /// Construit l'arbre depuis des feuilles ordonnées par l'appelant.
    /// L'arbre vide est supporté (racine constante).
    pub fn from_leaves(leaves: Vec<Hash32>) -> MerkleTree {
        if leaves.is_empty() {
            return MerkleTree {
                leaves,
                levels: Vec::new(),
                root: empty_root(),
            };
        }

        // Niveau 0 : hash de chaque feuille.
        let mut level: Vec<Hash32> = leaves.iter().map(|&l| leaf_node_hash(l)).collect();

        // Complète la puissance de 2 en dupliquant la dernière feuille.
        let padded = next_power_of_two(level.len());
        let first_copy = *level.last().expect("non vide");
        while level.len() < padded {
            level.push(first_copy);
        }

        let mut levels = vec![level.clone()];
        while level.len() > 1 {
            let mut next = Vec::with_capacity(level.len() / 2);
            for pair in level.chunks(2) {
                next.push(node_hash(pair[0], pair[1]));
            }
            levels.push(next.clone());
            level = next;
        }

        let node_root = level[0];
        let root = committed_root(leaves.len(), node_root);
        MerkleTree { leaves, levels, root }
    }

    /// Racine de l'arbre (déterministe pour les mêmes feuilles dans le même
    /// ordre).
    pub fn root(&self) -> Hash32 {
        self.root
    }

    /// Nombre de feuilles utiles (hors complément de puissance de 2).
    pub fn leaf_count(&self) -> usize {
        self.leaves.len()
    }

    /// Preuve d'inclusion de la feuille `index` (0-based, < `leaf_count`).
    /// `None` pour un arbre vide ou un index hors bornes.
    pub fn inclusion_proof(&self, index: usize) -> Option<MerkleProof> {
        if index >= self.leaves.len() {
            return None;
        }
        let count = self.leaves.len();
        let depth = proof_depth(count);
        let mut siblings = Vec::with_capacity(depth);
        let mut idx = index;
        for level in self.levels.iter().take(depth) {
            let sib = idx ^ 1;
            siblings.push(level[sib]);
            idx >>= 1;
        }
        Some(MerkleProof {
            leaf_index: index,
            leaf_count: count,
            siblings,
        })
    }
}

/// Preuve d'inclusion d'une feuille dans un arbre de `leaf_count` feuilles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleProof {
    /// Index (0-based) de la feuille prouvée.
    pub leaf_index: usize,
    /// Nombre de feuilles de l'arbre (anti-troncature / anti-falsification).
    pub leaf_count: usize,
    /// Siblings ordonnés du niveau 0 vers la racine.
    pub siblings: Vec<Hash32>,
}

/// Vérifie qu'un arbre de `proof.leaf_count` feuilles ordonnées, ayant pour
/// racine `root`, contient bien `leaf` à l'index `proof.leaf_index`.
///
/// Rejette : index hors bornes, `leaf_count` nul ou incohérent, nombre de
/// siblings incohérent avec la profondeur déduite de `leaf_count`, et toute
/// altération de la feuille, d'un sibling ou de la racine.
pub fn verify_inclusion(root: Hash32, leaf: Hash32, proof: &MerkleProof) -> bool {
    if proof.leaf_count == 0 || proof.leaf_index >= proof.leaf_count {
        return false;
    }
    if proof.siblings.len() != proof_depth(proof.leaf_count) {
        return false;
    }

    let mut cur = leaf_node_hash(leaf);
    let mut idx = proof.leaf_index;
    for sibling in &proof.siblings {
        cur = if idx % 2 == 0 {
            node_hash(cur, *sibling)
        } else {
            node_hash(*sibling, cur)
        };
        idx >>= 1;
    }
    committed_root(proof.leaf_count, cur) == root
}

/// Profondeur de preuve pour `count` feuilles : 0 si `count <= 1`, sinon
/// `ceil(log2(count))`.
fn proof_depth(count: usize) -> usize {
    if count <= 1 {
        0
    } else {
        (usize::BITS - (count - 1).leading_zeros()) as usize
    }
}

/// Plus petite puissance de 2 >= `n` (n >= 1).
fn next_power_of_two(n: usize) -> usize {
    n.checked_next_power_of_two().expect("taille d'arbre raisonnable")
}
