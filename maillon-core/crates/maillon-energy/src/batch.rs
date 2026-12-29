//! [`EnergyBatch`] : lot d'énergie par passerelle et par pas, racine Merkle
//! des relevés signés, preuves d'inclusion vérifiables.

use maillon_crypto::{hash_domain, Hash32, MerkleProof, MerkleTree, SecretKey};
use serde::{Deserialize, Serialize};

use crate::reading::{delta_digest, MeterDelta, MeterReading};
use crate::EnergyError;

/// Domaine de signature d'un lot énergétique (versionné).
pub const BATCH_DOMAIN: &str = "le-maillon/energy-batch/v1";
/// Domaine des feuilles de Merkle (relevés signés).
pub const ENERGY_LEAF_DOMAIN: &str = "le-maillon/energy-leaf/v1";

/// Vue canonique signée d'un lot (sans la signature).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct BatchView<'a> {
    gateway_id: &'a str,
    step: u64,
    signer: Hash32,
    merkle_root: Hash32,
    deltas: &'a [MeterDelta],
    wh_in_total: u64,
    wh_out_total: u64,
}

/// Lot d'énergie on-chain : **une seule transaction par passerelle et par pas**.
///
/// Les `deltas` sont triés par `(meter_id, meter_seq)` ; la racine de Merkle
/// engage les relevés **signés** (feuille = `H(ENERGY_LEAF_DOMAIN ‖ encodage
/// canonique du relevé signé)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnergyBatch {
    /// Identifiant de la passerelle.
    pub gateway_id: String,
    /// Pas de temps (15 min simulées : 1..=24).
    pub step: u64,
    /// Identifiant de la clé publique signataire (`PublicKey::id()`).
    pub signer: Hash32,
    /// Racine Merkle BLAKE3 des relevés signés.
    pub merkle_root: Hash32,
    /// Deltas triés par `(meter_id, meter_seq)`.
    pub deltas: Vec<MeterDelta>,
    /// Total Wh injectés du lot.
    pub wh_in_total: u64,
    /// Total Wh sortis du lot.
    pub wh_out_total: u64,
    /// Signature ML-DSA-65 de la passerelle (3309 octets).
    pub signature: maillon_crypto::Signature,
}

/// Feuille de Merkle d'un relevé signé.
pub fn energy_leaf(reading: &MeterReading) -> Hash32 {
    hash_domain(ENERGY_LEAF_DOMAIN, &reading_canonical(reading))
}

/// Pas d'agrégation vérifiée des totaux d'un lot — helper pur extrait du
/// code de production (utilisé par `EnergyBatch::recompute_totals`,
/// `EnergyBatch::check_structure` et `Gateway::seal_batch`) pour être prouvé
/// par Kani sur des entrées symboliques `u64` :
///
/// `Ok((acc_in + wh_in, acc_out + wh_out))` ssi **les deux** additions
/// tiennent dans `u64`, sinon `Err(EnergyError::Overflow)`.
pub fn checked_totals_step(
    acc_in: u64,
    acc_out: u64,
    wh_in: u64,
    wh_out: u64,
) -> Result<(u64, u64), EnergyError> {
    let acc_in = acc_in.checked_add(wh_in).ok_or(EnergyError::Overflow)?;
    let acc_out = acc_out.checked_add(wh_out).ok_or(EnergyError::Overflow)?;
    Ok((acc_in, acc_out))
}

fn reading_canonical(reading: &MeterReading) -> Vec<u8> {
    maillon_crypto::canonical_encode(reading).expect("encodage canonique infaillible")
}

impl EnergyBatch {
    /// Construit et signe un lot depuis des deltas déjà triés.
    pub fn sign(
        gateway_id: &str,
        step: u64,
        merkle_root: Hash32,
        deltas: Vec<MeterDelta>,
        wh_in_total: u64,
        wh_out_total: u64,
        key: &SecretKey,
    ) -> EnergyBatch {
        let signer = key.public_key().id();
        let view = BatchView {
            gateway_id,
            step,
            signer,
            merkle_root,
            deltas: &deltas,
            wh_in_total,
            wh_out_total,
        };
        let bytes =
            maillon_crypto::canonical_encode(&view).expect("encodage canonique infaillible");
        EnergyBatch {
            gateway_id: gateway_id.to_string(),
            step,
            signer,
            merkle_root,
            deltas,
            wh_in_total,
            wh_out_total,
            signature: key.sign(BATCH_DOMAIN, &bytes),
        }
    }

    /// Recalcule la signature du lot sur son contenu courant.
    pub fn re_sign(&mut self, key: &SecretKey) {
        let bytes = self.signed_bytes();
        self.signature = key.sign(BATCH_DOMAIN, &bytes);
    }

    /// Recalcule les totaux du lot à partir des deltas (arithmétique vérifiée :
    /// `Err(EnergyError::Overflow)` si la somme des deltas dépasse `u64::MAX`,
    /// auquel cas les totaux du lot ne sont pas modifiés).
    pub fn recompute_totals(&mut self) -> Result<(), EnergyError> {
        let mut totals = (0u64, 0u64);
        for d in &self.deltas {
            totals = checked_totals_step(totals.0, totals.1, d.wh_in, d.wh_out)?;
        }
        self.wh_in_total = totals.0;
        self.wh_out_total = totals.1;
        Ok(())
    }

    /// Octets canoniques signés (vue sans signature).
    pub fn signed_bytes(&self) -> Vec<u8> {
        let view = BatchView {
            gateway_id: &self.gateway_id,
            step: self.step,
            signer: self.signer,
            merkle_root: self.merkle_root,
            deltas: &self.deltas,
            wh_in_total: self.wh_in_total,
            wh_out_total: self.wh_out_total,
        };
        maillon_crypto::canonical_encode(&view).expect("encodage canonique infaillible")
    }

    /// Vérifie la signature du lot avec la clé publique de la passerelle.
    pub fn verify(&self, key: &maillon_crypto::PublicKey) -> bool {
        maillon_crypto::PublicKey::verify(BATCH_DOMAIN, &self.signed_bytes(), key, &self.signature)
    }

    /// Cohérence structurelle du lot (signature non vérifiée ici) :
    /// deltas triés, totaux conformes, pas >= 1.
    pub fn check_structure(&self) -> Result<(), EnergyError> {
        if self.step == 0 {
            return Err(EnergyError::InvalidBatch("step doit être >= 1".into()));
        }
        let mut sorted = self.deltas.clone();
        sorted.sort();
        if sorted != self.deltas {
            return Err(EnergyError::InvalidBatch(
                "deltas non triés par (meter_id, meter_seq)".into(),
            ));
        }
        // Totaux vérifiés : un débordement u64 des deltas rend la structure
        // invalide (les totaux déclarés ne pourraient pas correspondre).
        let mut totals = (0u64, 0u64);
        for d in &self.deltas {
            totals = checked_totals_step(totals.0, totals.1, d.wh_in, d.wh_out)?;
        }
        if totals.0 != self.wh_in_total || totals.1 != self.wh_out_total {
            return Err(EnergyError::InvalidBatch(format!(
                "totaux incohérents : deltas ({}, {}) != lot ({}, {})",
                totals.0, totals.1, self.wh_in_total, self.wh_out_total
            )));
        }
        Ok(())
    }

    /// Digest de déduplication d'un delta du lot (délégué à `delta_digest`).
    pub fn delta_digest(delta: &MeterDelta) -> Hash32 {
        delta_digest(delta)
    }
}

/// Lot scellé par une passerelle : le lot signé + l'arbre de Merkle des
/// relevés signés (pour générer les preuves d'inclusion).
#[derive(Debug, Clone)]
pub struct SealedBatch {
    /// Lot signé prêt à être transmis on-chain.
    pub batch: EnergyBatch,
    /// Feuilles de Merkle (une par relevé, ordre trié canonique).
    pub(crate) leaves: Vec<Hash32>,
    /// Arbre de Merkle des feuilles.
    pub(crate) tree: MerkleTree,
}

impl SealedBatch {
    /// Reconstitue un lot scellé depuis un lot signé et les relevés signés
    /// qui l'ont produit (tri canonique `(meter_id, meter_seq)`).
    ///
    /// Renvoie `None` si les relevés ne reproduisent pas la racine de Merkle
    /// engagée par le lot (altération ou relevés étrangers au lot).
    pub fn from_readings(batch: EnergyBatch, readings: &[MeterReading]) -> Option<SealedBatch> {
        let mut sorted: Vec<MeterReading> = readings.to_vec();
        sorted.sort_by(|a, b| (&a.meter_id.0, a.meter_seq).cmp(&(&b.meter_id.0, b.meter_seq)));
        let leaves: Vec<Hash32> = sorted.iter().map(|r| energy_leaf(r)).collect();
        let tree = MerkleTree::from_leaves(leaves.clone());
        if tree.root() != batch.merkle_root {
            return None;
        }
        Some(SealedBatch {
            batch,
            leaves,
            tree,
        })
    }

    /// Feuilles de Merkle (ordre trié par `(meter_id, meter_seq)`).
    pub fn leaves(&self) -> &[Hash32] {
        &self.leaves
    }

    /// Preuve d'inclusion d'un relevé précis dans le lot.
    ///
    /// `None` si le relevé ne fait pas partie du lot.
    pub fn inclusion_proof(&self, reading: &MeterReading) -> Option<MerkleProof> {
        let leaf = energy_leaf(reading);
        let index = self.leaves.iter().position(|&l| l == leaf)?;
        self.tree.inclusion_proof(index)
    }
}

/// Vérifie qu'un relevé précis est inclus dans un lot, via une preuve
/// d'inclusion générée par la passerelle (vérifiable par `maillon-crypto`).
pub fn verify_batch_inclusion(
    batch: &EnergyBatch,
    reading: &MeterReading,
    proof: &MerkleProof,
) -> bool {
    let leaf = energy_leaf(reading);
    maillon_crypto::verify_inclusion(batch.merkle_root, leaf, proof)
}
