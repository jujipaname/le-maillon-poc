//! [`Gateway`] : passerelle d'agrégation des relevés.
//!
//! Vérification à réception (plan §3) : signature ML-DSA-65 du compteur
//! enregistré, `meter_seq` strictement croissante par compteur, déduplication
//! idempotente `(meter_id, meter_seq)` (réémission identique acceptée sans
//! dupliquer, contenu différent rejeté). Une seule transaction batchée par
//! passerelle et par pas.

use std::collections::BTreeMap;

use maillon_crypto::{Hash32, SecretKey};
use maillon_state::MeterId;
use serde::{Deserialize, Serialize};

use crate::batch::{checked_totals_step, energy_leaf, EnergyBatch, SealedBatch};
use crate::reading::{delta_digest, MeterReading};
use crate::EnergyError;

/// État local de la passerelle (vue d'un compteur déjà vu).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct GatewaySeen {
    last_seq: u64,
    digests: BTreeMap<u64, Hash32>,
}

/// Passerelle d'agrégation : reçoit les relevés signés de ses compteurs et
/// scelle un lot unique par pas de temps.
pub struct Gateway {
    id: String,
    key: SecretKey,
    /// Dernière séquence + digests par compteur.
    seen: BTreeMap<MeterId, GatewaySeen>,
    /// Relevés acceptés, non encore scellés (ordre de réception).
    pending: Vec<MeterReading>,
}

impl Gateway {
    /// Crée une passerelle avec sa clé ML-DSA-65.
    pub fn new(id: &str, key: SecretKey) -> Gateway {
        Gateway {
            id: id.to_string(),
            key,
            seen: BTreeMap::new(),
            pending: Vec::new(),
        }
    }

    /// Identifiant de la passerelle.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Nombre de relevés en attente de scellement.
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Accepte (ou rejette) un relevé signé émis par le compteur `meter_pk`.
    ///
    /// Ordre des règles (explicite, testé) :
    /// 1. signature ML-DSA-65 du compteur ;
    /// 2. `(meter_id, meter_seq)` déjà vu : digest identique => idempotent
    ///    (réémission acceptée sans dupliquer), digest différent => rejet ;
    /// 3. `meter_seq` strictement croissante (>= 1) par compteur.
    pub fn accept(
        &mut self,
        reading: MeterReading,
        meter_pk: &maillon_crypto::PublicKey,
    ) -> Result<(), EnergyError> {
        if !reading.verify(meter_pk) {
            return Err(EnergyError::InvalidSignature {
                context: format!("relevé {}#{}", reading.meter_id.0, reading.meter_seq),
            });
        }
        if reading.meter_seq == 0 {
            return Err(EnergyError::SequenceNotIncreasing {
                meter: reading.meter_id.0.clone(),
                last: 0,
                got: 0,
            });
        }

        let digest = delta_digest(&reading.delta());
        let entry = self
            .seen
            .entry(reading.meter_id.clone())
            .or_insert_with(|| GatewaySeen {
                last_seq: 0,
                digests: BTreeMap::new(),
            });

        if let Some(&previous) = entry.digests.get(&reading.meter_seq) {
            if previous == digest {
                return Ok(()); // réémission idempotente : pas de duplication
            }
            return Err(EnergyError::ConflictingDuplicate {
                meter: reading.meter_id.0.clone(),
                seq: reading.meter_seq,
            });
        }

        if reading.meter_seq <= entry.last_seq {
            return Err(EnergyError::SequenceNotIncreasing {
                meter: reading.meter_id.0.clone(),
                last: entry.last_seq,
                got: reading.meter_seq,
            });
        }

        entry.last_seq = reading.meter_seq;
        entry.digests.insert(reading.meter_seq, digest);
        self.pending.push(reading);
        Ok(())
    }

    /// Scelle le lot du pas `step` : deltas triés, racine Merkle des relevés
    /// signés, totaux, signature de la passerelle.
    ///
    /// Renvoie `None` si aucun relevé n'est en attente, **ou** si les totaux
    /// du lot déborderaient `u64::MAX` (arithmétique vérifiée) : dans ce cas
    /// les relevés restent en attente (aucune perte, aucun panic).
    pub fn seal_batch(&mut self, step: u64) -> Option<SealedBatch> {
        if self.pending.is_empty() {
            return None;
        }

        // Totaux vérifiés d'abord (helper pur `checked_totals_step`) : en cas
        // de débordement, on sort avant de consommer `pending` (les relevés
        // restent en attente).
        let mut totals = (0u64, 0u64);
        for reading in &self.pending {
            totals = checked_totals_step(totals.0, totals.1, reading.wh_in, reading.wh_out).ok()?;
        }
        let (wh_in_total, wh_out_total) = totals;

        let readings = std::mem::take(&mut self.pending);

        // Tri canonique par (meter_id, meter_seq).
        let mut sorted = readings;
        sorted.sort_by(|a, b| {
            (&a.meter_id.0, a.meter_seq).cmp(&(&b.meter_id.0, b.meter_seq))
        });

        let leaves: Vec<Hash32> = sorted.iter().map(energy_leaf).collect();
        let tree = maillon_crypto::MerkleTree::from_leaves(leaves.clone());

        let deltas: Vec<crate::reading::MeterDelta> = sorted.iter().map(|r| r.delta()).collect();

        let batch = EnergyBatch::sign(
            &self.id,
            step,
            tree.root(),
            deltas,
            wh_in_total,
            wh_out_total,
            &self.key,
        );

        Some(SealedBatch {
            batch,
            leaves,
            tree,
        })
    }
}
