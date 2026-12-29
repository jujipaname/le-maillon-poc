//! [`EnergyApplier`] : application d'un [`EnergyBatch`] au noyau d'état via le
//! trait `maillon_state::PayloadApplier`.
//!
//! Utilisé aussi bien par le mode Site Isolé que par le futur adaptateur BFT
//! (vague B) : les lots arrivent déjà ordonnés/finalisés, l'application est
//! idempotente (réémission = zéro double crédit) et la conservation stricte
//! `wh_in_total == wh_out_total + stored_wh` est vérifiée à chaque lot.

use std::collections::BTreeMap;

use maillon_crypto::PublicKey;
use maillon_state::{Payload, PayloadApplier, State, StateError};

use crate::batch::EnergyBatch;
use crate::reading::delta_digest;
use crate::EnergyError;

/// Bilan d'application d'un lot : deltas réellement appliqués vs ignorés
/// (déduplication idempotente).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ApplyStats {
    /// Deltas nouveaux enregistrés dans l'état.
    pub applied: u64,
    /// Deltas ignorés (`(meter_id, meter_seq)` déjà vu, contenu identique).
    pub ignored: u64,
}

/// Couche applicative énergie : vérifie et applique un lot canonique.
pub struct EnergyApplier {
    /// Clés publiques de confiance des passerelles, indexées par
    /// `PublicKey::id()`.
    keys: BTreeMap<maillon_crypto::Hash32, PublicKey>,
}

impl EnergyApplier {
    /// Construit l'applier avec le jeu de clés de confiance des passerelles.
    pub fn new(keys: BTreeMap<maillon_crypto::Hash32, PublicKey>) -> EnergyApplier {
        EnergyApplier { keys }
    }

    /// Vérifie un lot (structure + signature de passerelle de confiance).
    pub fn verify_batch(&self, batch: &EnergyBatch) -> Result<(), EnergyError> {
        batch.check_structure()?;
        let key = self
            .keys
            .get(&batch.signer)
            .ok_or_else(|| EnergyError::UnknownSigner(batch.signer.to_string()))?;
        if !batch.verify(key) {
            return Err(EnergyError::InvalidSignature {
                context: format!("lot {} pas {}", batch.gateway_id, batch.step),
            });
        }
        Ok(())
    }

    /// Applique un lot à un état (sans vérifier la signature — variante pour
    /// les lots déjà authentifiés par la couche transport/consensus) et
    /// renvoie le bilan des deltas (appliqués / ignorés).
    pub fn apply_verified(&self, state: &mut State, batch: &EnergyBatch) -> Result<ApplyStats, EnergyError> {
        batch.check_structure()?;
        let mut stats = ApplyStats::default();
        for delta in &batch.deltas {
            let digest = delta_digest(delta);
            match state.record_reading(
                &delta.meter_id,
                delta.meter_seq,
                digest,
                delta.wh_in,
                delta.wh_out,
            ) {
                Ok(maillon_state::RecordOutcome::Applied) => stats.applied += 1,
                Ok(maillon_state::RecordOutcome::Ignored) => stats.ignored += 1,
                Err(StateError::ConflictingDuplicate { meter, seq }) => {
                    return Err(EnergyError::ConflictingDuplicate { meter, seq })
                }
                Err(StateError::SequenceNotIncreasing { meter, last, got }) => {
                    return Err(EnergyError::SequenceNotIncreasing { meter, last, got })
                }
                Err(StateError::ConservationBroken { .. }) => return Err(EnergyError::ConservationBroken),
                Err(other) => return Err(EnergyError::State(other.to_string())),
            }
        }
        state
            .check_conservation()
            .map_err(|_| EnergyError::ConservationBroken)?;
        Ok(stats)
    }
    /// Décode un payload canonique, vérifie le lot (signature de passerelle de
    /// confiance incluse) puis l'applique de manière idempotente.
    ///
    /// Variante typée : renvoie les erreurs énergie fines (utile aux tests et
    /// aux couches qui veulent distinguer les causes).
    pub fn apply_canonical(&self, state: &mut State, payload: &Payload) -> Result<ApplyStats, EnergyError> {
        let batch: EnergyBatch = maillon_crypto::canonical_decode(payload.as_bytes())
            .map_err(|e| EnergyError::InvalidBatch(format!("lot non canonique : {e}")))?;
        self.verify_batch(&batch)?;
        self.apply_verified(state, &batch)
    }
}

impl PayloadApplier for EnergyApplier {
    /// Décode un lot canonique, le vérifie (signature de passerelle de
    /// confiance incluse) puis l'applique de manière idempotente.
    fn apply_payload(&self, state: &mut State, payload: &Payload) -> Result<(), StateError> {
        self.apply_canonical(state, payload)
            .map(|_| ())
            .map_err(|e| StateError::InvalidPayload(e.to_string()))
    }
}
