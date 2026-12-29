//! Chemin d'application d'un payload décidé par le consensus BFT.
//!
//! C'est la **seule** porte d'entrée du noyau d'état au `Decided` d'un bloc
//! Malachite : décodage canonique, vérification complète via
//! `maillon-energy` (structure du lot + signature ML-DSA-65 de la passerelle
//! de confiance) puis application idempotente au noyau
//! [`maillon_state::State`]. Aucun payload invalide n'est jamais appliqué :
//! en cas d'échec l'état n'est pas muté et l'erreur remonte à l'application
//! (le moteur relance la hauteur).

use maillon_energy::{ApplyStats, EnergyApplier, EnergyError};
use maillon_state::{Payload, State};

/// Décode un payload canonique d'[`maillon_energy::EnergyBatch`], le vérifie
/// (structure + signature de passerelle de confiance) puis l'applique au
/// noyau d'état de manière idempotente.
///
/// Renvoie le bilan des deltas (appliqués / ignorés par déduplication
/// `(meter_id, meter_seq)`).
pub fn apply_decided_payload(
    kernel: &mut State,
    applier: &EnergyApplier,
    payload: &[u8],
) -> Result<ApplyStats, EnergyError> {
    applier.apply_canonical(kernel, &Payload::new(payload.to_vec()))
}
