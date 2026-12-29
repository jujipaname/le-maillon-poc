//! Transport du payload applicatif (`EnergyBatch` canonique) dans les vraies
//! parties de proposition Malachite.
//!
//! Le payload est découpé en chunks de 8 octets encodés en `u64` dans des
//! `ProposalData`, précédés d'une partie portant la longueur totale ; la
//! partie `Fin` porte la signature ML-DSA-65 du proposeur sur le digest
//! Keccak-256 de `(hauteur, round, longueur, chunks)` — exactement le même
//! chemin de signature/vérification que le PoC runtime (provider ML-DSA-65
//! réel du moteur).
//!
//! À la réception, les parties sont réassemblées en un `Value` Malachite
//! dont :
//! - `value` est le digest déterministe du payload ([`value_digest`], même
//!   calcul chez le proposeur et chez les récepteurs → `value_id` cohérent
//!   pour le consensus) ;
//! - `extensions` porte les octets canoniques du payload (payload réel
//!   transporté par le vrai codec Protobuf du réseau).

use bytes::Bytes;
use malachitebft_app_channel::app::types::core::Round;
use malachitebft_test::{
    Address, Height, MlDsa65Provider, ProposalData, ProposalFin, ProposalInit, ProposalPart,
    Signature, Value,
};
use sha3::{Digest, Keccak256};

/// Taille d'un chunk de payload encodé en `u64`.
pub const PAYLOAD_CHUNK: usize = 8;

/// Digest déterministe d'un payload (identifiant de valeur BFT) :
/// `BLAKE3(payload)[0..8]` en big-endian.
pub fn value_digest(payload: &[u8]) -> u64 {
    let hash = blake3::hash(payload);
    let mut be = [0u8; 8];
    be.copy_from_slice(&hash.as_bytes()[0..8]);
    u64::from_be_bytes(be)
}

/// Digest signé par la partie `Fin` (même calcul des deux côtés) :
/// Keccak-256 de `hauteur ‖ round ‖ longueur ‖ chunks`.
pub fn fin_hash(height: u64, round: i64, payload_len: u64, chunks: &[u64]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(height.to_be_bytes());
    hasher.update(round.to_be_bytes());
    hasher.update(payload_len.to_be_bytes());
    for chunk in chunks {
        hasher.update(chunk.to_be_bytes());
    }
    hasher.finalize().into()
}

/// Construit les parties de proposition transportant `payload` :
/// `Init`, `Data(longueur)`, `Data(chunk)…`, `Fin(signé ML-DSA-65)`.
pub fn encode_parts(
    provider: &MlDsa65Provider,
    height: Height,
    round: Round,
    pol_round: Round,
    proposer: Address,
    payload: &[u8],
) -> Vec<ProposalPart> {
    let mut parts = Vec::with_capacity(payload.len() / PAYLOAD_CHUNK + 4);
    parts.push(ProposalPart::Init(ProposalInit::new(
        height, round, pol_round, proposer,
    )));

    parts.push(ProposalPart::Data(ProposalData::new(
        payload.len() as u64,
    )));
    let mut chunks = Vec::with_capacity(payload.len() / PAYLOAD_CHUNK + 1);
    for chunk in payload.chunks(PAYLOAD_CHUNK) {
        let mut be = [0u8; PAYLOAD_CHUNK];
        be[..chunk.len()].copy_from_slice(chunk);
        let factor = u64::from_be_bytes(be);
        chunks.push(factor);
        parts.push(ProposalPart::Data(ProposalData::new(factor)));
    }

    let hash = fin_hash(height.as_u64(), round.as_i64(), payload.len() as u64, &chunks);
    let signature = provider.sign(&hash);
    parts.push(ProposalPart::Fin(ProposalFin::new(signature)));

    parts
}

/// Erreurs de réassemblage des parties de proposition.
#[derive(Debug, thiserror::Error)]
pub enum PartsError {
    /// Parties insuffisantes (Init/Fin/données manquantes).
    #[error("parties de proposition incomplètes")]
    Incomplete,
    /// Signature ML-DSA-65 de la partie `Fin` invalide.
    #[error("signature de la partie Fin invalide")]
    BadFinSignature,
    /// Longueur annoncée incohérente avec les chunks reçus.
    #[error("longueur de payload incohérente : annoncé {announced}, reconstitué {reassembled}")]
    LengthMismatch {
        /// Longueur annoncée par la première partie Data.
        announced: u64,
        /// Longueur reconstituée depuis les chunks.
        reassembled: u64,
    },
}

/// Reconstitue le payload et le [`Value`] correspondant depuis des parties
/// **complètes et ordonnées** (la `PartStreamsMap` garantit l'ordre par
/// séquence), après vérification de la signature ML-DSA-65 du proposeur.
///
/// `verify_signature` doit être appelé avec la clé publique du proposeur
/// issue du jeu de validateurs (chemin réel codec + provider Malachite).
pub fn decode_payload(
    height: u64,
    round: i64,
    parts: &[ProposalPart],
    provider: &MlDsa65Provider,
    proposer_public_key: &malachitebft_test::PublicKey,
) -> Result<(Vec<u8>, Value), PartsError> {
    let mut data: Vec<&ProposalData> = parts.iter().filter_map(|p| p.as_data()).collect();
    if data.is_empty() {
        return Err(PartsError::Incomplete);
    }

    // Première partie Data : longueur totale du payload.
    let announced = data.remove(0).factor;
    let chunks: Vec<u64> = data.iter().map(|d| d.factor).collect();

    // Octets reconstitués (dernier chunk complété par des zéros, tronqué à la
    // longueur annoncée).
    let mut bytes = Vec::with_capacity(chunks.len() * PAYLOAD_CHUNK);
    for chunk in &chunks {
        bytes.extend_from_slice(&chunk.to_be_bytes());
    }
    let announced = announced as usize;
    if announced > bytes.len() {
        return Err(PartsError::LengthMismatch {
            announced: announced as u64,
            reassembled: bytes.len() as u64,
        });
    }
    bytes.truncate(announced);

    // Vérification de la signature Fin sur le chemin réel ML-DSA-65.
    let hash = fin_hash(height, round, announced as u64, &chunks);
    let fin = parts.iter().find_map(|p| p.as_fin()).ok_or(PartsError::Incomplete)?;
    if !provider.verify(&hash, &fin.signature, proposer_public_key) {
        return Err(PartsError::BadFinSignature);
    }

    Ok((bytes.clone(), Value {
        value: value_digest(&bytes),
        extensions: Bytes::from(bytes),
    }))
}

/// Signature du proposeur (partie Fin) telle que transportée.
pub fn fin_signature(parts: &[ProposalPart]) -> Option<&Signature> {
    parts.iter().find_map(|p| p.as_fin()).map(|f| &f.signature)
}
