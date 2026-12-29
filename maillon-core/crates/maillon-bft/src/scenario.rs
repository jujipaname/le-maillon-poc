//! Source déterministe des [`EnergyBatch`] du scénario `energy_microgrid`
//! pour le mode Village BFT.
//!
//! Les 48 lots (2 passerelles × 24 pas) sont dérivés des **mêmes graines et
//! de la même formule** que le mode Site Isolé (`maillon-isolated`) : chaque
//! nœud BFT reconstruit donc, de manière indépendante et identique, le lot
//! attendu à chaque hauteur — le proposeur de la hauteur le transmet dans les
//! vraies parties de proposition Malachite et les autres nœuds le vérifient
//! (structure + signature ML-DSA-65 de la passerelle) avant de l'appliquer
//! au noyau d'état.
//!
//! Au-delà de la hauteur 48, le cycle des 48 lots **se répète** : les lots
//! réémis sont identiques et la déduplication idempotente du noyau
//! `(meter_id, meter_seq)` ne change rien à l'état (preuve continue
//! d'idempotence pendant les phases de résilience).

use std::collections::BTreeMap;
use std::sync::Arc;

use maillon_crypto::{Hash32, MerkleProof, PublicKey, SecretKey};
use maillon_energy::{
    verify_batch_inclusion, EnergyApplier, EnergyBatch, MeterReading, SealedBatch,
};
use maillon_isolated::{GATEWAY_SEEDS, METER_SEEDS};

use crate::parts::value_digest;
use crate::BftError;

/// Nombre de lots du scénario : 2 passerelles × 24 pas.
pub const SCENARIO_LOTS: u64 = GATEWAY_LOTS * SCENARIO_GATEWAYS as u64;
/// Lots par passerelle (24 pas).
pub const GATEWAY_LOTS: u64 = 24;
/// Passerelles.
pub const SCENARIO_GATEWAYS: usize = 2;
/// Compteurs par passerelle.
pub const METERS_PER_GATEWAY: usize = 6;
/// Durée d'un pas (15 min simulées), identique au mode Site Isolé.
pub const STEP_SECONDS: i64 = maillon_isolated::STEP_SECONDS;

/// Un lot du scénario : batch signé, payload canonique, identifiant de valeur
/// BFT, relevés signés et preuve d'inclusion du premier relevé.
#[derive(Debug, Clone)]
pub struct Lot {
    /// Index du lot dans le scénario (0-based).
    pub index: u64,
    /// Index de la passerelle émettrice.
    pub gateway: usize,
    /// Pas de temps (1..=24).
    pub step: u64,
    /// Lot signé (ML-DSA-65 de la passerelle, racine Merkle BLAKE3).
    pub batch: EnergyBatch,
    /// Octets canoniques du lot (payload transporté par le consensus).
    pub payload: Vec<u8>,
    /// Identifiant de valeur BFT (digest déterministe du payload).
    pub value_id: u64,
    /// Relevés signés inclus dans le lot (ordre canonique).
    pub readings: Vec<MeterReading>,
    /// Preuve d'inclusion du premier relevé (vérifiable par `maillon-crypto`).
    pub first_proof: Option<MerkleProof>,
}

impl Lot {
    /// Vérifie que la racine de Merkle du lot engage bien ses relevés signés
    /// et que la preuve d'inclusion du premier relevé est valide.
    pub fn verify_merkle(&self) -> Option<bool> {
        let sealed = SealedBatch::from_readings(self.batch.clone(), &self.readings)?;
        let reading = self.readings.first()?;
        let proof = sealed.inclusion_proof(reading)?;
        Some(verify_batch_inclusion(&self.batch, reading, &proof))
    }
}

/// Source déterministe des lots, partagée par tous les nœuds.
#[derive(Debug, Clone)]
pub struct ScenarioSource {
    lots: Vec<Arc<Lot>>,
    /// Clés publiques de confiance des passerelles (pour l'applier).
    trusted_keys: BTreeMap<Hash32, PublicKey>,
}

impl ScenarioSource {
    /// Construit la source par défaut du scénario `energy_microgrid`
    /// (12 compteurs, 2 passerelles, 24 pas, 48 lots).
    pub fn new() -> Result<ScenarioSource, BftError> {
        Self::build()
    }

    fn build() -> Result<ScenarioSource, BftError> {
        // Clés déterministes (mêmes graines que le mode Site Isolé).
        let mut trusted_keys = BTreeMap::new();
        for g in 0..SCENARIO_GATEWAYS {
            let key = gateway_key(g);
            trusted_keys.insert(key.public_key().id(), key.public_key());
        }
        let meter_keys = meter_keys_of();

        let mut lots = Vec::with_capacity(SCENARIO_LOTS as usize);
        for i in 0..SCENARIO_LOTS {
            let gateway = (i % SCENARIO_GATEWAYS as u64) as usize;
            let step = i / SCENARIO_GATEWAYS as u64 + 1;
            let batch = build_batch(gateway, step, &meter_keys)?;
            let readings = readings_for(gateway, step, &meter_keys);
            let payload = maillon_crypto::canonical_encode(&batch)?;
            let value_id = value_digest(&payload);
            let first_proof = {
                let sealed = SealedBatch::from_readings(batch.clone(), &readings)
                    .ok_or_else(|| BftError::Scenario(format!("lot {i} : racine de Merkle incohérente")))?;
                let reading = readings.first().expect("au moins un relevé par lot");
                sealed.inclusion_proof(reading)
            };
            lots.push(Arc::new(Lot {
                index: i,
                gateway,
                step,
                batch,
                payload,
                value_id,
                readings,
                first_proof,
            }));
        }

        Ok(ScenarioSource {
            lots,
            trusted_keys,
        })
    }

    /// Clés publiques de confiance des passerelles (energie).
    pub fn trusted_keys(&self) -> &BTreeMap<Hash32, PublicKey> {
        &self.trusted_keys
    }

    /// Construit l'applier énergie attaché à ce scénario.
    pub fn applier(&self) -> EnergyApplier {
        EnergyApplier::new(self.trusted_keys.clone())
    }

    /// Nombre de lots distincts du scénario.
    pub fn lots(&self) -> u64 {
        self.lots.len() as u64
    }

    /// Lot attendu à la hauteur BFT `height` (>= 1). Au-delà de la hauteur 48,
    /// le cycle des lots se répète (réémission idempotente).
    pub fn lot_for_height(&self, height: u64) -> &Arc<Lot> {
        debug_assert!(height >= 1, "hauteur BFT >= 1");
        let i = (height - 1) % self.lots.len() as u64;
        &self.lots[i as usize]
    }

    /// Le lot d'index `index`.
    pub fn lot(&self, index: u64) -> &Arc<Lot> {
        &self.lots[(index % self.lots.len() as u64) as usize]
    }

    /// Relevés signés du lot `(gateway, step)` (ordre canonique).
    pub fn readings_for(&self, gateway: usize, step: u64) -> Vec<MeterReading> {
        readings_for(gateway, step, &meter_keys_of())
    }
}

// ---------------------------------------------------------------------------
// Construction déterministe (mêmes graines / formule que `maillon-isolated`)
// ---------------------------------------------------------------------------

fn gateway_key(gateway: usize) -> SecretKey {
    SecretKey::from_seed(&[GATEWAY_SEEDS[gateway % GATEWAY_SEEDS.len()]; 32])
        .expect("graine de passerelle valide")
}

fn meter_keys_of() -> Vec<SecretKey> {
    (0..SCENARIO_GATEWAYS * METERS_PER_GATEWAY)
        .map(|global| {
            SecretKey::from_seed(&[METER_SEEDS[global % METER_SEEDS.len()]; 32])
                .expect("graine de compteur valide")
        })
        .collect()
}

/// Identifiant canonique d'un compteur global.
pub fn meter_id(global: usize) -> String {
    format!("m-{global:02}")
}

/// Relevés signés émis par les compteurs d'une passerelle au pas `step`
/// (formule identique au mode Site Isolé : un compteur sur deux producteur).
pub fn readings_for(gateway: usize, step: u64, meter_keys: &[SecretKey]) -> Vec<MeterReading> {
    let ts = step as i64 * STEP_SECONDS;
    (0..METERS_PER_GATEWAY)
        .map(|m| {
            let global = gateway * METERS_PER_GATEWAY + m;
            let (wh_in, wh_out) = if global % 2 == 0 {
                (900 + step * 10 + (global as u64) * 7, 0)
            } else {
                (0, 600 + step * 8 + (global as u64) * 5)
            };
            MeterReading::sign(&meter_id(global), step, ts, wh_in, wh_out, &meter_keys[global])
        })
        .collect()
}

/// Construit (scelle et signe) le lot d'une passerelle au pas `step` :
/// racine Merkle BLAKE3 des relevés signés triés, totaux, signature
/// ML-DSA-65 de la passerelle.
pub fn build_batch(gateway: usize, step: u64, meter_keys: &[SecretKey]) -> Result<EnergyBatch, BftError> {
    let mut readings = readings_for(gateway, step, meter_keys);
    readings.sort_by(|a, b| (&a.meter_id.0, a.meter_seq).cmp(&(&b.meter_id.0, b.meter_seq)));

    let leaves: Vec<Hash32> = readings.iter().map(maillon_energy::energy_leaf).collect();
    let tree = maillon_crypto::MerkleTree::from_leaves(leaves);

    let deltas: Vec<maillon_energy::MeterDelta> = readings.iter().map(|r| r.delta()).collect();
    let wh_in_total: u64 = deltas.iter().map(|d| d.wh_in).sum();
    let wh_out_total: u64 = deltas.iter().map(|d| d.wh_out).sum();

    let key = gateway_key(gateway);
    Ok(EnergyBatch::sign(
        &format!("g-{gateway:02}"),
        step,
        tree.root(),
        deltas,
        wh_in_total,
        wh_out_total,
        &key,
    ))
}

/// Clés de compteur par identifiant global (utilitaire de tests / preuves).
pub fn meter_key(global: usize) -> SecretKey {
    SecretKey::from_seed(&[METER_SEEDS[global % METER_SEEDS.len()]; 32]).expect("graine valide")
}
