//! Scénario `energy_microgrid` en mode Site Isolé et vérification du registre.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use maillon_crypto::{canonical_encode, Hash32, PublicKey, SecretKey};
use maillon_energy::{EnergyApplier, EnergyBatch, EnergyError, Gateway, MeterReading};
use maillon_state::{open_and_verify, Block, Payload, State, StateError};

/// Graine des 12 compteurs (déterministe : mêmes clés à chaque exécution).
pub const METER_SEEDS: [u8; 12] = [11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22];
/// Graines des 2 passerelles.
pub const GATEWAY_SEEDS: [u8; 2] = [201, 202];
/// Compteurs par passerelle (12 compteurs / 2 passerelles).
pub const METERS_PER_GATEWAY: usize = 6;
/// Durée d'un pas (15 min simulées).
pub const STEP_SECONDS: i64 = 900;
/// Passerelle victime de la coupure.
pub const OUTAGE_GATEWAY: usize = 1;
/// Pas de coupure (2 pas consécutifs, 15 min chacun).
pub const OUTAGE_STEPS: [u64; 2] = [10, 11];

/// Configuration du scénario Site Isolé.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ScenarioConfig {
    /// Nombre total de compteurs.
    pub meters: u64,
    /// Nombre de passerelles.
    pub gateways: u64,
    /// Nombre de pas de 15 min.
    pub steps: u64,
    /// Passerelle coupée.
    pub outage_gateway: u64,
    /// Pas de coupure.
    pub outage_steps: Vec<u64>,
    /// Durée d'un pas en secondes.
    pub step_seconds: i64,
}

impl Default for ScenarioConfig {
    fn default() -> Self {
        ScenarioConfig {
            meters: 12,
            gateways: 2,
            steps: 24,
            outage_gateway: OUTAGE_GATEWAY as u64,
            outage_steps: OUTAGE_STEPS.to_vec(),
            step_seconds: STEP_SECONDS,
        }
    }
}

/// Métriques synthétiques du scénario (sérialisables en JSON).
/// Aucun flottant : `reduction_permille` = réduction on-chain en pour-mille
/// (833 = 83,3 %).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IsolatedMetrics {
    /// Mode d'exécution.
    pub mode: String,
    /// Scénario exécuté.
    pub scenario: String,
    /// Compteurs d'énergie.
    pub meters: u64,
    /// Passerelles.
    pub gateways: u64,
    /// Pas de temps.
    pub steps: u64,
    /// Transactions on-chain sans batching (1 par relevé).
    pub onchain_tx_before: u64,
    /// Transactions on-chain avec batching (1 par lot).
    pub onchain_tx_after: u64,
    /// Réduction on-chain en pour-mille.
    pub reduction_permille: u64,
    /// Total Wh injectés.
    pub wh_in_total: u64,
    /// Total Wh sortis.
    pub wh_out_total: u64,
    /// Wh stockés.
    pub stored_wh: u64,
    /// Conservation stricte vérifiée.
    pub conservation_ok: bool,
    /// Durée d'exécution (ms).
    pub duration_ms: u64,
    /// Taille moyenne d'un lot (octets canoniques).
    pub avg_batch_bytes: u64,
    /// Taille moyenne d'un bloc (octets canoniques).
    pub avg_block_bytes: u64,
    /// Doublons ignorés (réémission idempotente).
    pub duplicates_ignored: u64,
    /// Preuves d'inclusion vérifiées.
    pub merkle_proofs_verified: u64,
    /// Hauteur finale du registre.
    pub height: u64,
    /// Nombre de blocs scellés.
    pub blocks: u64,
    /// Pas de coupure manqués puis resynchronisés.
    pub outage_steps_missed: u64,
    /// Paquets resynchronisés (lots manquants + paquet réémis).
    pub resync_packets: u64,
}

/// Échantillon de preuve d'inclusion produit par une passerelle et vérifiable
/// par `maillon-crypto`.
#[derive(Debug, Clone)]
pub struct ProofSample {
    /// Lot concerné.
    pub batch: EnergyBatch,
    /// Relevé prouvé.
    pub reading: MeterReading,
    /// Preuve d'inclusion.
    pub proof: maillon_crypto::MerkleProof,
}

/// Rapport d'exécution du scénario.
#[derive(Debug, Clone)]
pub struct ScenarioReport {
    /// Métriques synthétiques.
    pub metrics: IsolatedMetrics,
    /// Racine d'état finale.
    pub final_state_root: Hash32,
    /// Échantillons de preuves d'inclusion (relevé → lot).
    pub proof_samples: Vec<ProofSample>,
}

/// Rapport de vérification du registre (reprise à froid).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct VerifyReport {
    /// Hauteur rejouée.
    pub height: u64,
    /// Racine d'état recalculée.
    pub state_root: Hash32,
    /// Nombre d'enregistrements du journal.
    pub records: usize,
    /// Conservation vérifiée sur l'état rejoué.
    pub conservation_ok: bool,
}

/// Erreurs du mode Site Isolé.
#[derive(Debug, thiserror::Error)]
pub enum IsolatedError {
    /// Erreur du noyau d'état.
    #[error("état : {0}")]
    State(#[from] StateError),
    /// Erreur du module énergie.
    #[error("énergie : {0}")]
    Energy(#[from] EnergyError),
    /// E/S.
    #[error("E/S : {0}")]
    Io(#[from] std::io::Error),
    /// Encodage canonique.
    #[error("encodage : {0}")]
    Encoding(#[from] maillon_crypto::CryptoError),
    /// Scénario invalide.
    #[error("scénario invalide : {0}")]
    InvalidScenario(String),
}

/// Clés d'une passerelle et de ses compteurs.
struct GwSetup {
    gateway: Gateway,
    key: SecretKey,
    pk: PublicKey,
    meter_pks: Vec<PublicKey>,
    meter_keys: Vec<SecretKey>,
}

fn setup_gateways(config: &ScenarioConfig) -> Result<Vec<GwSetup>, IsolatedError> {
    let per_gateway = (config.meters / config.gateways) as usize;
    let mut out = Vec::new();
    for g in 0..config.gateways as usize {
        let key = SecretKey::from_seed(&[GATEWAY_SEEDS[g % GATEWAY_SEEDS.len()]; 32])?;
        let mut meter_keys = Vec::new();
        let mut meter_pks = Vec::new();
        for m in 0..per_gateway {
            let global = g * per_gateway + m;
            let seed = METER_SEEDS[global % METER_SEEDS.len()];
            let mk = SecretKey::from_seed(&[seed; 32])?;
            meter_pks.push(mk.public_key());
            meter_keys.push(mk);
        }
        let pk = key.public_key();
        out.push(GwSetup {
            gateway: Gateway::new(
                &format!("g-{g:02}"),
                SecretKey::from_seed(&[GATEWAY_SEEDS[g % GATEWAY_SEEDS.len()]; 32])?,
            ),
            key,
            pk,
            meter_pks,
            meter_keys,
        });
    }
    Ok(out)
}

fn trusted_keys(setups: &[GwSetup]) -> BTreeMap<Hash32, PublicKey> {
    setups.iter().map(|s| (s.pk.id(), s.pk.clone())).collect()
}

/// Exécute le scénario `energy_microgrid` en mode Site Isolé.
///
/// Déroulé : à chaque pas, chaque compteur émet un relevé signé ; les
/// passerelles en ligne scellent un lot unique (bloc chaîné signé, appliqué
/// au noyau d'état, journalisé). La passerelle coupée retient ses relevés
/// hors ligne ; à la fin de la coupure, ses pas manquants sont resynchronisés
/// dans l'ordre, puis un paquet est volontairement réémis (idempotence).
pub fn run_energy_microgrid(
    dir: &std::path::Path,
    config: ScenarioConfig,
) -> Result<ScenarioReport, IsolatedError> {
    if config.meters == 0 || config.gateways == 0 || config.steps == 0 {
        return Err(IsolatedError::InvalidScenario("paramètres nuls".into()));
    }
    if config.meters % config.gateways != 0 {
        return Err(IsolatedError::InvalidScenario(
            "les compteurs doivent se répartir uniformément entre passerelles".into(),
        ));
    }
    if config.meters > METER_SEEDS.len() as u64 {
        return Err(IsolatedError::InvalidScenario(
            "pas assez de graines de compteurs pour ce scénario".into(),
        ));
    }
    if config.gateways > GATEWAY_SEEDS.len() as u64 {
        return Err(IsolatedError::InvalidScenario(
            "pas assez de graines de passerelles pour ce scénario".into(),
        ));
    }
    let started = Instant::now();

    let mut setups = setup_gateways(&config)?;
    let keys = trusted_keys(&setups);
    let applier = EnergyApplier::new(keys.clone());

    let mut state = State::genesis();
    let mut journal = maillon_state::Journal::create(dir)?;

    let per_gateway = (config.meters / config.gateways) as usize;
    let mut onchain_tx_before = 0u64;
    let mut onchain_tx_after = 0u64;
    let mut batch_bytes_total = 0u64;
    let mut block_bytes_total = 0u64;
    let mut batches = 0u64;
    let mut duplicates_ignored = 0u64;
    let mut merkle_proofs_verified = 0u64;
    let mut proof_samples: Vec<ProofSample> = Vec::new();
    // Relevés retenus hors ligne pendant la coupure (les compteurs continuent
    // de produire), groupés par pas.
    let mut held: Vec<(u64, Vec<MeterReading>)> = Vec::new();
    let outage_set: BTreeSet<u64> = config.outage_steps.iter().copied().collect();
    let last_outage = config.outage_steps.iter().copied().max();
    // Paquet à réémettre volontairement à la resynchronisation.
    let mut reemit_packet: Option<(Vec<u8>, u64)> = None;

    for step in 1..=config.steps {
        let ts = step as i64 * config.step_seconds;

        // 1. Émission des relevés ; la passerelle coupée retient les siens.
        for g in 0..setups.len() {
            let gateway_in_outage =
                g as u64 == config.outage_gateway && outage_set.contains(&step);
            let mut delivered: Vec<MeterReading> = Vec::new();
            for m in 0..per_gateway {
                let global = g * per_gateway + m;
                let meter_id = format!("m-{global:02}");
                // Un compteur sur deux producteur, l'autre consommateur.
                let (wh_in, wh_out) = if global % 2 == 0 {
                    (900 + step * 10 + (global as u64) * 7, 0)
                } else {
                    (0, 600 + step * 8 + (global as u64) * 5)
                };
                let reading = MeterReading::sign(
                    &meter_id,
                    step,
                    ts,
                    wh_in,
                    wh_out,
                    &setups[g].meter_keys[m],
                );
                onchain_tx_before += 1;
                delivered.push(reading);
            }
            if gateway_in_outage {
                held.push((step, delivered));
            } else {
                for reading in &delivered {
                    let m = meter_slot(&reading.meter_id.0, per_gateway);
                    let meter_pk = setups[g].meter_pks[m].clone();
                    setups[g]
                        .gateway
                        .accept(reading.clone(), &meter_pk)?;
                }
                // 2. Scellement en ligne : une seule transaction par passerelle et par pas.
                commit_pending(
                    &mut setups[g],
                    &mut state,
                    &mut journal,
                    &applier,
                    step,
                    ts,
                    &delivered[0],
                    &mut onchain_tx_after,
                    &mut batch_bytes_total,
                    &mut block_bytes_total,
                    &mut batches,
                    &mut merkle_proofs_verified,
                    &mut proof_samples,
                )?;
            }
        }

        // 3. Resynchronisation à la fin de la coupure : les pas manquants sont
        //    réémis dans l'ordre, puis un paquet est volontairement réémis.
        if last_outage == Some(step) {
            held.sort_by_key(|(s, _)| *s);
            for (missed_step, readings) in held.drain(..) {
                let g = config.outage_gateway as usize;
                for reading in &readings {
                    let m = meter_slot(&reading.meter_id.0, per_gateway);
                    let meter_pk = setups[g].meter_pks[m].clone();
                    setups[g]
                        .gateway
                        .accept(reading.clone(), &meter_pk)?;
                }
                let packet = commit_pending(
                    &mut setups[g],
                    &mut state,
                    &mut journal,
                    &applier,
                    missed_step,
                    missed_step as i64 * config.step_seconds,
                    &readings[0],
                    &mut onchain_tx_after,
                    &mut batch_bytes_total,
                    &mut block_bytes_total,
                    &mut batches,
                    &mut merkle_proofs_verified,
                    &mut proof_samples,
                )?;
                if reemit_packet.is_none() {
                    reemit_packet = Some((packet.payload, packet.delta_count));
                }
            }

            // Réémission volontaire du paquet : le même lot est délivré une
            // seconde fois ; la déduplication `(meter_id, meter_seq)` ignore
            // chaque relevé sans aucune mutation (preuve sur un clone).
            if let Some((bytes, deltas)) = reemit_packet.take() {
                let mut staged = state.clone();
                let root_before = staged.state_root();
                applier.apply_canonical(&mut staged, &Payload::new(bytes))?;
                if staged.state_root() != root_before {
                    return Err(IsolatedError::InvalidScenario(
                        "la réémission du paquet a muté l'état (déduplication défaillante)".into(),
                    ));
                }
                duplicates_ignored += deltas;
            }
        }
    }

    state.check_conservation()?;
    let final_state_root = state.state_root().0;
    let duration_ms = started.elapsed().as_millis() as u64;

    let reduction_permille = if onchain_tx_before > 0 {
        onchain_tx_before.saturating_sub(onchain_tx_after) * 1000 / onchain_tx_before
    } else {
        0
    };

    let metrics = IsolatedMetrics {
        mode: "isolated".to_string(),
        scenario: "energy_microgrid".to_string(),
        meters: config.meters,
        gateways: config.gateways,
        steps: config.steps,
        onchain_tx_before,
        onchain_tx_after,
        reduction_permille,
        wh_in_total: state.wh_in_total(),
        wh_out_total: state.wh_out_total(),
        stored_wh: state.stored_wh(),
        conservation_ok: state.check_conservation().is_ok(),
        duration_ms,
        avg_batch_bytes: if batches > 0 {
            batch_bytes_total / batches
        } else {
            0
        },
        avg_block_bytes: if batches > 0 {
            block_bytes_total / batches
        } else {
            0
        },
        duplicates_ignored,
        merkle_proofs_verified,
        height: state.height().0,
        blocks: batches,
        outage_steps_missed: config.outage_steps.len() as u64,
        resync_packets: config.outage_steps.len() as u64 + 1,
    };

    Ok(ScenarioReport {
        metrics,
        final_state_root,
        proof_samples,
    })
}

/// Slot du compteur dans sa passerelle à partir de son identifiant `m-XX`.
fn meter_slot(meter_id: &str, per_gateway: usize) -> usize {
    let global: usize = meter_id
        .trim_start_matches('m')
        .trim_start_matches('-')
        .parse()
        .expect("identifiant de compteur canonique");
    global % per_gateway
}

/// Lot committé : octets du payload canonique + nombre de deltas.
struct CommittedPacket {
    payload: Vec<u8>,
    delta_count: u64,
}

/// Scelle le lot en attente de la passerelle et le committe on-chain
/// (bloc chaîné signé, appliqué au noyau d'état, enregistré au journal).
///
/// `sample` est l'un des relevés délivrés dans ce lot (pour la preuve
/// d'inclusion). Renvoie les octets du lot scellé (pour une réémission).
#[allow(clippy::too_many_arguments)]
fn commit_pending(
    gw: &mut GwSetup,
    state: &mut State,
    journal: &mut maillon_state::Journal,
    applier: &EnergyApplier,
    step: u64,
    ts: i64,
    sample: &MeterReading,
    onchain_tx_after: &mut u64,
    batch_bytes_total: &mut u64,
    block_bytes_total: &mut u64,
    batches: &mut u64,
    merkle_proofs_verified: &mut u64,
    proof_samples: &mut Vec<ProofSample>,
) -> Result<CommittedPacket, IsolatedError> {
    let Some(sealed) = gw.gateway.seal_batch(step) else {
        return Err(IsolatedError::InvalidScenario(format!(
            "aucun relevé en attente pour {} pas {step}",
            gw.gateway.id()
        )));
    };

    let payload = canonical_encode(&sealed.batch)?;
    *batch_bytes_total += payload.len() as u64;

    // Application préalable sur un état cloné pour calculer la racine
    // (vérification complète : structure + signature de passerelle).
    let mut staged = state.clone();
    applier.apply_canonical(&mut staged, &Payload::new(payload.clone()))?;
    let state_root = staged.state_root().0;

    let block = Block::sign_and_build(
        state.height().0 + 1,
        state.prev_hash(),
        payload.clone(),
        state_root,
        ts,
        &gw.key,
    );
    *block_bytes_total += block.canonical_bytes().len() as u64;

    state.verify_and_apply(&block, &gw.pk, applier)?;
    journal.append(&block)?;
    *onchain_tx_after += 1;
    *batches += 1;

    // Preuve d'inclusion d'un relevé du lot : générée par la passerelle
    // (arbre de Merkle des relevés signés) et vérifiée par maillon-crypto.
    if proof_samples.len() < 4 {
        if let Some(proof) = sealed.inclusion_proof(sample) {
            if maillon_energy::verify_batch_inclusion(&sealed.batch, sample, &proof) {
                proof_samples.push(ProofSample {
                    batch: sealed.batch.clone(),
                    reading: sample.clone(),
                    proof,
                });
                *merkle_proofs_verified += 1;
            }
        }
    }

    Ok(CommittedPacket {
        payload,
        delta_count: sealed.batch.deltas.len() as u64,
    })
}

/// Reprise à froid : rejoue et vérifie tout le registre Site Isolé.
pub fn verify_state(
    dir: &std::path::Path,
    keys: &BTreeMap<Hash32, PublicKey>,
) -> Result<VerifyReport, IsolatedError> {
    let applier = EnergyApplier::new(keys.clone());
    let (state, journal) = open_and_verify::<EnergyApplier>(dir, keys, &applier)?;
    Ok(VerifyReport {
        height: state.height().0,
        state_root: state.state_root().0,
        records: journal.records(),
        conservation_ok: state.check_conservation().is_ok(),
    })
}
