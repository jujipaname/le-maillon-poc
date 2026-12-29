//! État applicatif d'un nœud BFT (adapté du runtime du PoC).
//!
//! Porte le **noyau d'état P1** ([`maillon_state::State`]) et l'applier
//! énergie ([`maillon_energy::EnergyApplier`]). Aucune logique métier :
//! - le proposeur construit, pour chaque hauteur, le lot déterministe du
//!   scénario ([`crate::scenario`]) et le transmet dans les vraies parties de
//!   proposition Malachite signées ML-DSA-65 ;
//! - à la réception d'une proposition, le payload est décodé et vérifié
//!   (signature Fin du proposeur via le provider ML-DSA-65 réel, puis
//!   structure + signature de passerelle du lot via `maillon-energy`) — un
//!   lot invalide est marqué `Validity::Invalid` et ne sera jamais voté ni
//!   appliqué ;
//! - au `Decided`, le payload est appliqué au noyau via
//!   [`crate::apply::apply_decided_payload`] (idempotent) et l'état publié
//!   du nœud est mis à jour.

use std::mem::size_of;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use eyre::eyre;
use tokio::time::sleep;
use tracing::{debug, error, info, warn};

use maillon_crypto::canonical_decode;
use maillon_energy::EnergyApplier;
use malachitebft_app_channel::app::consensus::ProposedValue;
use malachitebft_app_channel::app::streaming::{StreamContent, StreamId, StreamMessage};
use malachitebft_app_channel::app::types::codec::Codec;
use malachitebft_app_channel::app::types::core::{CommitCertificate, Round, Validity, VoteExtensions};
use malachitebft_app_channel::app::types::{LocallyProposedValue, PeerId};
use malachitebft_test::codec::proto::ProtobufCodec;
use malachitebft_test::{
    Address, Genesis, Height, MlDsa65Provider, ProposalPart, TestContext, ValidatorSet, Value,
};

use crate::parts;
use crate::scenario::ScenarioSource;
use crate::status::{now_ms, NodeStatus};
use crate::store::{DecidedValue, Store};
use crate::streaming::PartStreamsMap;

/// Encode a Value to its byte representation
pub fn encode_value(value: &Value) -> Bytes {
    ProtobufCodec.encode(value).unwrap()
}

/// Decodes a Value from its byte representation
pub fn decode_value(bytes: Bytes) -> Option<Value> {
    ProtobufCodec.decode(bytes).ok()
}

/// Nombre de valeurs historiques conservées dans le store.
const HISTORY_LENGTH: u64 = 1000;

/// État interne d'un nœud applicatif BFT.
pub struct State {
    #[allow(dead_code)]
    ctx: TestContext,
    signing_provider: MlDsa65Provider,
    genesis: Genesis,
    address: Address,
    streams_map: PartStreamsMap,

    /// Noyau d'état P1 (vague A), piloté uniquement via `maillon-energy`.
    pub kernel: maillon_state::State,
    applier: EnergyApplier,
    scenario: Arc<ScenarioSource>,
    status: NodeStatus,
    status_path: PathBuf,
    /// Pause artificielle (ms) entre hauteurs — réduite (500 ms → quelques
    /// ms) pour la vitesse du scénario, cf. brief vague B §2.
    pub pause_ms: u64,

    pub store: Store,
    pub current_height: Height,
    pub current_round: Round,
    pub current_proposer: Option<Address>,
}

impl State {
    /// Crée l'état du nœud.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        ctx: TestContext,
        signing_provider: MlDsa65Provider,
        genesis: Genesis,
        address: Address,
        height: Height,
        store: Store,
        kernel: maillon_state::State,
        applier: EnergyApplier,
        scenario: Arc<ScenarioSource>,
        status_path: PathBuf,
        pause_ms: u64,
        index: usize,
    ) -> Self {
        let mut status = NodeStatus::new(&format!("node-{index}"), index);
        status.state_root = kernel.state_root().0.to_string();
        Self {
            ctx,
            signing_provider,
            genesis,
            current_height: height,
            current_round: Round::new(0),
            current_proposer: None,
            address,
            kernel,
            applier,
            scenario,
            status,
            status_path,
            pause_ms,
            store,
            streams_map: PartStreamsMap::new(),
        }
    }

    /// Reprise après redémarrage : le noyau est reconstitué par [`crate::node`]
    /// (rejeu des valeurs décidées du store, idempotent) ; cette méthode
    /// publie ensuite l'état du noyau ([`boot_status`]).

    /// Returns the earliest height available in the state
    pub async fn get_earliest_height(&self) -> Height {
        self.store
            .min_decided_value_height()
            .await
            .unwrap_or_default()
    }

    /// Processes and adds a new proposal to the state if it's valid.
    /// Returns `Some(ProposedValue)` if the proposal was accepted.
    pub async fn received_proposal_part(
        &mut self,
        from: PeerId,
        part: StreamMessage<ProposalPart>,
    ) -> eyre::Result<Option<ProposedValue<TestContext>>> {
        let sequence = part.sequence;

        // Check if we have a full proposal
        let Some(parts) = self.streams_map.insert(from, part) else {
            return Ok(None);
        };

        // Check if the proposal is outdated
        if parts.height < self.current_height {
            debug!(
                height = %self.current_height,
                round = %self.current_round,
                part.height = %parts.height,
                part.sequence = %sequence,
                "Received outdated proposal, ignoring"
            );
            return Ok(None);
        }

        // Clé publique du proposeur (jeu de validateurs complet, cf. PoC).
        let validator_set = self.get_validator_set(self.current_height);
        let Some(validator) = validator_set.get_by_address(&parts.proposer) else {
            error!(proposer = %parts.proposer, "Proposer not found in validator set");
            return Ok(None);
        };

        // Réassemblage + vérification de la signature Fin (chemin réel
        // codec + provider ML-DSA-65 du moteur).
        let (payload, value) = match parts::decode_payload(
            parts.height.as_u64(),
            parts.round.as_i64(),
            &parts.parts,
            &self.signing_provider,
            &validator.public_key,
        ) {
            Ok(ok) => ok,
            Err(e) => {
                warn!(
                    proposer = %parts.proposer,
                    height = %parts.height,
                    round = %parts.round,
                    %e,
                    "Proposition rejetée (parties incomplètes ou signature Fin ML-DSA-65 invalide)"
                );
                return Ok(None);
            }
        };

        // Vérification applicative du lot : structure + signature ML-DSA-65
        // de la passerelle de confiance. Un lot invalide est proposé au
        // consensus comme `Invalid` (il ne sera jamais voté ni appliqué).
        let validity = match canonical_decode::<maillon_energy::EnergyBatch>(&payload) {
            Ok(batch) => {
                if self.applier.verify_batch(&batch).is_ok() {
                    Validity::Valid
                } else {
                    warn!(
                        height = %parts.height,
                        "Lot d'énergie invalide (structure ou signature de passerelle) : proposition marquée Invalid"
                    );
                    Validity::Invalid
                }
            }
            Err(_) => {
                warn!(height = %parts.height, "Payload non décodable : proposition marquée Invalid");
                Validity::Invalid
            }
        };

        let proposal_height = parts.height;
        let init_pol_round = parts.init().map(|init| init.pol_round).unwrap_or(Round::Nil);
        let proposed_value = ProposedValue {
            height: parts.height,
            round: parts.round,
            valid_round: init_pol_round,
            proposer: parts.proposer,
            value,
            validity,
        };

        if proposal_height == self.current_height {
            info!(%proposed_value.height, %proposed_value.round, "Storing undecided proposal");
            self.store
                .store_undecided_proposal(proposed_value.clone())
                .await?;
        } else {
            info!(%proposed_value.height, %proposed_value.round, "Storing pending proposal");
            self.store
                .store_pending_proposal(proposed_value.clone())
                .await?;
        }

        Ok(Some(proposed_value))
    }

    /// Retrieves a decided block at the given height
    pub async fn get_decided_value(&self, height: Height) -> Option<DecidedValue> {
        self.store.get_decided_value(height).await.ok().flatten()
    }

    /// Commits a value with the given certificate, updating internal state
    /// and moving to the next height.
    pub async fn commit(
        &mut self,
        certificate: CommitCertificate<TestContext>,
        _extensions: VoteExtensions<TestContext>,
    ) -> eyre::Result<()> {
        let (height, round, value_id) =
            (certificate.height, certificate.round, certificate.value_id);

        // Get the first proposal with the given value id. There may be multiple identical ones
        // if peers have restreamed at different rounds.
        let mut proposal = self
            .store
            .get_undecided_proposal_by_value_id(value_id)
            .await;

        if !matches!(proposal, Ok(Some(_))) {
            // If we didn't find an undecided proposal, try to get a pending one
            proposal = self.store.get_pending_proposal_by_value_id(value_id).await
        }

        let Ok(Some(proposal)) = proposal else {
            return Err(eyre!(
                "Trying to commit a value with value id {value_id} at height {height} and round {round} for which there is no proposal"
            ));
        };

        // --- Vague B : application du payload au noyau d'état P1 ----------
        //
        // Si le noyau refuse (payload invalide), la hauteur est relancée par
        // l'application et RIEN n'est appliqué (aucune violation de sûreté).
        match crate::apply::apply_decided_payload(
            &mut self.kernel,
            &self.applier,
            &proposal.value.extensions,
        ) {
            Ok(stats) => {
                info!(
                    height = %height,
                    applied = stats.applied,
                    ignored = stats.ignored,
                    "Lot d'énergie appliqué au noyau d'état"
                );
                self.status.batches_applied += 1;
                self.status.duplicates_ignored += stats.ignored;
                self.status.total_payload_bytes += proposal.value.extensions.len() as u64;
                self.record_merkle_proof(height.as_u64());
            }
            Err(e) => {
                error!(
                    height = %height,
                    %e,
                    "Payload décidé REFUSÉ par le noyau d'état (aucune application)"
                );
                self.status.batches_rejected += 1;
                self.save_status();
                return Err(eyre!(
                    "payload de la hauteur {height} refusé par le noyau d'état : {e}"
                ));
            }
        }

        self.store
            .store_decided_value(&certificate, proposal.value)
            .await?;

        // Prune the store, keep the last HISTORY_LENGTH decided values, remove all undecided proposals for the decided height
        let retain_height = Height::new(height.as_u64().saturating_sub(HISTORY_LENGTH));
        self.store.prune(height, retain_height).await?;

        // Move to next height
        self.current_height = self.current_height.increment();
        self.current_round = Round::Nil;

        // Mise à jour de l'état publié du nœud.
        self.status.height = height.as_u64();
        self.record_decision(height.as_u64());
        self.refresh_status_totals();
        self.save_status();

        Ok(())
    }

    /// Retrieves a previously built proposal value for the given height and round.
    /// Called by the consensus engine to re-use a previously built value.
    pub async fn get_previously_built_value(
        &self,
        height: Height,
        round: Round,
    ) -> eyre::Result<Option<LocallyProposedValue<TestContext>>> {
        let proposals = self.store.get_undecided_proposals(height, round).await?;

        assert!(
            proposals.len() <= 1,
            "There should be at most one proposal for a given height and round"
        );

        proposals
            .first()
            .map(|p| LocallyProposedValue::new(p.height, p.round, p.value.clone()))
            .map(Some)
            .map(Ok)
            .unwrap_or(Ok(None))
    }

    /// Create a new proposal value for the given height and round
    async fn create_proposal(
        &mut self,
        height: Height,
        round: Round,
    ) -> eyre::Result<ProposedValue<TestContext>> {
        assert_eq!(height, self.current_height);
        assert_eq!(round, self.current_round);

        // Lot déterministe de la hauteur (scénario `energy_microgrid`).
        let value = self.make_value(height, round);

        // Pause artificielle réduite (cf. brief vague B §2 : 500 ms → qq ms).
        if self.pause_ms > 0 {
            sleep(Duration::from_millis(self.pause_ms)).await;
        }

        let proposal = ProposedValue {
            height,
            round,
            valid_round: Round::Nil,
            proposer: self.address, // We are the proposer
            value,
            validity: Validity::Valid, // payload vérifié (source déterministe)
        };

        // Insert the new proposal into the undecided proposals.
        self.store
            .store_undecided_proposal(proposal.clone())
            .await?;

        Ok(proposal)
    }

    /// Lot déterministe de la hauteur : `Value` Malachite avec le digest du
    /// payload et les octets canoniques du lot en extensions.
    fn make_value(&mut self, height: Height, _round: Round) -> Value {
        let lot = self.scenario.lot_for_height(height.as_u64());
        Value {
            value: lot.value_id,
            extensions: Bytes::from(lot.payload.clone()),
        }
    }

    /// Creates a new proposal value for the given height.
    /// Returns either a previously built proposal or creates a new one
    pub async fn propose_value(
        &mut self,
        height: Height,
        round: Round,
    ) -> eyre::Result<LocallyProposedValue<TestContext>> {
        assert_eq!(height, self.current_height);
        assert_eq!(round, self.current_round);

        let proposal = self.create_proposal(height, round).await?;

        Ok(LocallyProposedValue::new(
            proposal.height,
            proposal.round,
            proposal.value,
        ))
    }

    /// Creates a stream message containing a proposal part.
    pub fn stream_proposal(
        &mut self,
        value: LocallyProposedValue<TestContext>,
        pol_round: Round,
    ) -> impl Iterator<Item = StreamMessage<ProposalPart>> {
        let parts = self.value_to_parts(value, pol_round);
        let stream_id = self.stream_id();

        let mut msgs = Vec::with_capacity(parts.len() + 1);
        let mut sequence = 0;

        for part in parts {
            let msg = StreamMessage::new(stream_id.clone(), sequence, StreamContent::Data(part));
            sequence += 1;
            msgs.push(msg);
        }

        msgs.push(StreamMessage::new(
            stream_id.clone(),
            sequence,
            StreamContent::Fin,
        ));

        msgs.into_iter()
    }

    fn stream_id(&self) -> StreamId {
        let mut bytes = Vec::with_capacity(size_of::<u64>() + size_of::<u32>());
        bytes.extend_from_slice(&self.current_height.as_u64().to_be_bytes());
        bytes.extend_from_slice(&self.current_round.as_u32().unwrap().to_be_bytes());
        StreamId::new(bytes.into())
    }

    fn value_to_parts(
        &self,
        value: LocallyProposedValue<TestContext>,
        pol_round: Round,
    ) -> Vec<ProposalPart> {
        parts::encode_parts(
            &self.signing_provider,
            value.height,
            value.round,
            pol_round,
            self.address,
            &value.value.extensions,
        )
    }

    /// Returns the validator set for the given height.
    ///
    /// NOTE (vague B, comme le PoC) : ensemble de validateurs **complet** du
    /// genesis à toutes les hauteurs : les scénarios de résilience (perte
    /// d'1 puis de 2 validateurs sur 4) s'interprètent avec la sémantique
    /// BFT standard (quorum 3/4).
    pub fn get_validator_set(&self, _height: Height) -> ValidatorSet {
        self.genesis.validator_set.clone()
    }

    // -------------------------------------------------------------------
    // État publié du nœud
    // -------------------------------------------------------------------

    /// Vérifie une preuve d'inclusion Merkle du lot décidé (vague B : les
    /// relevés signés du scénario déterministe doivent reproduire la racine
    /// engagée par le lot on-chain).
    fn record_merkle_proof(&mut self, height: u64) {
        let lot = self.scenario.lot_for_height(height);
        match lot.verify_merkle() {
            Some(true) => self.status.merkle_proofs_verified += 1,
            other => {
                warn!(height, verified = other.is_some(), "Vérification Merkle du lot décidé");
            }
        }
    }

    fn record_decision(&mut self, height: u64) {
        let now = now_ms();
        while self.status.decided_at_ms.len() < height as usize - 1 {
            self.status.decided_at_ms.push(0);
        }
        self.status.decided_at_ms.push(now);
        self.status.updated_at_ms = now;
    }

    fn refresh_status_totals(&mut self) {
        self.status.state_root = self.kernel.state_root().0.to_string();
        self.status.wh_in_total = self.kernel.wh_in_total();
        self.status.wh_out_total = self.kernel.wh_out_total();
        self.status.stored_wh = self.kernel.stored_wh();
        self.status.conservation_ok = self.kernel.check_conservation().is_ok();
    }

    fn save_status(&self) {
        if let Err(e) = self.status.save(&self.status_path) {
            error!(%e, "Impossible d'écrire l'état publié du nœud");
        }
    }

    /// Publie l'état du noyau au démarrage (après reprise éventuelle).
    pub fn boot_status(&mut self) {
        self.refresh_status_totals();
        self.save_status();
    }
}
