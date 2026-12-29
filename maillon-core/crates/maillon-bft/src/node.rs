//! Application (nœud) Malachite du Village BFT (adapté du runtime du PoC) :
//! `TestContext` / `MlDsa65Provider` / `ProtobufCodec`, transport libp2p
//! 100 % réel, et noyau d'état P1 porté par [`crate::state::State`].

use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use rand::{CryptoRng, RngCore};
use tokio::task::JoinHandle;
use tracing::Instrument;

use maillon_energy::EnergyApplier;
use malachitebft_app_channel::app::events::{RxEvent, TxEvent};
use malachitebft_app_channel::app::metrics::SharedRegistry;
use malachitebft_app_channel::app::node::{
    CanGeneratePrivateKey, CanMakeConfig, CanMakeGenesis, CanMakePrivateKeyFile, EngineHandle,
    MakeConfigSettings, Node, NodeHandle,
};
use malachitebft_app_channel::app::types::core::{Height as _, VotingPower};
use malachitebft_app_channel::app::types::Keypair;

// Types du framework de test Malachite adapté au PoC (ML-DSA-65).
use malachitebft_test::codec::proto::ProtobufCodec;
use malachitebft_test::{
    Address, Genesis, Height, MlDsa65Provider, PrivateKey, PublicKey, TestContext, Validator,
    ValidatorSet,
};
use maillon_state::State as KernelState;

use crate::config::{load_config, Config};
use crate::metrics::DbMetrics;
use crate::scenario::ScenarioSource;
use crate::state::State;
use crate::store::Store;

/// Ports de base du testnet Village BFT (décalés de ceux du PoC pour éviter
/// tout conflit avec des nœuds résiduels : PoC 27000/29000 → ici 27100/29100).
pub const CONSENSUS_BASE_PORT: usize = 27100;
pub const METRICS_BASE_PORT: usize = 29100;

/// Main application struct implementing the consensus node functionality
#[derive(Clone)]
pub struct App {
    pub home_dir: PathBuf,
    pub config_file: PathBuf,
    pub genesis_file: PathBuf,
    pub private_key_file: PathBuf,
    pub start_height: Option<Height>,
}

pub struct Handle {
    pub app: JoinHandle<()>,
    pub engine: EngineHandle,
    pub tx_event: TxEvent<TestContext>,
}

#[async_trait]
impl NodeHandle<TestContext> for Handle {
    fn subscribe(&self) -> RxEvent<TestContext> {
        self.tx_event.subscribe()
    }

    async fn kill(&self, _reason: Option<String>) -> eyre::Result<()> {
        self.engine.actor.kill_and_wait(None).await?;
        self.app.abort();
        self.engine.handle.abort();
        Ok(())
    }
}

#[async_trait]
impl Node for App {
    type Context = TestContext;
    type Config = Config;
    type Genesis = Genesis;
    type PrivateKeyFile = PrivateKey;
    type SigningProvider = MlDsa65Provider;
    type NodeHandle = Handle;

    fn get_home_dir(&self) -> PathBuf {
        self.home_dir.to_owned()
    }

    fn load_config(&self) -> eyre::Result<Self::Config> {
        load_config(&self.config_file, Some("MALACHITE"))
    }

    fn get_address(&self, pk: &PublicKey) -> Address {
        Address::from_public_key(pk)
    }

    fn get_public_key(&self, pk: &PrivateKey) -> PublicKey {
        pk.public_key()
    }

    fn get_keypair(&self, pk: PrivateKey) -> Keypair {
        // NOTE (PoC, conservé) : l'identité réseau libp2p reste en Ed25519
        // (imposée par libp2p), indépendante du schéma de signature de
        // consensus ML-DSA-65. Elle est dérivée de manière déterministe de la
        // graine ML-DSA-65 du validateur pour la reproductibilité.
        Keypair::ed25519_from_bytes(pk.to_seed()).unwrap()
    }

    fn load_private_key(&self, file: Self::PrivateKeyFile) -> PrivateKey {
        file
    }

    fn load_private_key_file(&self) -> eyre::Result<Self::PrivateKeyFile> {
        let private_key = std::fs::read_to_string(&self.private_key_file)?;
        serde_json::from_str(&private_key).map_err(Into::into)
    }

    fn get_signing_provider(&self, private_key: PrivateKey) -> Self::SigningProvider {
        MlDsa65Provider::new(private_key)
    }

    fn load_genesis(&self) -> eyre::Result<Self::Genesis> {
        let genesis = std::fs::read_to_string(&self.genesis_file)?;
        serde_json::from_str(&genesis).map_err(Into::into)
    }

    async fn start(&self) -> eyre::Result<Handle> {
        let config = self.load_config()?;

        let span = tracing::error_span!("node", moniker = %config.moniker);
        let _enter = span.enter();

        let private_key_file = self.load_private_key_file()?;
        let private_key = self.load_private_key(private_key_file);
        let public_key = self.get_public_key(&private_key);
        let address = self.get_address(&public_key);
        let signing_provider = self.get_signing_provider(private_key);
        let ctx = TestContext::new();

        let genesis = self.load_genesis()?;
        let initial_validator_set = genesis.validator_set.clone();

        let (mut channels, engine_handle) = malachitebft_app_channel::start_engine(
            ctx.clone(),
            self.clone(),
            config.clone(),
            ProtobufCodec, // WAL codec
            ProtobufCodec, // Network codec
            self.start_height,
            initial_validator_set,
        )
        .await?;

        let tx_event = channels.events.clone();

        let registry = SharedRegistry::global().with_moniker(&config.moniker);
        let metrics = DbMetrics::register(&registry);

        if config.metrics.enabled {
            tokio::spawn(malachitebft_test_cli::metrics::serve(
                config.metrics.listen_addr,
            ));
        }

        let db_dir = self.get_home_dir().join("db");
        std::fs::create_dir_all(&db_dir)?;

        let store = Store::open(db_dir.join("store.db"), metrics).await?;
        let start_height = self.start_height.unwrap_or(Height::INITIAL);

        // --- Vague B : noyau d'état P1 + source déterministe des lots ------
        let scenario = Arc::new(ScenarioSource::new()?);
        let applier = EnergyApplier::new(scenario.trusted_keys().clone());
        let mut kernel = KernelState::genesis();

        // Reprise après redémarrage : rejeu des valeurs décidées connues.
        if let (Some(min), Some(max)) = (
            store.min_decided_value_height().await,
            store.max_decided_value_height().await,
        ) {
            for h in min.as_u64()..=max.as_u64() {
                if let Some(decided) = store.get_decided_value(Height::new(h)).await? {
                    crate::apply::apply_decided_payload(
                        &mut kernel,
                        &applier,
                        &decided.value.extensions,
                    )
                    .map_err(|e| {
                        eyre::eyre!("reprise : payload de la hauteur {h} refusé : {e}")
                    })?;
                }
            }
            tracing::info!(min = %min, max = %max, "Noyau d'état reconstitué depuis le store");
        }

        let pause_ms = std::env::var("MAILLON_BFT_PAUSE_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(5);

        let index = config
            .moniker
            .trim_start_matches("app-")
            .parse::<usize>()
            .unwrap_or(0);

        let mut state = State::new(
            ctx,
            signing_provider,
            genesis,
            address,
            start_height,
            store,
            kernel,
            applier,
            scenario,
            db_dir.join("maillon-status.json"),
            pause_ms,
            index,
        );

        // Publie l'état du noyau (reconstitué au démarrage).
        state.boot_status();

        let span = tracing::error_span!("node", moniker = %config.moniker);
        let app_handle = tokio::spawn(
            async move {
                if let Err(e) = crate::app::run(&mut state, &mut channels).await {
                    tracing::error!(%e, "Application error");
                }
            }
            .instrument(span),
        );

        Ok(Handle {
            app: app_handle,
            engine: engine_handle,
            tx_event,
        })
    }

    async fn run(self) -> eyre::Result<()> {
        let handles = self.start().await?;
        handles.app.await.map_err(Into::into)
    }
}

impl CanMakeGenesis for App {
    fn make_genesis(&self, validators: Vec<(PublicKey, VotingPower)>) -> Self::Genesis {
        let validators = validators
            .into_iter()
            .map(|(pk, vp)| Validator::new(pk, vp));

        let validator_set = ValidatorSet::new(validators);

        Genesis { validator_set }
    }
}

impl CanGeneratePrivateKey for App {
    fn generate_private_key<R>(&self, rng: R) -> PrivateKey
    where
        R: RngCore + CryptoRng,
    {
        // ML-DSA-65 (FIPS 204) : graine de 32 octets tirée du RNG.
        let mut rng = rng;
        PrivateKey::generate(&mut rng)
    }
}

impl CanMakePrivateKeyFile for App {
    fn make_private_key_file(&self, private_key: PrivateKey) -> Self::PrivateKeyFile {
        private_key
    }
}

impl CanMakeConfig for App {
    fn make_config(index: usize, total: usize, settings: MakeConfigSettings) -> Self::Config {
        make_config(index, total, settings)
    }
}

/// Generate configuration for node "index" out of "total" number of nodes.
fn make_config(index: usize, total: usize, settings: MakeConfigSettings) -> Config {
    use itertools::Itertools;
    use rand::seq::IteratorRandom;
    use rand::Rng;

    use malachitebft_app_channel::app::config::*;

    let consensus_port = CONSENSUS_BASE_PORT + index;
    let metrics_port = METRICS_BASE_PORT + index;

    Config {
        moniker: format!("app-{index}"),
        consensus: ConsensusConfig {
            // Current channel app does not support parts-only value payload properly as Init does not include valid_round
            value_payload: ValuePayload::ProposalAndParts,
            queue_capacity: 100, // Deprecated, derived from `sync.parallel_requests`
            timeouts: TimeoutConfig::default(),
            p2p: P2pConfig {
                protocol: PubSubProtocol::default(),
                listen_addr: settings.transport.multiaddr("127.0.0.1", consensus_port),
                persistent_peers: if settings.discovery.enabled {
                    let mut rng = rand::thread_rng();
                    let count = if total > 1 {
                        rng.gen_range(1..=(total / 2))
                    } else {
                        0
                    };
                    let peers = (0..total)
                        .filter(|j| *j != index)
                        .choose_multiple(&mut rng, count);

                    peers
                        .iter()
                        .unique()
                        .map(|index| {
                            settings
                                .transport
                                .multiaddr("127.0.0.1", CONSENSUS_BASE_PORT + index)
                        })
                        .collect()
                } else {
                    (0..total)
                        .filter(|j| *j != index)
                        .map(|j| {
                            settings
                                .transport
                                .multiaddr("127.0.0.1", CONSENSUS_BASE_PORT + j)
                        })
                        .collect()
                },
                discovery: settings.discovery,
                ..Default::default()
            },
        },
        metrics: MetricsConfig {
            enabled: true,
            listen_addr: format!("127.0.0.1:{metrics_port}").parse().unwrap(),
        },
        runtime: settings.runtime,
        logging: LoggingConfig::default(),
        value_sync: ValueSyncConfig::default(),
    }
}
