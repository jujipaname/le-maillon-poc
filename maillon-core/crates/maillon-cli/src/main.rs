//! maillon-cli — CLI P1 (plan §1) : commandes de reproduction Site Isolé.
//!
//! - `maillon energy-isolated [--data-dir DIR] [--out FILE]` : exécute le
//!   scénario `energy_microgrid` Site Isolé et affiche les métriques JSON
//!   synthétiques (et les écrit dans FILE si `--out`) ;
//! - `maillon verify-state [--data-dir DIR]` : reprise à froid + vérification
//!   complète du registre, rapport JSON ;
//! - `maillon energy-bft --nodes N --target-blocks M [--data-dir DIR] [--out FILE]` :
//!   scénario `energy_microgrid` Village BFT (4 vrais nœuds Malachite 0.5.0) ;
//! - `maillon validator-rotation [--out FILE]` : rotation réelle `V7 → V8`
//!   par epoch (chantier 3, multisig + porte d'admission d'epoch), JSON
//!   métriques vérifié par le pont `maillon-gemma-bridge` ;
//! - `maillon currency-demo [--out FILE]` : scénario `currency_ong` de
//!   clôture P1 (monnaie locale mode test, sans euros réels), JSON
//!   métriques déterministe (métriques versionnées : metrics/currency-ong.json).
//! - `maillon serve-dashboard [--bind ADDR] [--port PORT] [--web-dir DIR]
//!   [--metrics-dir DIR] [--data-dir DIR] [--gemma-report-dir DIR]
//!   [--gemma-report FILE]` : serveur web P1 Énergie autonome
//!   (chantier 2), port 8092 par défaut, indépendant du dashboard P0 8091.
//!
//! La sortie JSON est sérialisée par serde_json ; les métriques restent en
//! entiers (réduction en pour-mille, aucune perte de précision).

use std::collections::BTreeMap;
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use maillon_cli::dashboard::{self, DashboardOptions};
use maillon_crypto::{PublicKey, SecretKey};
use maillon_isolated::{run_energy_microgrid, verify_state, GATEWAY_SEEDS, ScenarioConfig};
use maillon_bft::e2e::{both_modes_report, run_e2e, E2eOptions};

/// CLI P1.
#[derive(Parser)]
#[command(
    name = "maillon",
    version,
    about = "Le Maillon — noyau P1 (Site Isolé / énergie)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scénario `energy_microgrid` Site Isolé : 12 compteurs, 2 passerelles,
    /// 24 pas de 15 min, coupure de 2 pas + resynchronisation, métriques JSON.
    EnergyIsolated {
        /// Répertoire de données du registre (journal + snapshot).
        #[arg(long, default_value = "var/energy-isolated")]
        data_dir: PathBuf,
        /// Écrit les métriques JSON dans ce fichier.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Reprise à froid + vérification complète du registre.
    VerifyState {
        /// Répertoire de données du registre.
        #[arg(long, default_value = "var/energy-isolated")]
        data_dir: PathBuf,
    },
    /// Scénario `energy_microgrid` en mode **Village BFT** (vague B) :
    /// 4 vrais nœuds Malachite 0.5.0 (processus séparés, localhost), 48 lots
    /// finalisés, résilience 3/4 puis 2/4 + reprise, rejets de payloads
    /// invalides, métriques JSON comparables au mode Site Isolé.
    EnergyBft {
        /// Répertoire racine des runs (preuves : logs, états, résumé).
        #[arg(long, default_value = "var/energy-bft")]
        data_dir: PathBuf,
        /// Nombre de validateurs (4 par défaut).
        #[arg(long, default_value = "4")]
        nodes: usize,
        /// Objectif de blocs finalisés par tous les nœuds (48 par défaut).
        #[arg(long, default_value = "48")]
        target_blocks: u64,
        /// Écrit les métriques JSON dans ce fichier.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Rapport comparatif des deux modes à partir des JSON de métriques
    /// (`energy-isolated.json` + `energy-bft.json` → `energy-both-modes.json`).
    EnergyCompare {
        /// Métriques du mode Site Isolé.
        #[arg(long, default_value = "metrics/energy-isolated.json")]
        isolated: PathBuf,
        /// Métriques du mode Village BFT.
        #[arg(long, default_value = "metrics/energy-bft.json")]
        bft: PathBuf,
        /// Rapport comparatif produit.
        #[arg(long, default_value = "metrics/energy-both-modes.json")]
        out: PathBuf,
    },
    /// Rotation de validateur réelle `V7 → V8` par epoch (chantier 3) :
    /// rotation multisig ML-DSA-65 sur 7 validateurs actifs via le noyau
    /// `maillon-state`, blocs chaînés avant/après, rejet de `V_old` /
    /// admission de `V_new` par la porte d'epoch `maillon-bft`. JSON
    /// métriques vérifié par le pont `maillon-gemma-bridge`.
    ValidatorRotation {
        /// Écrit les métriques JSON dans ce fichier.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Scénario `currency_ong` (clôture P1) : socle monnaie locale **mode
    /// test, sans euros réels** — 8 comptes, 5 émissions de 20 MDS avec
    /// carence 30 jours, 5 paiements locaux avant déblocage, 1 reconversion
    /// refusée (carence) puis 1 acceptée à 3 % (vecteur P0 : fee 375 000,
    /// net 12 125 000). JSON métriques déterministe.
    CurrencyDemo {
        /// Écrit les métriques JSON dans ce fichier.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Serveur web P1 Énergie autonome (chantier 2) : page dédiée + API
    /// métriques + endpoints de relance locale. Port **8092** par défaut,
    /// totalement indépendant du dashboard P0 `:8091`.
    ServeDashboard {
        /// Interface d'écoute.
        #[arg(long, default_value = "127.0.0.1")]
        bind: String,
        /// Port d'écoute (`0` = port éphémère, pour les tests).
        #[arg(long, default_value_t = 8092)]
        port: u16,
        /// Répertoire de la page web (défaut : `maillon-core/web`).
        #[arg(long)]
        web_dir: Option<PathBuf>,
        /// Répertoire des métriques JSON (défaut : `maillon-core/metrics`).
        #[arg(long)]
        metrics_dir: Option<PathBuf>,
        /// Racine des runs (défaut : `maillon-core/var`).
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Répertoire des rapports du pont Gemma 4 (défaut :
        /// `maillon-core/var/gemma-bridge`).
        #[arg(long)]
        gemma_report_dir: Option<PathBuf>,
        /// Rapport Gemma précis (défaut : le plus récent `rapport*.json` du
        /// répertoire `--gemma-report-dir`).
        #[arg(long)]
        gemma_report: Option<PathBuf>,
    },
}

fn main() {
    let cli = Cli::parse();
    if let Err(error) = run(cli.command) {
        eprintln!("erreur : {error}");
        std::process::exit(1);
    }
}

fn run(command: Commands) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        Commands::EnergyIsolated { data_dir, out } => {
            let report = run_energy_microgrid(&data_dir, ScenarioConfig::default())?;
            let json = serde_json::to_string_pretty(&report.metrics)?;
            println!("{json}");
            if let Some(path) = out {
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&path, &json)?;
            }
            Ok(())
        }
        Commands::VerifyState { data_dir } => {
            // Clés de confiance : les passerelles du scénario (graines
            // déterministes, cf. maillon_isolated::GATEWAY_SEEDS).
            let mut keys: BTreeMap<maillon_crypto::Hash32, PublicKey> = BTreeMap::new();
            for seed in GATEWAY_SEEDS {
                let sk = SecretKey::from_seed(&[seed; 32])?;
                let pk = sk.public_key();
                keys.insert(pk.id(), pk);
            }
            let report = verify_state(&data_dir, &keys)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        Commands::EnergyBft {
            data_dir,
            nodes,
            target_blocks,
            out,
        } => {
            let report = run_e2e(E2eOptions {
                nodes,
                target_blocks,
                data_dir,
            })?;
            let json = serde_json::to_string_pretty(&report.metrics)?;
            println!("{json}");
            if let Some(path) = out {
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&path, &json)?;
            }
            Ok(())
        }
        Commands::EnergyCompare { isolated, bft, out } => {
            let isolated_json: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&isolated)?)?;
            let bft_json: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&bft)?)?;
            let report = both_modes_report(&isolated_json, &bft_json);
            let json = serde_json::to_string_pretty(&report)?;
            println!("{json}");
            if let Some(parent) = out.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&out, &json)?;
            Ok(())
        }
        Commands::ValidatorRotation { out } => {
            let metrics = maillon_cli::rotation::run_validator_rotation()?;
            let json = serde_json::to_string_pretty(&metrics)?;
            println!("{json}");
            if let Some(path) = out {
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&path, &json)?;
            }
            Ok(())
        }
        Commands::CurrencyDemo { out } => {
            let metrics = maillon_currency::run_currency_ong();
            let json = serde_json::to_string_pretty(&metrics)?;
            println!("{json}");
            if let Some(path) = out {
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&path, &json)?;
            }
            Ok(())
        }
        Commands::ServeDashboard {
            bind,
            port,
            web_dir,
            metrics_dir,
            data_dir,
            gemma_report_dir,
            gemma_report,
        } => {
            let options = DashboardOptions {
                bind,
                port,
                web_dir: web_dir.unwrap_or_else(dashboard::default_web_dir),
                metrics_dir: metrics_dir.unwrap_or_else(dashboard::default_metrics_dir),
                data_root: data_dir.unwrap_or_else(dashboard::default_data_root),
                gemma_report_dir: gemma_report_dir
                    .unwrap_or_else(dashboard::default_gemma_report_dir),
                gemma_report,
                nodes: 4,
                target_blocks: 48,
                isolated_runner: None,
                bft_runner: None,
            };
            let web_dir_affiche = options.web_dir.display().to_string();
            let metrics_dir_affiche = options.metrics_dir.display().to_string();
            let gemma_dir_affiche = options.gemma_report_dir.display().to_string();
            let handle = dashboard::start_server(options)
                .map_err(|e| format!("démarrage du serveur P1 Énergie : {e}"))?;
            println!(
                "Serveur P1 Énergie démarré : {} (indépendant du dashboard P0 :8091)",
                handle.url()
            );
            println!("Page : {}/", handle.url());
            println!("Métriques : {}/api/metrics (répertoire : {metrics_dir_affiche})", handle.url());
            println!(
                "Relance : POST {}/api/run/isolated · POST {}/api/run/bft · GET {}/api/status",
                handle.url(),
                handle.url(),
                handle.url()
            );
            println!(
                "Run Gemma 4 : {}/api/gemma/latest (répertoire : {gemma_dir_affiche})",
                handle.url()
            );
            println!("Répertoire web : {web_dir_affiche}");
            println!("Ctrl-C pour arrêter.");
            dashboard::wait(handle);
            Ok(())
        }
    }
}
