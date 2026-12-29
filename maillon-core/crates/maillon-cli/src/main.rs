//! maillon-cli — CLI P1 (plan §1) : commandes de reproduction Site Isolé.
//!
//! - `maillon energy-isolated [--data-dir DIR] [--out FILE]` : exécute le
//!   scénario `energy_microgrid` Site Isolé et affiche les métriques JSON
//!   synthétiques (et les écrit dans FILE si `--out`) ;
//! - `maillon verify-state [--data-dir DIR]` : reprise à froid + vérification
//!   complète du registre, rapport JSON.
//!
//! La sortie JSON est sérialisée par serde_json ; les métriques restent en
//! entiers (réduction en pour-mille, aucune perte de précision).

use std::collections::BTreeMap;
use std::path::PathBuf;

use clap::{Parser, Subcommand};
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
    }
}
