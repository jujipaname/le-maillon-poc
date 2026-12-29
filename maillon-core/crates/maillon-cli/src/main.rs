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
    }
}
