//! maillon-gemma-bridge — CLI du pont (chantier 3).
//!
//! Mode CI (`--dry-run`) : mock LLM déterministe, aucun appel réseau ;
//! le vrai binaire `maillon-cli` est exécuté par sous-processus.
//! Mode réel : planner OpenAI-compatible vers Gemma 4 local
//! (`http://127.0.0.1:8080/v1` par défaut), clé API lue depuis la variable
//! d'environnement `--llm-api-key-env` (jamais en clair, jamais journalisée).
//!
//! Exemples :
//!
//! ```sh
//! cargo run --release -p maillon-gemma-bridge -- --dry-run \
//!     --scenario all --report var/gemma-bridge/rapport.json
//! cargo run --release -p maillon-gemma-bridge -- --scenario bft-node-failover \
//!     --report var/gemma-bridge/rapport-bft.json
//! cargo run --release -p maillon-gemma-bridge -- --llm-base-url http://127.0.0.1:8080/v1 \
//!     --llm-model gemma-4-27b --report var/gemma-bridge/rapport-reel.json
//! ```

use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use maillon_gemma_bridge::openai::{OpenAiCompatLlmBackend, OpenAiCompatPlanner};
use maillon_gemma_bridge::{bridge::write_report, Bridge, BridgeOptions};

/// CLI du pont Gemma 4 → `maillon-cli`.
#[derive(Parser)]
#[command(
    name = "maillon-gemma-bridge",
    version,
    about = "Pont Gemma 4 -> binaire réel maillon-cli (scénarios progressifs, mock déterministe en dry-run)"
)]
struct Cli {
    /// Mode CI : mock LLM déterministe (aucun appel réseau).
    #[arg(long)]
    dry_run: bool,
    /// Scénario à exécuter (`all` = les 3 scénarios rapides ; le scénario
    /// BFT lourd nécessite `--include-bft` ou une demande explicite).
    #[arg(long, default_value = "all")]
    scenario: String,
    /// Chemin du binaire `maillon` réel (défaut : MAILLON_CLI, puis cibles
    /// cargo du workspace).
    #[arg(long)]
    maillon_cli: Option<PathBuf>,
    /// Fichier de rapport JSON final (la CLI sort le résumé sur stdout).
    #[arg(long)]
    report: Option<PathBuf>,
    /// Serveur OpenAI-compatible (Gemma 4 local) en mode réel.
    #[arg(long, default_value = "http://127.0.0.1:8080/v1")]
    llm_base_url: String,
    /// Modèle LLM demandé en mode réel.
    #[arg(long, default_value = "gemma-4-27b")]
    llm_model: String,
    /// Nom de la variable d'environnement contenant la clé API (jamais
    /// journalisée ; absente = aucune en-tête Authorization).
    #[arg(long, default_value = "GEMMA_API_KEY")]
    llm_api_key_env: String,
    /// Délai par commande du binaire réel (s).
    #[arg(long, default_value_t = 300)]
    step_timeout_seconds: u64,
    /// Charge du scénario BFT (--target-blocks si le planner n'en fixe pas).
    #[arg(long, default_value_t = 24)]
    bft_target_blocks: u64,
    /// Inclut le scénario BFT lourd (~1 min, 4 nœuds réels) dans `all`.
    #[arg(long)]
    include_bft: bool,
    /// Répertoire de travail du pont (données + métriques des commandes).
    #[arg(long)]
    work_dir: Option<PathBuf>,
}

fn main() {
    let cli = Cli::parse();
    let requested = maillon_gemma_bridge::scenarios::resolve_scenarios(
        &cli.scenario,
        cli.include_bft,
    );
    let scenarios = match requested {
        Ok(scenarios) => scenarios,
        Err(error) => {
            eprintln!("erreur : {error}");
            std::process::exit(2);
        }
    };

    let options = BridgeOptions {
        work_dir: cli.work_dir.clone().unwrap_or_else(|| {
            std::env::temp_dir().join(format!(
                "maillon-gemma-bridge-cli-{}",
                std::process::id()
            ))
        }),
        step_timeout: Duration::from_secs(cli.step_timeout_seconds),
        bft_target_blocks: cli.bft_target_blocks,
        maillon_cli: cli.maillon_cli.clone(),
    };

    let api_key = if cli.dry_run {
        None
    } else {
        std::env::var(&cli.llm_api_key_env).ok()
    };
    let bridge = if cli.dry_run {
        Bridge::new_mock(options)
    } else {
        let backend = OpenAiCompatLlmBackend {
            base_url: cli.llm_base_url.clone(),
            model: cli.llm_model.clone(),
            api_key,
            timeout: Duration::from_secs(60),
        };
        let planner = OpenAiCompatPlanner::new(Box::new(backend), cli.llm_model.clone());
        let mode = "real-llm";
        let model = Some(cli.llm_model.clone());
        Bridge::with_planner(options, Box::new(planner), mode, model)
    };

    let mut bridge = match bridge {
        Ok(bridge) => bridge,
        Err(error) => {
            eprintln!("erreur : {error}");
            std::process::exit(2);
        }
    };

    let report = bridge.run_scenarios(&scenarios);

    // Rapport JSON (fichier demandé, sinon stdout complet).
    match &cli.report {
        Some(path) => {
            if let Err(error) = write_report(&report, path) {
                eprintln!("erreur : {error}");
                eprintln!("rapport JSON non inscriptible ; sortie sur stdout :");
                println!("{}", report.to_json());
            } else {
                println!("Rapport : {}", path.display());
            }
        }
        None => println!("{}", report.to_json()),
    }

    // Résumé lisible.
    println!(
        "Statut : {} ({} étapes, {} erreurs, mode {})",
        report.status,
        report.steps.len(),
        report.errors.len(),
        bridge.mode()
    );
    for step in &report.steps {
        println!(
            "  [{}] {} étape {} : {}{}",
            step.status,
            step.scenario,
            step.step_index,
            step
                .argv
                .as_ref()
                .map(|argv| argv.join(" "))
                .unwrap_or_else(|| "(commande refusée avant exécution)".to_string()),
            step
                .error
                .as_ref()
                .map(|e| format!(" — {e}"))
                .unwrap_or_default(),
        );
    }

    if !report.is_ok() {
        std::process::exit(1);
    }
}
