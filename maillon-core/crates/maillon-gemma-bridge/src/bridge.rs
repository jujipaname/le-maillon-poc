//! Orchestration du pont : résolution du binaire, exécution des scénarios
//! (planner → validation → exécution du vrai binaire → vérification →
//! rapport), écriture du rapport JSON. Aucun panic : tout cas limite devient
//! un statut `failed` dans le rapport + code de retour CLI non nul.

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::error::BridgeError;
use crate::planner::{Planner, ScenarioState};
use crate::report::{BridgeReport, CheckRecord, StepOutcome};
use crate::runner::{resolve_maillon_binary, MaillonCliRunner};
use crate::scenarios::{execute, spec, MAX_STEPS_PER_SCENARIO};

/// Options du pont (répertoire de travail, timeout, charge BFT, binaire).
#[derive(Debug, Clone)]
pub struct BridgeOptions {
    /// Répertoire de travail (créé si absent ; données et métriques des
    /// commandes `maillon`).
    pub work_dir: PathBuf,
    /// Délai par commande du binaire réel.
    pub step_timeout: Duration,
    /// Charge BFT par défaut (`--target-blocks` si le planner n'en fixe pas).
    pub bft_target_blocks: u64,
    /// Chemin explicite du binaire (`None` = résolution standard).
    pub maillon_cli: Option<PathBuf>,
}

impl Default for BridgeOptions {
    fn default() -> Self {
        let work_dir = std::env::temp_dir().join(format!(
            "maillon-gemma-bridge-{}",
            std::process::id()
        ));
        BridgeOptions {
            work_dir,
            step_timeout: Duration::from_secs(300),
            bft_target_blocks: 24,
            maillon_cli: None,
        }
    }
}

/// Source des décisions du pont : mock déterministe rescripté par scénario,
/// ou planner fourni (mock de test, LLM réel).
enum BridgePlanner {
    /// Mock déterministe (CI) : `bft_target_blocks` pour le script BFT.
    Mock(u64),
    /// Planner fourni (tests unitaires ou Gemma 4 réel).
    Provided(Box<dyn Planner>),
}

/// Pont comportemental : pilote le vrai binaire `maillon-cli`.
pub struct Bridge {
    planner: BridgePlanner,
    runner: MaillonCliRunner,
    options: BridgeOptions,
    mode: String,
    llm_model: Option<String>,
}

impl Bridge {
    /// Pont en mode **mock déterministe** (`--dry-run`, CI) : les décisions
    /// viennent du [`crate::mock::MockPlanner`] (rescripté par scénario),
    /// jamais du réseau.
    pub fn new_mock(options: BridgeOptions) -> Result<Bridge, BridgeError> {
        let binary = resolve_maillon_binary(options.maillon_cli.as_deref())?;
        let runner = MaillonCliRunner::new(binary, options.step_timeout);
        Ok(Bridge {
            planner: BridgePlanner::Mock(options.bft_target_blocks),
            runner,
            options,
            mode: "dry-run-mock".to_string(),
            llm_model: None,
        })
    }

    /// Pont en mode **planner fourni** (mock de test, ou
    /// [`crate::openai::OpenAiCompatPlanner`] pour Gemma 4 réel).
    pub fn with_planner(
        options: BridgeOptions,
        planner: Box<dyn Planner>,
        mode: &str,
        llm_model: Option<String>,
    ) -> Result<Bridge, BridgeError> {
        let binary = resolve_maillon_binary(options.maillon_cli.as_deref())?;
        let runner = MaillonCliRunner::new(binary, options.step_timeout);
        Ok(Bridge {
            planner: BridgePlanner::Provided(planner),
            runner,
            options,
            mode: mode.to_string(),
            llm_model,
        })
    }

    /// Binaire réel exécuté.
    pub fn binary(&self) -> &std::path::Path {
        self.runner.binary()
    }

    /// Répertoire de travail.
    pub fn work_dir(&self) -> &std::path::Path {
        &self.options.work_dir
    }

    /// Mode (`dry-run-mock` / `real-llm`).
    pub fn mode(&self) -> &str {
        &self.mode
    }

    /// Exécute les scénarios demandés et produit le rapport (statut `ok`
    /// ssi toutes les étapes passent). Chaque scénario part d'un état vierge.
    pub fn run_scenarios(&mut self, scenarios: &[&str]) -> BridgeReport {
        let started_epoch_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let started = std::time::Instant::now();
        let mut report = BridgeReport::new(
            concat!("maillon-gemma-bridge ", env!("CARGO_PKG_VERSION")),
            &self.mode,
            self.llm_model.clone(),
            self.runner.binary().display().to_string(),
            scenarios.iter().map(|s| (*s).to_string()).collect(),
            started_epoch_ms,
        );
        if std::fs::create_dir_all(&self.options.work_dir).is_err() {
            report.push_error(&BridgeError::Io(format!(
                "création du répertoire de travail impossible : {}",
                self.options.work_dir.display()
            )));
            report.duration_ms = started.elapsed().as_millis() as u64;
            return report;
        }
        for scenario in scenarios {
            self.run_one(scenario, &mut report);
        }
        report.duration_ms = started.elapsed().as_millis() as u64;
        report
    }

    /// Exécute un scénario : boucle planner → validation → exécution →
    /// arrêt immédiat après un succès (tous les checks passés), `finish`
    /// ou premier échec journalisé. Garde-fous anti-boucle : arrêt sur
    /// succès + [`MAX_STEPS_PER_SCENARIO`].
    fn run_one(&mut self, scenario: &str, report: &mut BridgeReport) {
        let Bridge {
            planner,
            runner,
            options,
            mode: _,
            ..
        } = self;
        let Some(scenario_spec) = spec(scenario) else {
            report.push_error(&BridgeError::IncoherentAction(format!(
                "scénario inconnu : {scenario}"
            )));
            return;
        };
        let mut mock_for_scenario;
        let planner: &mut dyn Planner = match planner {
            BridgePlanner::Mock(bft_target_blocks) => {
                // Mock déterministe : rescripté par scénario.
                mock_for_scenario =
                    match crate::mock::MockPlanner::for_scenario(scenario, *bft_target_blocks) {
                        Ok(mock) => mock,
                        Err(error) => {
                            report.push_error(&error);
                            return;
                        }
                    };
                &mut mock_for_scenario
            }
            BridgePlanner::Provided(provided) => provided.as_mut(),
        };
        let mut state = ScenarioState {
            scenario: scenario.to_string(),
            ..ScenarioState::default()
        };
        let mut step_index = 0usize;
        loop {
            let action = match planner.next_action(&state) {
                Ok(action) => action,
                Err(error) => {
                    report.push_error(&error);
                    return;
                }
            };
            if action.action == "finish" {
                return;
            }
            let step = step_index;
            step_index += 1;
            if step_index > MAX_STEPS_PER_SCENARIO {
                report.push_error(&BridgeError::MaxStepsExceeded {
                    limit: MAX_STEPS_PER_SCENARIO,
                });
                return;
            }
            let execution = execute(
                runner,
                &options.work_dir,
                options.bft_target_blocks,
                &scenario_spec,
                &action,
            );
            // État vu par le planner : mis à jour après chaque commande.
            state.step += 1;
            state.last_command = execution.argv.clone();
            state.last_metrics = execution.metrics.clone();
            state.last_checks_passed = Some(execution.error.is_none());
            state.last_error_kind = execution.error.as_ref().map(|e| e.kind().to_string());
            report.push_step(StepOutcome {
                scenario: scenario.to_string(),
                step_index: step,
                decision: action.decision_json(),
                argv: execution.argv,
                exit_code: execution.exit_code,
                stdout: execution.stdout,
                stderr: execution.stderr,
                duration_ms: execution.duration_ms,
                metrics: execution.metrics,
                metrics_source: Some(execution.metrics_source),
                checks: execution
                    .checks
                    .into_iter()
                    .map(|c| CheckRecord {
                        name: c.name,
                        passed: c.passed,
                        detail: c.detail,
                    })
                    .collect(),
                error: execution.error,
            });
            // Une décision validée mais qui échoue à l'exécution arrête le
            // scénario (l'erreur est déjà journalisée, jamais masquée).
            if state.last_checks_passed == Some(false) {
                return;
            }
            // Garde-fou d'arrêt sur succès : dès qu'une étape a réussi
            // **tous** ses checks, terminer le scénario immédiatement sans
            // redemander une action au LLM. Observé en réel : Gemma rejoue
            // `run` malgré le succès, la 2e commande retombe sur le même
            // `data-dir` déjà initialisé et transforme un succès en échec.
            // L'arrêt est journalisé (décision claire) sans masquer le
            // succès ; le comportement en échec est inchangé.
            if state.last_checks_passed == Some(true) {
                report.push_stop_reason(format!(
                    "[{scenario}] arrêt sur succès : l'étape {step} a passé \
                     tous ses checks, le planner n'est plus consulté"
                ));
                return;
            }
        }
    }
}

/// Écrit le rapport JSON dans `path` (répertoires parents créés). Erreur
/// propre [`BridgeError::ReportWrite`] si le fichier n'est pas inscriptible.
pub fn write_report(report: &BridgeReport, path: &std::path::Path) -> Result<(), BridgeError> {
    let json = report.to_json();
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| BridgeError::ReportWrite {
                path: path.display().to_string(),
                reason: e.to_string(),
            })?;
        }
    }
    std::fs::write(path, json).map_err(|e| BridgeError::ReportWrite {
        path: path.display().to_string(),
        reason: e.to_string(),
    })
}
