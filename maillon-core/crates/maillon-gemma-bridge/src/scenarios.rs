//! Catalogue des scénarios progressifs, validation des décisions du planner
//! (commande et arguments **autorisés uniquement**), exécution via le vrai
//! binaire et vérifications des métriques JSON.
//!
//! Scénarios (cf. brief chantier 3) :
//! - `load-ramp` : montée en charge (`energy-isolated`, 24 pas progressifs)
//!   — conservation stricte + réduction on-chain ≥ 80 % ;
//! - `gateway-outage-resync` : coupure 2 pas + resynchronisation
//!   (`energy-isolated` inclut la coupure pas 10-11 et la réémission
//!   volontaire d'un paquet) — idempotence et doublons ;
//! - `bft-node-failover` : panne/reprise nœud BFT (`energy-bft --nodes 4`)
//!   — coupure 3/4, gel 2/4, reprise ValueSync (lourd : ~1 min, exécutable
//!   seul ou via `--include-bft`) ;
//! - `validator-rotation` : rotation réelle `V7 → V8` par epoch
//!   (sous-commande `validator-rotation`) — epoch+1, rejet `V_old`,
//!   admission `V_new`, continuité des blocs.

use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::error::BridgeError;
use crate::planner::Action;
use crate::runner::MaillonCliRunner;

/// Scénario rapide (exécution ~quelques centaines de ms).
pub const LOAD_RAMP: &str = "load-ramp";
/// Scénario coupure/resynchronisation passerelle (rapide).
pub const GATEWAY_OUTAGE_RESYNC: &str = "gateway-outage-resync";
/// Scénario BFT 4 nœuds (lourd : ~1 min).
pub const BFT_NODE_FAILOVER: &str = "bft-node-failover";
/// Scénario rotation de validateur (rapide).
pub const VALIDATOR_ROTATION: &str = "validator-rotation";

/// Scénarios rapides exécutés par `--scenario all` par défaut.
pub const FAST_SCENARIOS: [&str; 3] = [LOAD_RAMP, GATEWAY_OUTAGE_RESYNC, VALIDATOR_ROTATION];
/// Tous les scénarios (le BFT lourd inclus).
pub const ALL_SCENARIOS: [&str; 4] = [
    LOAD_RAMP,
    GATEWAY_OUTAGE_RESYNC,
    BFT_NODE_FAILOVER,
    VALIDATOR_ROTATION,
];

/// Garde-fou anti-boucle : nombre maximal d'étapes `run` par scénario.
pub const MAX_STEPS_PER_SCENARIO: usize = 8;

/// Nombre de blocs cible par défaut pour le scénario BFT.
pub const DEFAULT_BFT_TARGET_BLOCKS: u64 = 24;

/// Spécification d'un scénario : nom, commande `maillon-cli` associée.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScenarioSpec {
    /// Nom du scénario (identifiant CLI).
    pub name: &'static str,
    /// Sous-commande `maillon-cli` exécutée réellement.
    pub command: &'static str,
    /// Description courte (rapport).
    pub description: &'static str,
}

/// Catalogue : `None` si le scénario est inconnu (erreur propre).
pub fn spec(scenario: &str) -> Option<ScenarioSpec> {
    match scenario {
        LOAD_RAMP => Some(ScenarioSpec {
            name: LOAD_RAMP,
            command: "energy-isolated",
            description: "montée en charge : conservation + réduction on-chain >= 80 %",
        }),
        GATEWAY_OUTAGE_RESYNC => Some(ScenarioSpec {
            name: GATEWAY_OUTAGE_RESYNC,
            command: "energy-isolated",
            description: "coupure 2 pas + resync : idempotence, doublons ignorés",
        }),
        BFT_NODE_FAILOVER => Some(ScenarioSpec {
            name: BFT_NODE_FAILOVER,
            command: "energy-bft",
            description: "panne/reprise BFT : coupure 3/4, gel 2/4, reprise ValueSync",
        }),
        VALIDATOR_ROTATION => Some(ScenarioSpec {
            name: VALIDATOR_ROTATION,
            command: "validator-rotation",
            description: "rotation V7 -> V8 par epoch : rejet V_old, admission V_new",
        }),
        _ => None,
    }
}

/// Résout `--scenario <n|all>` : `all` = scénarios rapides sauf si
/// `include_bft` (le run BFT réel ~1 min reste opt-in).
pub fn resolve_scenarios(requested: &str, include_bft: bool) -> Result<Vec<&'static str>, BridgeError> {
    match requested {
        "all" => Ok(if include_bft {
            ALL_SCENARIOS.to_vec()
        } else {
            FAST_SCENARIOS.to_vec()
        }),
        name => {
            if spec(name).is_some() {
                Ok(vec![spec(name).map(|s| s.name).expect("connu")])
            } else {
                Err(BridgeError::IncoherentAction(format!(
                    "scénario inconnu : {requested} (attendu : {} ou all)",
                    ALL_SCENARIOS.join(", ")
                )))
            }
        }
    }
}

/// Résultat d'une vérification (journalisé dans le rapport).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    /// Nom stable du check.
    pub name: String,
    /// `true` si le check passe.
    pub passed: bool,
    /// Détail observé.
    pub detail: String,
}

impl CheckResult {
    fn new(name: &str, passed: bool, detail: String) -> CheckResult {
        CheckResult {
            name: name.to_string(),
            passed,
            detail,
        }
    }
}

fn field_u64(metrics: &serde_json::Value, field: &str) -> Result<u64, String> {
    metrics
        .get(field)
        .and_then(|v| v.as_u64())
        .ok_or_else(|| format!("champ '{field}' absent ou non entier : {metrics}"))
}

fn field_bool(metrics: &serde_json::Value, field: &str) -> Result<bool, String> {
    metrics
        .get(field)
        .and_then(|v| v.as_bool())
        .ok_or_else(|| format!("champ '{field}' absent ou non booléen : {metrics}"))
}

fn check_u64_eq(
    metrics: &serde_json::Value,
    name: &str,
    field: &str,
    expected: u64,
) -> CheckResult {
    let detail = field_u64(metrics, field);
    match detail {
        Ok(got) => CheckResult::new(
            name,
            got == expected,
            format!("{field} = {got} (attendu {expected})"),
        ),
        Err(detail) => CheckResult::new(name, false, detail),
    }
}

fn check_bool_is(
    metrics: &serde_json::Value,
    name: &str,
    field: &str,
    expected: bool,
) -> CheckResult {
    let detail = field_bool(metrics, field);
    match detail {
        Ok(got) => CheckResult::new(
            name,
            got == expected,
            format!("{field} = {got} (attendu {expected})"),
        ),
        Err(detail) => CheckResult::new(name, false, detail),
    }
}

fn check_u64_min(
    metrics: &serde_json::Value,
    name: &str,
    field: &str,
    minimum: u64,
) -> CheckResult {
    let detail = field_u64(metrics, field);
    match detail {
        Ok(got) => CheckResult::new(
            name,
            got >= minimum,
            format!("{field} = {got} (attendu >= {minimum})"),
        ),
        Err(detail) => CheckResult::new(name, false, detail),
    }
}

/// Vérifications des métriques d'un scénario (chacune journalisée ; un seul
/// échec suffit à faire échouer l'étape).
pub fn checks_for(scenario: &str, metrics: &serde_json::Value) -> Vec<CheckResult> {
    match scenario {
        LOAD_RAMP => vec![
            check_bool_is(metrics, "conservation_stricte", "conservation_ok", true),
            check_u64_min(metrics, "reduction_onchain_au_moins_80pct", "reduction_permille", 800),
            check_u64_eq(metrics, "reduction_288_vers_48", "onchain_tx_before", 288),
            check_u64_eq(metrics, "reduction_288_vers_48_apres", "onchain_tx_after", 48),
            check_u64_min(metrics, "preuves_merkle_verifiees", "merkle_proofs_verified", 1),
        ],
        GATEWAY_OUTAGE_RESYNC => vec![
            check_bool_is(metrics, "conservation_stricte", "conservation_ok", true),
            check_u64_eq(metrics, "coupure_2_pas", "outage_steps_missed", 2),
            check_u64_min(metrics, "resynchronisation", "resync_packets", 2),
            check_u64_min(metrics, "idempotence_doublons", "duplicates_ignored", 1),
        ],
        BFT_NODE_FAILOVER => {
            let mut checks = vec![
                check_bool_is(metrics, "conservation_stricte", "conservation_ok", true),
                check_u64_eq(metrics, "quatre_noeuds", "nodes", 4),
                check_u64_eq(metrics, "quorum_3", "quorum", 3),
            ];
            // Phases réelles : coupure 1 nœud (3/4), gel à 2/4, reprise
            // ValueSync, rejets sur les chemins réels.
            let phases = metrics.get("phases").cloned().unwrap_or(serde_json::Value::Null);
            let phase_text = |key: &str| -> Option<String> {
                phases
                    .get(key)
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            };
            checks.push(CheckResult::new(
                "phases_panne_gel_reprise",
                phase_text("B_one_killed").is_some()
                    && phase_text("C_two_killed").is_some()
                    && phase_text("D_restarted")
                        .is_some_and(|d| d.contains("ValueSync")),
                format!(
                    "B_one_killed présent : {} ; C_two_killed présent : {} ; \
                     D_restarted avec ValueSync : {}",
                    phase_text("B_one_killed").is_some(),
                    phase_text("C_two_killed").is_some(),
                    phase_text("D_restarted").is_some_and(|d| d.contains("ValueSync"))
                ),
            ));
            let rejets = metrics
                .get("forged_payload_rejection")
                .and_then(|r| r.get("invalid_payload_apply_path"))
                .and_then(|p| p.get("state_unchanged_on_rejections"))
                .and_then(|v| v.as_bool());
            checks.push(CheckResult::new(
                "payloads_invalides_rejetes_etat_intact",
                rejets == Some(true),
                format!(
                    "forged_payload_rejection.invalid_payload_apply_path.\
                     state_unchanged_on_rejections = {:?}",
                    rejets
                ),
            ));
            // Tous les nœuds convergent : même state_root, conservation OK.
            let nodes = metrics
                .get("per_node")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let roots: Vec<String> = nodes
                .iter()
                .filter_map(|n| {
                    n.get("status")
                        .and_then(|s| s.get("state_root"))
                        .and_then(|r| r.as_str())
                        .map(|s| s.to_string())
                })
                .collect();
            let conservations: Vec<bool> = nodes
                .iter()
                .filter_map(|n| {
                    n.get("status")
                        .and_then(|s| s.get("conservation_ok"))
                        .and_then(|v| v.as_bool())
                })
                .collect();
            let converged = !roots.is_empty()
                && roots.iter().all(|r| r == &roots[0])
                && conservations.len() == roots.len()
                && conservations.iter().all(|c| *c);
            checks.push(CheckResult::new(
                "convergence_4_noeuds",
                converged,
                format!(
                    "state_root par nœud = {:?} ; conservation_ok par nœud = {:?}",
                    roots, conservations
                ),
            ));
            checks
        }
        VALIDATOR_ROTATION => vec![
            check_u64_eq(metrics, "epoch_plus_un", "epoch_after", {
                metrics
                    .get("epoch_before")
                    .and_then(|v| v.as_u64())
                    .map(|e| e + 1)
                    .unwrap_or(u64::MAX)
            }),
            check_bool_is(
                metrics,
                "bloc_de_v_old_rejete",
                "block_signed_by_removed_accepted",
                false,
            ),
            check_bool_is(
                metrics,
                "bloc_de_v_new_accepte",
                "block_signed_by_added_accepted",
                true,
            ),
            check_bool_is(
                metrics,
                "vote_de_v_old_rejete",
                "vote_by_removed_admitted",
                false,
            ),
            check_bool_is(
                metrics,
                "vote_de_v_new_admis",
                "vote_by_added_admitted",
                true,
            ),
            check_bool_is(
                metrics,
                "continuite_des_blocs",
                "prev_hash_continuity_ok",
                true,
            ),
            check_bool_is(metrics, "soldes_intacts", "balances_untouched", true),
            check_bool_is(metrics, "conservation_stricte", "conservation_ok", true),
            check_u64_eq(metrics, "seuil_multisig_atteint", "rotation_signatures", {
                metrics
                    .get("quorum_threshold")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(u64::MAX)
            }),
        ],
        other => vec![CheckResult::new(
            "scenario_inconnu",
            false,
            format!("aucun check défini pour {other}"),
        )],
    }
}

/// Arguments supplémentaires autorisés par scénario (tout le reste est
/// refusé **avant** exécution : le pont n'exécute jamais une commande
/// incohérente).
///
/// - `bft-node-failover` : uniquement `--target-blocks <N>` avec
///   `8 <= N <= 64` (le pont fixe lui-même `--nodes 4` et les répertoires) ;
/// - les autres scénarios : aucun argument.
fn validate_extra_args(scenario: &str, args: &[String]) -> Result<(), BridgeError> {
    if args.is_empty() {
        return Ok(());
    }
    match scenario {
        BFT_NODE_FAILOVER => {
            if args.len() == 2 && args[0] == "--target-blocks" {
                let parsed: Result<u64, _> = args[1].parse();
                match parsed {
                    Ok(n) if (8..=64).contains(&n) => Ok(()),
                    Ok(n) => Err(BridgeError::IncoherentAction(format!(
                        "--target-blocks {n} hors charge raisonnable (8..=64)"
                    ))),
                    Err(_) => Err(BridgeError::IncoherentAction(format!(
                        "--target-blocks non entier : {}",
                        args[1]
                    ))),
                }
            } else {
                Err(BridgeError::IncoherentAction(format!(
                    "arguments non autorisés pour {scenario} : {args:?} \
                     (seul --target-blocks <N> est permis, 8..=64)"
                )))
            }
        }
        _ => Err(BridgeError::IncoherentAction(format!(
            "arguments non autorisés pour {scenario} : {args:?}"
        ))),
    }
}

/// Construit la ligne de commande réelle à partir d'une décision validée :
/// commande du scénario + répertoires de travail du pont + arguments du
/// planner (déjà validés). Référence : [`validate_extra_args`].
pub fn build_argv(
    binary: &std::path::Path,
    work_dir: &std::path::Path,
    bft_target_blocks: u64,
    spec: &ScenarioSpec,
    action: &Action,
) -> Result<Vec<String>, BridgeError> {
    if action.command != spec.command {
        return Err(BridgeError::IncoherentAction(format!(
            "commande '{}' hors périmètre du scénario '{}' (attendu : '{}')",
            action.command, spec.name, spec.command
        )));
    }
    validate_extra_args(spec.name, &action.args)?;
    let mut argv = vec![binary.display().to_string()];
    argv.push(spec.command.to_string());
    match spec.name {
        LOAD_RAMP | GATEWAY_OUTAGE_RESYNC => {
            argv.push("--data-dir".to_string());
            argv.push(
                work_dir
                    .join(format!("{}-data", spec.name))
                    .display()
                    .to_string(),
            );
            argv.push("--out".to_string());
            argv.push(
                work_dir
                    .join(format!("{}-metrics.json", spec.name))
                    .display()
                    .to_string(),
            );
        }
        BFT_NODE_FAILOVER => {
            argv.push("--data-dir".to_string());
            argv.push(work_dir.join("bft-run").display().to_string());
            argv.push("--nodes".to_string());
            argv.push("4".to_string());
            let target = action
                .args
                .iter()
                .position(|a| a == "--target-blocks")
                .and_then(|i| action.args.get(i + 1))
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(bft_target_blocks);
            argv.push("--target-blocks".to_string());
            argv.push(target.to_string());
            argv.push("--out".to_string());
            argv.push(
                work_dir
                    .join("bft-node-failover-metrics.json")
                    .display()
                    .to_string(),
            );
        }
        VALIDATOR_ROTATION => {
            argv.push("--out".to_string());
            argv.push(
                work_dir
                    .join("validator-rotation-metrics.json")
                    .display()
                    .to_string(),
            );
        }
        other => {
            return Err(BridgeError::IncoherentAction(format!(
                "scénario inconnu : {other}"
            )))
        }
    }
    Ok(argv)
}

/// Alias interne utilisé par [`execute`].
fn build_argv_inner(
    binary: &std::path::Path,
    work_dir: &std::path::Path,
    bft_target_blocks: u64,
    spec: &ScenarioSpec,
    action: &Action,
) -> Result<Vec<String>, BridgeError> {
    build_argv(binary, work_dir, bft_target_blocks, spec, action)
}
/// Résultat complet de l'exécution d'une étape (toutes les traces
/// nécessaires au rapport : argv, code retour, sorties, métriques, checks).
pub struct StepExecution {
    /// Ligne de commande exécutée (binaire compris), si elle a été
    /// construite (une décision incohérente n'est jamais exécutée).
    pub argv: Option<Vec<String>>,
    /// Code retour si le processus a tourné et terminé normalement.
    pub exit_code: Option<i32>,
    /// Sortie standard capturée.
    pub stdout: Option<String>,
    /// Sortie d'erreur capturée.
    pub stderr: Option<String>,
    /// Durée d'exécution (ms).
    pub duration_ms: u64,
    /// Métriques JSON décodées (si la sortie est un objet JSON valide).
    pub metrics: Option<serde_json::Value>,
    /// Source des métriques : `stdout` ou `out-file` (energy-bft imprime
    /// des lignes de progression avant le JSON sur stdout ; le repli sur le
    /// fichier `--out` est journalisé honnêtement).
    pub metrics_source: String,
    /// Vérifications appliquées.
    pub checks: Vec<CheckResult>,
    /// Erreur éventuelle (action incohérente, exit non nul, JSON invalide,
    /// timeout, check échoué). Jamais masquée.
    pub error: Option<BridgeError>,
}

/// Exécute une étape : valide la décision, exécute le vrai binaire, parse
/// les métriques, applique les checks. **Aucun panic** et aucun échec
/// masqué : tout problème revient dans `StepExecution.error`.
pub fn execute(
    runner: &MaillonCliRunner,
    work_dir: &std::path::Path,
    bft_target_blocks: u64,
    spec: &ScenarioSpec,
    action: &Action,
) -> StepExecution {
    let failed_no_command = |error: BridgeError| StepExecution {
        argv: None,
        exit_code: None,
        stdout: None,
        stderr: None,
        duration_ms: 0,
        metrics: None,
        metrics_source: "stdout".to_string(),
        checks: Vec::new(),
        error: Some(error),
    };
    if action.action != "run" {
        return failed_no_command(BridgeError::UnknownAction(format!(
            "action '{}' inattendue (attendu 'run')",
            action.action
        )));
    }
    if let Err(error) = validate_action(spec, action) {
        return failed_no_command(error);
    }
    let argv = match build_argv_inner(runner.binary(), work_dir, bft_target_blocks, spec, action) {
        Ok(argv) => argv,
        Err(error) => return failed_no_command(error),
    };
    let started = Instant::now();
    let duration = || started.elapsed().as_millis() as u64;
    match runner.run(&argv) {
        Err(error) => {
            let (stdout, stderr, exit_code) = match &error {
                BridgeError::NonZeroExit { stdout, stderr, exit_code, .. } => {
                    (Some(stdout.clone()), Some(stderr.clone()), Some(*exit_code))
                }
                BridgeError::Timeout { stdout, stderr, .. } => {
                    (Some(stdout.clone()), Some(stderr.clone()), None)
                }
                _ => (None, None, None),
            };
            StepExecution {
                argv: Some(argv),
                exit_code,
                stdout,
                stderr,
                duration_ms: duration(),
                metrics: None,
                metrics_source: "stdout".to_string(),
                checks: Vec::new(),
                error: Some(error),
            }
        }
        Ok(outcome) => {
            let argv_joined = argv.join(" ");
            // Source de métriques : stdout en priorité ; repli honnête sur le
            // fichier --out écrit par la CLI (energy-bft imprime des lignes
            // de progression avant le JSON sur stdout).
            let parse = |text: &str| -> Option<serde_json::Value> {
                serde_json::from_str::<serde_json::Value>(text.trim())
                    .ok()
                    .filter(|v| v.is_object())
            };
            let (metrics, metrics_source) = match parse(&outcome.stdout) {
                Some(metrics) => (Some(metrics), "stdout"),
                None => {
                    let out_path = argv
                        .iter()
                        .position(|a| a == "--out")
                        .and_then(|i| argv.get(i + 1))
                        .cloned();
                    match out_path
                        .and_then(|p| std::fs::read_to_string(p).ok())
                        .and_then(|text| parse(&text))
                    {
                        Some(metrics) => (Some(metrics), "out-file"),
                        None => (None, "stdout"),
                    }
                }
            };
            match metrics {
                None => StepExecution {
                    argv: Some(argv.clone()),
                    exit_code: outcome.exit_code,
                    stdout: Some(outcome.stdout.clone()),
                    stderr: Some(outcome.stderr.clone()),
                    duration_ms: duration(),
                    metrics: None,
                    metrics_source: metrics_source.to_string(),
                    checks: Vec::new(),
                    error: Some(BridgeError::InvalidMetrics {
                        argv: argv_joined,
                        detail: format!(
                            "stdout non JSON (source {metrics_source}) : {}",
                            outcome.stdout.chars().take(120).collect::<String>()
                        ),
                    }),
                },
                Some(metrics) => {
                    let checks = checks_for(spec.name, &metrics);
                    let error = checks
                        .iter()
                        .find(|c| !c.passed)
                        .map(|c| BridgeError::InvalidMetrics {
                            argv: argv_joined,
                            detail: format!("check '{}' échoué : {}", c.name, c.detail),
                        });
                    StepExecution {
                        argv: Some(argv),
                        exit_code: outcome.exit_code,
                        stdout: Some(outcome.stdout),
                        stderr: Some(outcome.stderr),
                        duration_ms: duration(),
                        metrics: Some(metrics),
                        metrics_source: metrics_source.to_string(),
                        checks,
                        error,
                    }
                }
            }
        }
    }
}

/// Validation d'une décision du planner **avant** exécution : action `run`
/// ou `finish`, commande dans le périmètre du scénario, arguments autorisés.
pub fn validate_action(
    spec: &ScenarioSpec,
    action: &Action,
) -> Result<(), BridgeError> {
    match action.action.as_str() {
        "run" => {
            if action.command != spec.command {
                Err(BridgeError::IncoherentAction(format!(
                    "commande '{}' hors périmètre du scénario '{}' (attendu : '{}')",
                    action.command, spec.name, spec.command
                )))
            } else {
                validate_extra_args(spec.name, &action.args)
            }
        }
        "finish" => Ok(()),
        other => Err(BridgeError::UnknownAction(other.to_string())),
    }
}
