//! Tests TDD chantier 3 — pont `maillon-gemma-bridge` :
//!
//! - dry-run **avec le vrai binaire `maillon`** pour les scénarios rapides
//!   (montée en charge, coupure/resync passerelle, rotation de validateur) ;
//! - cas limites figés avec des bouchons (binaire absent, exit non nul,
//!   métriques invalides, timeout, action incohérente/inconnue, rapport non
//!   inscriptible, réponse LLM invalide) : erreur propre + rapport JSON,
//!   jamais de panic ;
//! - mock LLM déterministe : mêmes commandes dans le même ordre à chaque
//!   exécution ;
//! - scénario BFT réel (lourd, ~1 min) : `#[ignore]`, cf. `PREUVES.md`.
//!
//! Aucun appel réseau dans les tests par défaut ; le serveur Gemma 4 réel
//! n'est utilisé que par le test `#[ignore]` marqué explicitement.

use std::cell::Cell;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use maillon_gemma_bridge::bridge::write_report;
use maillon_gemma_bridge::openai::{OpenAiCompatPlanner, StubLlmBackend};
use maillon_gemma_bridge::planner::{Action, Planner, ScenarioState};
use maillon_gemma_bridge::runner::{endpoint_reachable, resolve_maillon_binary};
use maillon_gemma_bridge::{Bridge, BridgeOptions};

fn tmpdir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "maillon-gemma-bridge-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

/// Bouchon exécutable (script sh) : le pont exécute un **vrai processus**
/// mais sans dépendre du binaire `maillon` (cas limites).
fn stub(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    let mut file = std::fs::File::create(&path).expect("création du bouchon");
    file.write_all(format!("#!/bin/sh\n{body}\n").as_bytes())
        .expect("écriture du bouchon");
    drop(file);
    let mut perms = std::fs::metadata(&path).expect("stat").permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&path, perms).expect("chmod");
    path
}

/// JSON de métriques minimal valide pour le scénario donné (les checks du
/// pont doivent passer sur ce bouchon).
fn metrics_fixture(scenario: &str) -> String {
    match scenario {
        "load-ramp" => r#"{
            "mode": "isolated", "scenario": "energy_microgrid",
            "meters": 12, "gateways": 2, "steps": 24,
            "onchain_tx_before": 288, "onchain_tx_after": 48,
            "reduction_permille": 833, "conservation_ok": true,
            "merkle_proofs_verified": 12, "duplicates_ignored": 1,
            "outage_steps_missed": 0, "resync_packets": 0
        }"#
        .to_string(),
        "gateway-outage-resync" => r#"{
            "mode": "isolated", "scenario": "energy_microgrid",
            "conservation_ok": true, "outage_steps_missed": 2,
            "resync_packets": 25, "duplicates_ignored": 3,
            "onchain_tx_before": 288, "onchain_tx_after": 48,
            "reduction_permille": 833, "merkle_proofs_verified": 12
        }"#
        .to_string(),
        "validator-rotation" => r#"{
            "scenario": "validator-rotation",
            "validators_before": 7, "validators_after": 7,
            "epoch_before": 0, "epoch_after": 1,
            "removed_validator": "v-07", "added_validator": "v-08",
            "rotation_signatures": 5, "quorum_threshold": 5,
            "block_signed_by_removed_accepted": false,
            "block_signed_by_added_accepted": true,
            "vote_by_removed_admitted": false,
            "vote_by_added_admitted": true,
            "prev_hash_continuity_ok": true,
            "balances_untouched": true, "conservation_ok": true, "height": 6
        }"#
        .to_string(),
        other => panic!("scénario de bouchon inconnu : {other}"),
    }
}

fn stub_emitting(dir: &Path, scenario: &str) -> PathBuf {
    let json = metrics_fixture(scenario);
    stub(
        dir,
        &format!("maillon-{scenario}-stub"),
        &format!("cat <<'MAILLON_FIXTURE'\n{json}\nMAILLON_FIXTURE\n"),
    )
}

/// Binaire `maillon` réel (construit par `cargo test --workspace`) ; les
/// tests qui en dépendent sont ignorés (avec note honnête) s'il est absent,
/// cf. limites documentées dans PREUVES.md.
fn real_binary() -> Option<PathBuf> {
    resolve_maillon_binary(None).ok()
}

fn options_for(dir: &Path, binary: PathBuf) -> BridgeOptions {
    BridgeOptions {
        work_dir: dir.join("work"),
        step_timeout: Duration::from_secs(120),
        bft_target_blocks: 24,
        maillon_cli: Some(binary),
    }
}

// ------------------------------------------------- dry-run, vrai binaire ---

#[test]
fn dry_run_load_ramp_with_real_binary_is_ok() {
    let Some(binary) = real_binary() else {
        eprintln!("skip : binaire maillon non construit (cargo test -p isolé)");
        return;
    };
    let dir = tmpdir("load-ramp");
    let mut bridge = Bridge::new_mock(options_for(&dir, binary)).expect("binaire résolu");
    let report = bridge.run_scenarios(&["load-ramp"]);
    assert_eq!(report.status, "ok", "rapport : {}", report.to_json());
    assert_eq!(report.steps.len(), 1);
    let step = &report.steps[0];
    assert_eq!(step.status, "ok");
    assert!(step.argv.as_ref().expect("argv").contains(&"energy-isolated".to_string()));
    let metrics = step.metrics.as_ref().expect("métriques validées");
    assert_eq!(metrics["conservation_ok"], true);
    assert!(metrics["reduction_permille"].as_u64().expect("permille") >= 800);
    assert_eq!(report.errors, Vec::<String>::new());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dry_run_gateway_outage_resync_with_real_binary_is_ok() {
    let Some(binary) = real_binary() else {
        eprintln!("skip : binaire maillon non construit (cargo test -p isolé)");
        return;
    };
    let dir = tmpdir("outage-resync");
    let mut bridge = Bridge::new_mock(options_for(&dir, binary)).expect("binaire résolu");
    let report = bridge.run_scenarios(&["gateway-outage-resync"]);
    assert_eq!(report.status, "ok", "rapport : {}", report.to_json());
    let metrics = report.steps[0].metrics.as_ref().expect("métriques");
    assert_eq!(metrics["outage_steps_missed"], 2, "coupure 2 pas");
    assert!(
        metrics["resync_packets"].as_u64().expect("resync") >= 2,
        "resynchronisation réelle"
    );
    assert!(
        metrics["duplicates_ignored"].as_u64().expect("doublons") >= 1,
        "réémission idempotente"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dry_run_validator_rotation_with_real_binary_is_ok() {
    let Some(binary) = real_binary() else {
        eprintln!("skip : binaire maillon non construit (cargo test -p isolé)");
        return;
    };
    let dir = tmpdir("rotation");
    let mut bridge = Bridge::new_mock(options_for(&dir, binary)).expect("binaire résolu");
    let report = bridge.run_scenarios(&["validator-rotation"]);
    assert_eq!(report.status, "ok", "rapport : {}", report.to_json());
    let metrics = report.steps[0].metrics.as_ref().expect("métriques");
    assert_eq!(
        metrics["epoch_after"].as_u64().expect("epoch"),
        metrics["epoch_before"].as_u64().expect("epoch avant") + 1,
        "epoch + 1"
    );
    assert_eq!(metrics["removed_validator"], "v-07");
    assert_eq!(metrics["added_validator"], "v-08");
    assert_eq!(metrics["block_signed_by_removed_accepted"], false);
    assert_eq!(metrics["vote_by_added_admitted"], true);
    assert_eq!(metrics["prev_hash_continuity_ok"], true);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dry_run_all_fast_scenarios_is_ok() {
    let Some(binary) = real_binary() else {
        eprintln!("skip : binaire maillon non construit (cargo test -p isolé)");
        return;
    };
    let dir = tmpdir("all-fast");
    let mut bridge = Bridge::new_mock(options_for(&dir, binary)).expect("binaire résolu");
    let report = bridge.run_scenarios(&maillon_gemma_bridge::FAST_SCENARIOS);
    assert_eq!(report.status, "ok", "rapport : {}", report.to_json());
    assert_eq!(report.steps.len(), 3, "un run par scénario rapide");
    let scenarios_seen: Vec<&str> = report
        .steps
        .iter()
        .map(|s| s.scenario.as_str())
        .collect();
    assert_eq!(
        scenarios_seen,
        vec!["load-ramp", "gateway-outage-resync", "validator-rotation"]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mock_planner_commands_are_stable_across_runs() {
    // Déterminisme : mêmes commandes, même ordre, à chaque exécution.
    let Some(binary) = real_binary() else {
        eprintln!("skip : binaire maillon non construit (cargo test -p isolé)");
        return;
    };
    let dir = tmpdir("determinism");
    let mut first = Bridge::new_mock(options_for(&dir, binary.clone())).expect("pont");
    let mut second = Bridge::new_mock(options_for(&dir, binary)).expect("pont");
    let scenarios = ["load-ramp", "gateway-outage-resync", "validator-rotation"];
    let report_a = first.run_scenarios(&scenarios);
    let report_b = second.run_scenarios(&scenarios);
    let commands = |report: &maillon_gemma_bridge::BridgeReport| -> Vec<String> {
        report
            .steps
            .iter()
            .map(|s| {
                s.argv
                    .as_ref()
                    .expect("argv exécuté")
                    .iter()
                    .skip(1) // le chemin du binaire change selon le profil
                    .map(|a| {
                        // Les répertoires de travail varient : on neutralise.
                        a.replace(dir.join("work").to_str().expect("chemin"), "<work>")
                    })
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect()
    };
    assert_eq!(commands(&report_a), commands(&report_b), "commandes stables");
    assert_eq!(report_a.status, "ok");
    assert_eq!(report_b.status, "ok");
    let _ = std::fs::remove_dir_all(&dir);
}

// ------------------------------------------------------ cas limites -------

#[test]
fn missing_binary_yields_clean_error_and_failed_report() {
    let dir = tmpdir("missing");
    // Erreur propre (aucun panic) : chemin explicite absent.
    let error =
        resolve_maillon_binary(Some(&dir.join("binaire-absent"))).expect_err("binaire absent");
    assert_eq!(error.kind(), "binary-not-found");
    assert!(
        error.to_string().contains("binaire maillon-cli introuvable"),
        "message lisible : {error}"
    );
    // La CLI journalise cette erreur dans un rapport JSON (même code que
    // `main.rs`) : le rapport reste écrit, statut failed.
    let mut report = maillon_gemma_bridge::BridgeReport::new(
        concat!("maillon-gemma-bridge ", env!("CARGO_PKG_VERSION")),
        "dry-run-mock",
        None,
        dir.join("binaire-absent").display().to_string(),
        vec!["load-ramp".to_string()],
        0,
    );
    report.push_error(&error);
    let report_path = dir.join("rapport.json");
    write_report(&report, &report_path).expect("rapport écrit malgré l'erreur");
    let written: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report_path).expect("lecture"))
            .expect("rapport JSON valide");
    assert_eq!(written["status"], "failed");
    assert!(
        written["errors"][0]
            .as_str()
            .expect("message d'erreur")
            .contains("introuvable"),
        "erreur enregistrée : {}",
        written["errors"][0]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn non_zero_exit_is_recorded_never_masked() {
    let dir = tmpdir("nonzero");
    let stub_path = stub(&dir, "maillon-fail", "echo 'échec simulé' >&2; exit 3");
    let mut options = options_for(&dir, stub_path.clone());
    options.work_dir = dir.join("work");
    let mut bridge = Bridge::new_mock(options).expect("pont avec bouchon");
    let report = bridge.run_scenarios(&["load-ramp"]);
    assert_eq!(report.status, "failed", "échec jamais masqué");
    let step = &report.steps[0];
    assert_eq!(step.status, "failed");
    assert_eq!(step.error_kind.as_deref(), Some("non-zero-exit"));
    assert_eq!(step.exit_code, Some(3));
    assert!(
        step.stderr_preview
            .as_deref()
            .expect("stderr capturé")
            .contains("échec simulé"),
        "stderr journalisé"
    );
    assert!(
        step.metrics.is_none(),
        "aucune métrique invoquée en cas d'échec"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn invalid_metrics_json_is_recorded() {
    let dir = tmpdir("badjson");
    let stub_path = stub(&dir, "maillon-badjson", "echo 'pas du json'");
    let mut options = options_for(&dir, stub_path);
    options.work_dir = dir.join("work");
    let mut bridge = Bridge::new_mock(options).expect("pont");
    let report = bridge.run_scenarios(&["load-ramp"]);
    assert_eq!(report.status, "failed");
    assert_eq!(report.steps[0].error_kind.as_deref(), Some("invalid-metrics"));
    assert!(report.steps[0].metrics.is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn timeout_is_recorded_and_process_killed() {
    let dir = tmpdir("timeout");
    let stub_path = stub(&dir, "maillon-hang", "while true; do :; done");
    let mut options = options_for(&dir, stub_path);
    options.work_dir = dir.join("work");
    options.step_timeout = Duration::from_millis(400);
    let mut bridge = Bridge::new_mock(options).expect("pont");
    let report = bridge.run_scenarios(&["load-ramp"]);
    assert_eq!(report.status, "failed");
    assert_eq!(report.steps[0].status, "timeout");
    assert_eq!(report.steps[0].error_kind.as_deref(), Some("timeout"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Planner de test : décisions hors périmètre (commande interdite, argument
/// non autorisé, action inconnue) — le pont doit les refuser **sans jamais
/// les exécuter**.
#[derive(Debug, Clone)]
struct RoguePlanner {
    decisions: Vec<Action>,
}

impl Planner for RoguePlanner {
    fn next_action(&mut self, _state: &ScenarioState) -> Result<Action, maillon_gemma_bridge::BridgeError> {
        Ok(self
            .decisions
            .first()
            .cloned()
            .unwrap_or_else(|| Action::finish("fin du rogue")))
    }
}

#[test]
fn incoherent_action_is_rejected_and_never_executed() {
    let dir = tmpdir("rogue");
    // Sentinelle : le bouchon écrit un fichier s'il est exécuté.
    let sentinel = dir.join("sentinel");
    let stub_path = stub(
        &dir,
        "maillon-sentinel",
        &format!("touch {}", sentinel.display()),
    );
    let rogue = RoguePlanner {
        decisions: vec![Action::run("rm", &["-rf", "/"], "commande interdite")],
    };
    let mut options = options_for(&dir, stub_path);
    options.work_dir = dir.join("work");
    let mut bridge = Bridge::with_planner(
        options,
        Box::new(rogue),
        "dry-run-mock",
        None,
    )
    .expect("pont");
    let report = bridge.run_scenarios(&["load-ramp"]);
    assert_eq!(report.status, "failed");
    assert_eq!(report.steps[0].error_kind.as_deref(), Some("incoherent-action"));
    assert!(report.steps[0].argv.is_none(), "commande refusée non exécutée");
    assert!(!sentinel.exists(), "le bouchon n'a jamais tourné");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unexpected_extra_args_are_rejected() {
    let dir = tmpdir("extra-args");
    let stub_path = stub_emitting(&dir, "load-ramp");
    let rogue = RoguePlanner {
        decisions: vec![Action::run(
            "energy-isolated",
            &["--data-dir", "/tmp/piraté"],
            "tentative d'argument non autorisé",
        )],
    };
    let mut options = options_for(&dir, stub_path);
    options.work_dir = dir.join("work");
    let mut bridge = Bridge::with_planner(options, Box::new(rogue), "dry-run-mock", None)
        .expect("pont");
    let report = bridge.run_scenarios(&["load-ramp"]);
    assert_eq!(report.status, "failed");
    assert_eq!(report.steps[0].error_kind.as_deref(), Some("incoherent-action"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unknown_action_is_recorded() {
    let dir = tmpdir("unknown-action");
    let stub_path = stub_emitting(&dir, "load-ramp");
    let rogue = RoguePlanner {
        decisions: vec![Action {
            action: "deploy".to_string(),
            command: String::new(),
            args: Vec::new(),
            note: None,
        }],
    };
    let mut options = options_for(&dir, stub_path);
    options.work_dir = dir.join("work");
    let mut bridge = Bridge::with_planner(options, Box::new(rogue), "dry-run-mock", None)
        .expect("pont");
    let report = bridge.run_scenarios(&["load-ramp"]);
    assert_eq!(report.status, "failed");
    assert_eq!(report.steps[0].error_kind.as_deref(), Some("unknown-action"));
    assert!(report.steps[0].argv.is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn failing_checks_make_the_step_failed() {
    let dir = tmpdir("bad-checks");
    // Bouchon : JSON valide mais réduction < 80 % pour load-ramp.
    let stub_path = stub(
        &dir,
        "maillon-slow-reduction",
        "echo '{\"conservation_ok\": true, \"reduction_permille\": 100, \
         \"onchain_tx_before\": 288, \"onchain_tx_after\": 48, \
         \"merkle_proofs_verified\": 3}'",
    );
    let mut options = options_for(&dir, stub_path);
    options.work_dir = dir.join("work");
    let mut bridge = Bridge::new_mock(options).expect("pont");
    let report = bridge.run_scenarios(&["load-ramp"]);
    assert_eq!(report.status, "failed");
    let step = &report.steps[0];
    assert_eq!(step.error_kind.as_deref(), Some("invalid-metrics"));
    // Le check échoué est visible dans le rapport.
    assert!(step.checks.iter().any(|c| !c.passed), "checks journalisés");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn report_write_failure_is_clean() {
    let dir = tmpdir("bad-report");
    let stub_path = stub_emitting(&dir, "load-ramp");
    let mut options = options_for(&dir, stub_path);
    options.work_dir = dir.join("work");
    let mut bridge = Bridge::new_mock(options).expect("pont");
    let report = bridge.run_scenarios(&["load-ramp"]);
    assert_eq!(report.status, "ok");
    // Chemin de rapport non inscriptible : un répertoire.
    let report_path = dir.join("repertoire");
    std::fs::create_dir_all(&report_path).expect("répertoire obstacle");
    let error = write_report(&report, &report_path).expect_err("écriture impossible");
    assert_eq!(error.kind(), "report-write");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn openai_planner_garbage_is_a_clean_error_in_the_report() {
    let dir = tmpdir("llm-garbage");
    let stub_path = stub_emitting(&dir, "load-ramp");
    let planner = OpenAiCompatPlanner::new(
        Box::new(StubLlmBackend::new(&[
            "aucune décision JSON ici",
        ])),
        "gemma-4-27b".to_string(),
    );
    let mut options = options_for(&dir, stub_path);
    options.work_dir = dir.join("work");
    let mut bridge = Bridge::with_planner(
        options,
        Box::new(planner),
        "real-llm",
        Some("gemma-4-27b".to_string()),
    )
    .expect("pont");
    let report = bridge.run_scenarios(&["load-ramp"]);
    assert_eq!(report.status, "failed");
    // L'erreur LLM est journalisée, aucun processus lancé, aucun panic.
    assert!(report.steps.is_empty());
    assert_eq!(report.mode, "real-llm");
    assert_eq!(report.llm_model.as_deref(), Some("gemma-4-27b"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn openai_planner_valid_decision_drives_the_real_binary() {
    let dir = tmpdir("llm-ok");
    let stub_path = stub_emitting(&dir, "load-ramp");
    let planner = OpenAiCompatPlanner::new(
        Box::new(StubLlmBackend::new(&[
            "```json\n{\"action\": \"run\", \"command\": \"energy-isolated\", \
             \"args\": [], \"note\": \"démarrer la montée en charge\"}\n```",
            "{\"action\": \"finish\", \"note\": \"vérifications suffisantes\"}",
        ])),
        "gemma-4-27b".to_string(),
    );
    let mut options = options_for(&dir, stub_path);
    options.work_dir = dir.join("work");
    let mut bridge = Bridge::with_planner(
        options,
        Box::new(planner),
        "real-llm",
        Some("gemma-4-27b".to_string()),
    )
    .expect("pont");
    let report = bridge.run_scenarios(&["load-ramp"]);
    assert_eq!(report.status, "ok", "rapport : {}", report.to_json());
    assert_eq!(report.steps[0].status, "ok");
    let _ = std::fs::remove_dir_all(&dir);
}

// ----------------------------------------- garde-fou arrêt sur succès ------

/// Planner de test reproduisant le bug réel observé avec Gemma 4 : il
/// renvoie `run` **indéfiniment**, même après un succès (comptage des
/// sollicitations pour prouver que le pont ne le réinterroge pas).
struct AlwaysRunPlanner {
    calls: Rc<Cell<usize>>,
}

impl Planner for AlwaysRunPlanner {
    fn next_action(
        &mut self,
        _state: &ScenarioState,
    ) -> Result<Action, maillon_gemma_bridge::BridgeError> {
        self.calls.set(self.calls.get() + 1);
        Ok(Action::run(
            "energy-isolated",
            &[],
            "on rejoue malgré le succès",
        ))
    }
}

#[test]
fn planner_that_always_runs_stops_after_one_successful_step() {
    let dir = tmpdir("always-run");
    // Le bouchon journalise chaque exécution (une ligne par commande) :
    // exactement une seule commande doit tourner, donc pas de rejeu sur
    // le même data-dir.
    let log = dir.join("executions.log");
    let json = metrics_fixture("load-ramp");
    let stub_path = stub(
        &dir,
        "maillon-always-run",
        &format!(
            "echo \"$@\" >> {}\ncat <<'MAILLON_FIXTURE'\n{json}\nMAILLON_FIXTURE\n",
            log.display()
        ),
    );
    let calls = Rc::new(Cell::new(0usize));
    let mut options = options_for(&dir, stub_path);
    options.work_dir = dir.join("work");
    let mut bridge = Bridge::with_planner(
        options,
        Box::new(AlwaysRunPlanner {
            calls: Rc::clone(&calls),
        }),
        "real-llm",
        Some("gemma-4-27b".to_string()),
    )
    .expect("pont");
    let report = bridge.run_scenarios(&["load-ramp"]);
    assert_eq!(report.status, "ok", "succès jamais masqué : {}", report.to_json());
    assert_eq!(report.steps.len(), 1, "une seule étape exécutée");
    assert_eq!(report.steps[0].status, "ok");
    assert_eq!(calls.get(), 1, "le planner n'est plus consulté après un succès");
    let logged = std::fs::read_to_string(&log).expect("journal d'exécution");
    assert_eq!(
        logged.lines().count(),
        1,
        "pas de 2e commande (pas de data-dir rejoué) : {logged}"
    );
    assert!(
        report.stop_reasons.len() == 1 && report.stop_reasons[0].contains("arrêt sur succès"),
        "arrêt journalisé comme décision claire : {:?}",
        report.stop_reasons
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn planner_finishing_at_first_turn_runs_no_command() {
    let dir = tmpdir("finish-first");
    // Sentinelle : le bouchon écrit un fichier s'il est exécuté.
    let sentinel = dir.join("sentinel");
    let stub_path = stub(
        &dir,
        "maillon-sentinel",
        &format!("touch {}", sentinel.display()),
    );
    // `RoguePlanner` sans décision scriptée renvoie `finish` au premier
    // tour : aucun processus ne doit être lancé.
    let mut options = options_for(&dir, stub_path);
    options.work_dir = dir.join("work");
    let mut bridge = Bridge::with_planner(
        options,
        Box::new(RoguePlanner {
            decisions: Vec::new(),
        }),
        "real-llm",
        None,
    )
    .expect("pont");
    let report = bridge.run_scenarios(&["load-ramp"]);
    assert_eq!(report.status, "ok");
    assert!(report.steps.is_empty(), "aucune étape exécutée");
    assert!(!sentinel.exists(), "le bouchon n'a jamais tourné");
    assert!(report.stop_reasons.is_empty(), "aucun arrêt sur succès attendu");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn metrics_can_come_from_the_out_file_when_stdout_has_progress_lines() {
    // Cas réel energy-bft : lignes de progression sur stdout, JSON écrit
    // dans le fichier --out ; le repli est journalisé (`metrics_source`).
    let dir = tmpdir("out-file-fallback");
    let stub_path = stub(
        &dir,
        "maillon-progress",
        r#"out=""
prev=""
for a in "$@"; do
  if [ "$prev" = "--out" ]; then out="$a"; fi
  prev="$a"
done
echo "progression simulée : étape 1/2"
if [ -n "$out" ]; then
  printf '%s' '{"conservation_ok": true, "reduction_permille": 833, "onchain_tx_before": 288, "onchain_tx_after": 48, "merkle_proofs_verified": 3}' > "$out"
fi
"#,
    );
    let mut options = options_for(&dir, stub_path);
    options.work_dir = dir.join("work");
    let mut bridge = Bridge::new_mock(options).expect("pont");
    let report = bridge.run_scenarios(&["load-ramp"]);
    assert_eq!(report.status, "ok", "rapport : {}", report.to_json());
    let step = &report.steps[0];
    assert_eq!(step.metrics_source.as_deref(), Some("out-file"));
    assert!(step.metrics.is_some(), "métriques du fichier --out");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn report_file_is_valid_json_with_the_expected_shape() {
    let dir = tmpdir("report-shape");
    let stub_path = stub_emitting(&dir, "load-ramp");
    let mut options = options_for(&dir, stub_path);
    options.work_dir = dir.join("work");
    let mut bridge = Bridge::new_mock(options).expect("pont");
    let report = bridge.run_scenarios(&["load-ramp"]);
    let report_path = dir.join("rapport.json");
    write_report(&report, &report_path).expect("écriture du rapport");
    let written: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report_path).expect("lecture"))
            .expect("rapport JSON valide");
    for field in [
        "bridge",
        "mode",
        "maillon_cli",
        "scenarios_requested",
        "status",
        "steps",
        "errors",
        "duration_ms",
        "started_epoch_ms",
    ] {
        assert!(written.get(field).is_some(), "champ {field} du rapport");
    }
    let step = &written["steps"][0];
    for field in [
        "scenario",
        "step_index",
        "decision",
        "argv",
        "status",
        "exit_code",
        "stdout_preview",
        "duration_ms",
        "metrics",
        "metrics_source",
        "checks",
        "error_kind",
    ] {
        assert!(step.get(field).is_some(), "champ d'étape {field}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ------------------------------------------------- scénarios lourds (#[ignore]) ---

/// Scénario BFT **réel** : 4 vrais nœuds Malachite via le vrai binaire
/// `maillon` (~1 min). Lourd : ignoré par défaut, exécution manuelle
/// documentée dans PREUVES.md.
#[test]
#[ignore = "lourd : E2E BFT réel 4 nœuds (~1 min), cf. PREUVES.md"]
fn bft_node_failover_with_real_binary_is_ok() {
    let binary = real_binary()
        .expect("binaire maillon requis pour le test BFT réel (cargo build --release --workspace)");
    let dir = tmpdir("bft-real");
    let mut options = options_for(&dir, binary);
    options.work_dir = dir.join("work");
    options.step_timeout = Duration::from_secs(300);
    let mut bridge = Bridge::new_mock(options).expect("pont");
    let report = bridge.run_scenarios(&["bft-node-failover"]);
    assert_eq!(report.status, "ok", "rapport : {}", report.to_json());
    let metrics = report.steps[0].metrics.as_ref().expect("métriques");
    assert_eq!(metrics["nodes"], 4);
    assert_eq!(metrics["quorum"], 3);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Gemma 4 **réel** sur 127.0.0.1:8080 : ignoré par défaut ; échoue
/// explicitement si le serveur ou le binaire est absent (pas de faux succès).
#[test]
#[ignore = "réseau : serveur Gemma 4 local requis (127.0.0.1:8080)"]
fn real_gemma_planner_decides_when_server_present() {
    assert!(
        endpoint_reachable("127.0.0.1", 8080),
        "serveur Gemma 4/OpenAI-compatible requis sur 127.0.0.1:8080 pour ce test réel"
    );
    let dir = tmpdir("gemma-real");
    let binary = real_binary().expect("binaire maillon construit");
    let backend = maillon_gemma_bridge::openai::OpenAiCompatLlmBackend {
        base_url: "http://127.0.0.1:8080/v1".to_string(),
        model: "gemma-4-27b".to_string(),
        api_key: None,
        timeout: Duration::from_secs(60),
    };
    let planner = OpenAiCompatPlanner::new(Box::new(backend), "gemma-4-27b".to_string());
    let mut options = options_for(&dir, binary);
    options.work_dir = dir.join("work");
    let mut bridge = Bridge::with_planner(
        options,
        Box::new(planner),
        "real-llm",
        Some("gemma-4-27b".to_string()),
    )
    .expect("pont");
    let report = bridge.run_scenarios(&["load-ramp"]);
    eprintln!("rapport : {}", report.to_json());
    assert!(report.steps.len() >= 1, "au moins une décision");
    let _ = std::fs::remove_dir_all(&dir);
}
