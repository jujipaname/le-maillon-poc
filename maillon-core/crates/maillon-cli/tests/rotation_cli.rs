//! Tests TDD chantier 3 — sous-commande `validator-rotation` : rotation
//! réelle `V7 → V8` par epoch exécutée via le binaire `maillon`, JSON
//! métriques vérifié par le pont `maillon-gemma-bridge`.

use std::process::Command;

fn tmpdir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("maillon-rotation-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn run_rotation(extra_out: Option<&std::path::Path>) -> serde_json::Value {
    let mut command = Command::new(env!("CARGO_BIN_EXE_maillon"));
    command.arg("validator-rotation");
    if let Some(out) = extra_out {
        command.arg("--out").arg(out);
    }
    let output = command.output().expect("binaire exécuté");
    assert!(
        output.status.success(),
        "sortie : {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(&stdout).expect("JSON métriques valide sur stdout")
}

#[test]
fn validator_rotation_outputs_the_expected_metrics() {
    let metrics = run_rotation(None);

    // Champs obligatoires du pont.
    for field in [
        "scenario",
        "validators_before",
        "validators_after",
        "epoch_before",
        "epoch_after",
        "removed_validator",
        "added_validator",
        "rotation_signatures",
        "quorum_threshold",
        "blocks_chained",
        "block_signed_by_removed_accepted",
        "block_signed_by_added_accepted",
        "vote_by_removed_admitted",
        "vote_by_added_admitted",
        "prev_hash_continuity_ok",
        "balances_untouched",
        "conservation_ok",
        "height",
        "state_root_before",
        "state_root_after",
    ] {
        assert!(
            metrics.get(field).is_some(),
            "champ {field} absent : {metrics}"
        );
    }

    assert_eq!(metrics["scenario"], "validator-rotation");
    assert_eq!(metrics["validators_before"], 7);
    assert_eq!(metrics["validators_after"], 7);
    assert_eq!(metrics["epoch_before"], 0);
    assert_eq!(metrics["epoch_after"], 1, "epoch + 1");
    assert_eq!(metrics["removed_validator"], "v-07");
    assert_eq!(metrics["added_validator"], "v-08");
    assert_eq!(metrics["rotation_signatures"], 5, "seuil floor(2·7/3)+1");
    assert_eq!(metrics["quorum_threshold"], 5);
    assert_eq!(metrics["blocks_chained"], 6);
    assert_eq!(metrics["blocks_before_rotation"], 3);
    assert_eq!(metrics["blocks_after_rotation"], 2);
    assert_eq!(
        metrics["block_signed_by_removed_accepted"], false,
        "bloc signé par V_old rejeté après la rotation"
    );
    assert_eq!(
        metrics["block_signed_by_added_accepted"], true,
        "bloc signé par V_new accepté"
    );
    assert_eq!(
        metrics["vote_by_removed_admitted"], false,
        "vote de V_old rejeté à la nouvelle epoch"
    );
    assert_eq!(metrics["vote_by_removed_rejection"], "unknown-validator");
    assert_eq!(
        metrics["vote_by_added_admitted"], true,
        "vote de V_new admis"
    );
    assert_eq!(metrics["stale_vote_rejected"], true, "vote tardif rejeté");
    assert_eq!(metrics["prev_hash_continuity_ok"], true);
    assert_eq!(metrics["balances_untouched"], true, "aucun solde touché");
    assert_eq!(metrics["conservation_ok"], true);
    assert_eq!(metrics["height"], 6);
    assert!(
        metrics["state_root_before"].as_str().expect("hex").len() == 64,
        "state_root_before en hexadécimal 32 octets"
    );
    assert!(
        metrics["state_root_after"].as_str().expect("hex").len() == 64,
        "state_root_after en hexadécimal 32 octets"
    );
}

#[test]
fn validator_rotation_is_deterministic_across_runs() {
    let first = run_rotation(None);
    let second = run_rotation(None);
    let mut a = first.clone();
    let mut b = second.clone();
    a["duration_ms"] = serde_json::json!(0);
    b["duration_ms"] = serde_json::json!(0);
    assert_eq!(a, b, "scénario déterministe (hors durée)");
    assert_ne!(first["duration_ms"], serde_json::json!(null));
}

#[test]
fn validator_rotation_writes_the_same_json_to_out() {
    let dir = tmpdir("out");
    let out_path = dir.join("rotation.json");
    let metrics = run_rotation(Some(&out_path));
    let written = std::fs::read_to_string(&out_path).expect("fichier métriques");
    let parsed: serde_json::Value = serde_json::from_str(&written).expect("JSON sur disque");
    assert_eq!(parsed, metrics, "le fichier --out contient les mêmes métriques");
    let _ = std::fs::remove_dir_all(&dir);
}
