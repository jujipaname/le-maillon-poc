//! Tests TDD maillon-cli — commandes `energy-isolated` (métriques JSON
//! synthétiques, `--out`) et `verify-state`, exécutées réellement.

use std::process::Command;

fn tmpdir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("maillon-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

#[test]
fn energy_isolated_outputs_validated_json_metrics() {
    let dir = tmpdir("run");
    let out_path = dir.join("metrics.json");
    let data_dir = dir.join("data");

    let output = Command::new(env!("CARGO_BIN_EXE_maillon"))
        .arg("energy-isolated")
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--out")
        .arg(&out_path)
        .output()
        .expect("binaire exécuté");
    assert!(
        output.status.success(),
        "sortie : {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let metrics: serde_json::Value =
        serde_json::from_str(&stdout).expect("JSON synthétique valide sur stdout");

    // Champs obligatoires du brief.
    for field in [
        "mode",
        "scenario",
        "meters",
        "gateways",
        "steps",
        "onchain_tx_before",
        "onchain_tx_after",
        "reduction_permille",
        "wh_in_total",
        "wh_out_total",
        "stored_wh",
        "conservation_ok",
        "duration_ms",
        "avg_batch_bytes",
        "avg_block_bytes",
        "duplicates_ignored",
        "merkle_proofs_verified",
    ] {
        assert!(
            metrics.get(field).is_some(),
            "champ {field} absent : {stdout}"
        );
    }
    assert_eq!(metrics["mode"], "isolated");
    assert_eq!(metrics["meters"], 12);
    assert_eq!(metrics["gateways"], 2);
    assert_eq!(metrics["steps"], 24);
    assert_eq!(metrics["onchain_tx_before"], 288);
    assert_eq!(metrics["onchain_tx_after"], 48);
    assert_eq!(metrics["reduction_permille"], 833);
    assert_eq!(metrics["conservation_ok"], true);
    assert!(metrics["duplicates_ignored"].as_u64().expect("u64") > 0);
    assert!(metrics["merkle_proofs_verified"].as_u64().expect("u64") > 0);

    // --out a écrit le même JSON.
    let written = std::fs::read_to_string(&out_path).expect("fichier métriques");
    let parsed: serde_json::Value = serde_json::from_str(&written).expect("JSON sur disque");
    assert_eq!(parsed, metrics, "le fichier --out contient les mêmes métriques");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn verify_state_outputs_json_report() {
    let dir = tmpdir("verify");
    let data_dir = dir.join("data");
    let out_path = dir.join("verify.json");

    // Exécution réelle d'abord.
    let run = Command::new(env!("CARGO_BIN_EXE_maillon"))
        .arg("energy-isolated")
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--out")
        .arg(&out_path)
        .output()
        .expect("binaire exécuté");
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));

    let output = Command::new(env!("CARGO_BIN_EXE_maillon"))
        .arg("verify-state")
        .arg("--data-dir")
        .arg(&data_dir)
        .output()
        .expect("binaire exécuté");
    assert!(
        output.status.success(),
        "sortie : {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&output.stdout)).expect("JSON valide");
    assert_eq!(report["height"], 48, "48 blocs");
    assert_eq!(report["records"], 48);
    assert_eq!(report["conservation_ok"], true);
    assert!(
        report["state_root"].as_str().expect("hex").len() == 64,
        "state_root en hexadécimal 32 octets"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn verify_state_on_fresh_directory() {
    let dir = tmpdir("fresh");
    let data_dir = dir.join("data-fresh");
    let output = Command::new(env!("CARGO_BIN_EXE_maillon"))
        .arg("verify-state")
        .arg("--data-dir")
        .arg(&data_dir)
        .output()
        .expect("binaire exécuté");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let report: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&output.stdout)).expect("JSON valide");
    assert_eq!(report["height"], 0);
    assert_eq!(report["records"], 0);
    let _ = std::fs::remove_dir_all(&dir);
}
