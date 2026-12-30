//! Tests TDD clôture P1 — sous-commande `currency-demo` : scénario
//! déterministe `currency_ong` (monnaie locale mode test, sans euros
//! réels) exécuté via le binaire `maillon`, JSON métriques vérifié champ
//! par champ, y compris le vecteur P0 de reconversion (fee 375 000,
//! net 12 125 000).

use std::process::Command;

fn tmpdir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("maillon-currency-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn run_demo(extra_out: Option<&std::path::Path>) -> serde_json::Value {
    let mut command = Command::new(env!("CARGO_BIN_EXE_maillon"));
    command.arg("currency-demo");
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
fn currency_demo_prints_valid_metrics_json() {
    let dir = tmpdir("metrics");
    let out_path = dir.join("currency.json");
    let metrics = run_demo(Some(&out_path));

    // Le JSON stdout est identique au fichier écrit par --out.
    let written = std::fs::read_to_string(&out_path).expect("fichier métriques");
    let parsed: serde_json::Value = serde_json::from_str(&written).expect("JSON sur disque");
    assert_eq!(parsed, metrics, "stdout == fichier --out");

    for field in [
        "scenario",
        "mode",
        "accounts",
        "mints",
        "transfers",
        "reconversions_refused_locked",
        "reconversions_accepted",
        "minted_total",
        "burned_total",
        "fees_total",
        "simulated_exit_total",
        "balances_total",
        "conservation_ok",
        "ledger_root",
    ] {
        assert!(
            metrics.get(field).is_some(),
            "champ {field} absent : {metrics}"
        );
    }

    // Déroulé exact du scénario (spec clôture P1) : 8 comptes (1
    // association, 5 citoyens, 2 commerçants), 5 émissions de 20 MDS avec
    // carence 30 jours, 5 paiements locaux avant déblocage (acceptés),
    // 1 reconversion anticipée refusée (LockedBalance), 1 reconversion
    // acceptée de 12,5 MDS à 3 % (vecteur P0).
    assert_eq!(metrics["scenario"], "currency_ong");
    assert_eq!(metrics["mode"], "test_sans_euros");
    assert_eq!(metrics["accounts"], 8);
    assert_eq!(metrics["mints"], 5);
    assert_eq!(metrics["transfers"], 5);
    assert_eq!(metrics["reconversions_refused_locked"], 1);
    assert_eq!(metrics["reconversions_accepted"], 1);
    assert_eq!(metrics["minted_total"], 100_000_000);
    assert_eq!(metrics["burned_total"], 12_500_000);
    assert_eq!(metrics["fees_total"], 375_000, "vecteur P0 : 3 % de 12,5 MDS");
    assert_eq!(metrics["simulated_exit_total"], 12_125_000, "vecteur P0 : net");
    assert_eq!(metrics["balances_total"], 87_500_000);
    assert_eq!(metrics["conservation_ok"], true);
    let root = metrics["ledger_root"].as_str().expect("ledger_root hex");
    assert_eq!(root.len(), 64, "racine en hexadécimal 32 octets");
    assert!(
        root.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "hexadécimal minuscule"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn currency_demo_is_deterministic() {
    let first = run_demo(None);
    let second = run_demo(None);
    assert_eq!(first, second, "scénario 100 % déterministe (JSON complet)");
    assert_eq!(
        first["ledger_root"], second["ledger_root"],
        "même racine de grand livre sur deux exécutions"
    );
}
