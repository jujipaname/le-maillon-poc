//! Rapport JSON du pont : chaque action/commande/résultat est journalisé
//! (décision du planner, argv réel, code retour, sorties tronquées, durées,
//! métriques, checks, erreurs) — statut global jamais optimiste.

use serde::Serialize;

use crate::error::BridgeError;

/// Limite de troncature des sorties capturées dans le rapport (octets).
pub const OUTPUT_PREVIEW_LIMIT: usize = 2048;

/// Résultat d'une vérification (cf. `scenarios::CheckResult`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckRecord {
    /// Nom stable du check.
    pub name: String,
    /// `true` si passé.
    pub passed: bool,
    /// Détail observé.
    pub detail: String,
}

/// Une étape journalisée du pont.
#[derive(Debug, Clone, Serialize)]
pub struct StepRecord {
    /// Scénario concerné.
    pub scenario: String,
    /// Index de l'étape `run` dans le scénario (0 = première commande).
    pub step_index: usize,
    /// Décision JSON du planner, journalisée telle quelle.
    pub decision: serde_json::Value,
    /// Ligne de commande réellement exécutée (binaire compris), le cas échéant.
    pub argv: Option<Vec<String>>,
    /// Statut : `ok`, `failed` ou `timeout`.
    pub status: String,
    /// Code retour (si le processus a été lancé et terminé normalement).
    pub exit_code: Option<i32>,
    /// Sortie standard tronquée.
    pub stdout_preview: Option<String>,
    /// Sortie d'erreur tronquée.
    pub stderr_preview: Option<String>,
    /// Durée de l'étape (ms).
    pub duration_ms: u64,
    /// Métriques JSON (seulement si décodables et validées).
    pub metrics: Option<serde_json::Value>,
    /// Source des métriques (`stdout` ou `out-file`).
    pub metrics_source: Option<String>,
    /// Vérifications appliquées.
    pub checks: Vec<CheckRecord>,
    /// Message d'erreur, le cas échéant.
    pub error: Option<String>,
    /// Kind stable de l'erreur (`non-zero-exit`, `timeout`, …).
    pub error_kind: Option<String>,
}

/// Rapport final du pont.
#[derive(Debug, Clone, Serialize)]
pub struct BridgeReport {
    /// Pont et version (ex. `maillon-gemma-bridge 0.1.0`).
    pub bridge: String,
    /// Mode : `dry-run-mock` (CI) ou `real-llm` (Gemma 4 réel).
    pub mode: String,
    /// Modèle LLM demandé en mode réel (aucune clé jamais journalisée).
    pub llm_model: Option<String>,
    /// Binaire `maillon-cli` réellement exécuté.
    pub maillon_cli: String,
    /// Scénarios demandés.
    pub scenarios_requested: Vec<String>,
    /// Statut global : `ok` ssi toutes les étapes sont ok.
    pub status: String,
    /// Étapes journalisées.
    pub steps: Vec<StepRecord>,
    /// Décisions de garde-fou non fatales (ex. arrêt immédiat après une
    /// étape réussie) — journalisées sans changer le statut global.
    pub stop_reasons: Vec<String>,
    /// Erreurs agrégées (messages).
    pub errors: Vec<String>,
    /// Durée totale (ms).
    pub duration_ms: u64,
    /// Horodatage de début (epoch ms, durée réelle).
    pub started_epoch_ms: u64,
}

fn truncate(output: &str) -> String {
    if output.len() <= OUTPUT_PREVIEW_LIMIT {
        output.to_string()
    } else {
        let mut cut = OUTPUT_PREVIEW_LIMIT;
        while cut > 0 && !output.is_char_boundary(cut) {
            cut -= 1;
        }
        format!("{}… [tronqué]", &output[..cut])
    }
}

/// Requête d'une étape : tout ce que `Bridge` accumule avant d'en faire un
/// `StepRecord`.
pub struct StepOutcome {
    /// Scénario.
    pub scenario: String,
    /// Index de l'étape.
    pub step_index: usize,
    /// Décision JSON.
    pub decision: serde_json::Value,
    /// Argv exécuté.
    pub argv: Option<Vec<String>>,
    /// Code retour.
    pub exit_code: Option<i32>,
    /// Sorties capturées (pour les aperçus).
    pub stdout: Option<String>,
    pub stderr: Option<String>,
    /// Durée.
    pub duration_ms: u64,
    /// Métriques validées.
    pub metrics: Option<serde_json::Value>,
    /// Source des métriques (`stdout` / `out-file`).
    pub metrics_source: Option<String>,
    /// Checks.
    pub checks: Vec<CheckRecord>,
    /// Erreur éventuelle.
    pub error: Option<BridgeError>,
}

impl StepOutcome {
    /// Statut dérivé : `timeout` si erreur de timeout, sinon `failed` si
    /// erreur, sinon `ok`.
    fn status(&self) -> String {
        match &self.error {
            Some(BridgeError::Timeout { .. }) => "timeout".to_string(),
            Some(_) => "failed".to_string(),
            None => "ok".to_string(),
        }
    }

    /// Construit l'enregistrement sérialisable.
    pub fn into_record(self) -> StepRecord {
        let status = self.status();
        StepRecord {
            scenario: self.scenario,
            step_index: self.step_index,
            decision: self.decision,
            argv: self.argv,
            status,
            exit_code: self.exit_code,
            stdout_preview: self.stdout.as_deref().map(truncate),
            stderr_preview: self.stderr.as_deref().map(truncate),
            duration_ms: self.duration_ms,
            metrics: self.metrics,
            metrics_source: self.metrics_source,
            checks: self
                .checks
                .into_iter()
                .map(|c| CheckRecord {
                    name: c.name,
                    passed: c.passed,
                    detail: c.detail,
                })
                .collect(),
            error: self.error.as_ref().map(|e| e.to_string()),
            error_kind: self.error.as_ref().map(|e| e.kind().to_string()),
        }
    }
}

impl BridgeReport {
    /// Rapport vide (aucune étape).
    pub fn new(
        bridge: &str,
        mode: &str,
        llm_model: Option<String>,
        maillon_cli: String,
        scenarios_requested: Vec<String>,
        started_epoch_ms: u64,
    ) -> Self {
        BridgeReport {
            bridge: bridge.to_string(),
            mode: mode.to_string(),
            llm_model,
            maillon_cli,
            scenarios_requested,
            status: "ok".to_string(),
            steps: Vec::new(),
            stop_reasons: Vec::new(),
            errors: Vec::new(),
            duration_ms: 0,
            started_epoch_ms,
        }
    }

    /// Ajoute une étape et met à jour le statut global (jamais optimiste :
    /// un seul `failed`/`timeout` fait `failed`).
    pub fn push_step(&mut self, outcome: StepOutcome) {
        let record = outcome.into_record();
        if record.status != "ok" {
            self.status = "failed".to_string();
            if let Some(error) = &record.error {
                self.errors
                    .push(format!("[{}] {}", record.scenario, error));
            }
        }
        self.steps.push(record);
    }

    /// Enregistre une erreur hors étape (ex. résolution du binaire).
    pub fn push_error(&mut self, error: &BridgeError) {
        self.status = "failed".to_string();
        self.errors.push(error.to_string());
    }

    /// Journalise une décision de garde-fou (non fatale) : l'arrêt est
    /// visible dans le rapport sans changer le statut global — jamais
    /// masqué, jamais pessimiste.
    pub fn push_stop_reason(&mut self, reason: String) {
        self.stop_reasons.push(reason);
    }

    /// Sert le statut global.
    pub fn is_ok(&self) -> bool {
        self.status == "ok"
    }

    /// Sérialise en JSON compact lisible (pretty).
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("sérialisation du rapport infaillible")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncation_is_char_boundary_safe_and_flagged() {
        let long = "é".repeat(OUTPUT_PREVIEW_LIMIT + 10);
        let cut = truncate(&long);
        assert!(cut.ends_with("… [tronqué]"));
        // Pas de panic sur un caractère multi-octet à cheval.
        let mixed = format!("{}{}", "a".repeat(OUTPUT_PREVIEW_LIMIT - 1), "éééé");
        let _ = truncate(&mixed);
    }

    #[test]
    fn step_status_never_hides_a_failure() {
        let outcome = StepOutcome {
            scenario: "s".into(),
            step_index: 0,
            decision: serde_json::json!({}),
            argv: Some(vec!["maillon".into()]),
            exit_code: Some(3),
            stdout: Some("x".repeat(OUTPUT_PREVIEW_LIMIT + 1)),
            stderr: None,
            duration_ms: 5,
            metrics: None,
            metrics_source: None,
            checks: Vec::new(),
            error: Some(BridgeError::NonZeroExit {
                argv: "maillon x".to_string(),
                exit_code: 3,
                stdout: String::new(),
                stderr: "boom".into(),
            }),
        };
        let record = outcome.into_record();
        assert_eq!(record.status, "failed");
        assert_eq!(record.error_kind.as_deref(), Some("non-zero-exit"));
        assert!(record.stdout_preview.as_deref().unwrap().ends_with("… [tronqué]"));
    }
}
