//! Traits du pont : [`Planner`] (décision d'étape du scénario) et
//! [`LlmBackend`] (transport brut vers un serveur OpenAI-compatible).
//!
//! - [`Action`] : décision JSON `{"action": "run"|"finish", "command": ...,
//!   "args": [...], "note": ...}` — le format est le même en mock (scripté)
//!   et en réel (Gemma 4) ; le pont le journalise tel quel dans le rapport ;
//! - [`ScenarioState`] : tout ce que le planner voit de l'exécution (index
//!   d'étape, dernière commande, dernières métriques, dernier verdict) ;
//! - [`LlmBackend`] : transport découplé (le vrai HTTP est dans `openai.rs`)
//!   afin que la validation des réponses soit testable sans réseau.

use serde::{Deserialize, Serialize};

use crate::error::BridgeError;

/// Décision d'une étape de scénario, produite par le planner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Action {
    /// `run` (exécuter une commande `maillon-cli`) ou `finish` (terminer).
    pub action: String,
    /// Sous-commande `maillon-cli` demandée (vide pour `finish`).
    #[serde(default)]
    pub command: String,
    /// Arguments supplémentaires demandés (validés par le pont : tout
    /// argument hors périmètre du scénario est refusé, jamais exécuté).
    #[serde(default)]
    pub args: Vec<String>,
    /// Justification libre de la décision.
    #[serde(default)]
    pub note: Option<String>,
}

impl Action {
    /// Décision `run` (commande + arguments).
    pub fn run(command: &str, args: &[&str], note: &str) -> Action {
        Action {
            action: "run".to_string(),
            command: command.to_string(),
            args: args.iter().map(|s| (*s).to_string()).collect(),
            note: Some(note.to_string()),
        }
    }

    /// Décision `finish` (fin de scénario).
    pub fn finish(note: &str) -> Action {
        Action {
            action: "finish".to_string(),
            command: String::new(),
            args: Vec::new(),
            note: Some(note.to_string()),
        }
    }

    /// Vue JSON de la décision (journalisée telle quelle dans le rapport).
    pub fn decision_json(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("sérialisation d'Action infaillible")
    }
}

/// État courant d'un scénario tel que le planner le voit.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ScenarioState {
    /// Nom du scénario en cours.
    pub scenario: String,
    /// Nombre de commandes réellement exécutées pour ce scénario.
    pub step: usize,
    /// Dernière ligne de commande exécutée (binaire compris).
    pub last_command: Option<Vec<String>>,
    /// Dernières métriques JSON valides (aucune en cas d'échec).
    pub last_metrics: Option<serde_json::Value>,
    /// Verdict de la dernière étape (tous les checks passés).
    pub last_checks_passed: Option<bool>,
    /// Dernière erreur du pont, le cas échéant (`error_kind`).
    pub last_error_kind: Option<String>,
}

/// Décideur d'étapes : mock déterministe (`MockPlanner`, CI) ou réel
/// (`OpenAiCompatPlanner`, Gemma 4). Le pont valide chaque décision avant
/// toute exécution.
pub trait Planner {
    /// Décision suivante pour l'état courant.
    fn next_action(&mut self, state: &ScenarioState) -> Result<Action, BridgeError>;
}

/// Transport brut vers un LLM (OpenAI-compatible en production) : renvoie le
/// contenu textuel de la réponse. Testable sans réseau via un stub.
pub trait LlmBackend {
    /// Envoie un prompt et renvoie le contenu de la réponse.
    fn complete(&self, prompt: &str) -> Result<String, BridgeError>;
}
