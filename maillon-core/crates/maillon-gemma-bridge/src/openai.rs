//! [`OpenAiCompatPlanner`] — planner réel pour **Gemma 4 local**
//! (serveur OpenAI-compatible, `http://127.0.0.1:8080/v1` par défaut) :
//!
//! - transport minimal HTTP/1.1 (`TcpStream` std uniquement, aucune
//!   dépendance client HTTP, aucun secret en clair : la clé vient d'une
//!   variable d'environnement et n'est jamais journalisée) ;
//! - la réponse (`choices[0].message.content`) doit être **une décision
//!   JSON unique** (`{"action": ..., "command": ..., "args": [...],
//!   "note": ...}`) — les blocs de code Markdown ```` ```json ```` sont
//!   tolérés ; toute autre réponse est un [`BridgeError::InvalidLlmResponse`]
//!   propre (jamais de panic, jamais de reinterpretation silencieuse) ;
//! - aucune attente de test ne dépend de ce module : tout appel réseau est
//!   hors `cargo test` par défaut (stub [`StubLlmBackend`] pour les tests
//!   unitaires, serveur réel uniquement pour le test `#[ignore]`).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use serde_json::Value;

use crate::error::BridgeError;
use crate::planner::{Action, LlmBackend, Planner, ScenarioState};

/// Client HTTP/1.1 minimal vers un serveur OpenAI-compatible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenAiCompatLlmBackend {
    /// URL de base (ex. `http://127.0.0.1:8080/v1`).
    pub base_url: String,
    /// Modèle demandé (ex. `gemma-4-27b`).
    pub model: String,
    /// Clé API (venant d'une variable d'environnement ; `None` = aucune
    /// en-tête `Authorization` — les serveurs locaux n'en exigent pas).
    pub api_key: Option<String>,
    /// Délai de connexion et de lecture.
    pub timeout: Duration,
}

impl OpenAiCompatLlmBackend {
    /// Sépare l'URL de base en `(hôte, port, chemin)`. Erreur propre si le
    /// schéma n'est pas http (pas de TLS ici, cf. limites).
    pub fn parse_base_url(&self) -> Result<(String, u16, String), BridgeError> {
        let rest = self
            .base_url
            .strip_prefix("http://")
            .ok_or_else(|| {
                BridgeError::LlmHttp {
                    status: 0,
                    detail: format!(
                        "URL LLM non supportée (http uniquement, pas de TLS) : {}",
                        self.base_url
                    ),
                }
            })?;
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => (
                h.to_string(),
                p.parse::<u16>().map_err(|_| BridgeError::LlmHttp {
                    status: 0,
                    detail: format!("port invalide dans l'URL LLM : {authority}"),
                })?,
            ),
            None => (authority.to_string(), 80),
        };
        Ok((host, port, path.to_string()))
    }

    fn request_body(&self, prompt: &str) -> String {
        let body = serde_json::json!({
            "model": self.model,
            "temperature": 0,
            "messages": [
                {"role": "user", "content": prompt}
            ]
        });
        body.to_string()
    }
}

impl LlmBackend for OpenAiCompatLlmBackend {
    /// POST `{base_url}/chat/completions`, lit la réponse, renvoie
    /// `choices[0].message.content`. Erreurs propres sur connexion
    /// impossible, statut non-200 ou corps illisible.
    fn complete(&self, prompt: &str) -> Result<String, BridgeError> {
        let (host, port, path) = self.parse_base_url()?;
        let body = self.request_body(prompt);
        let mut stream =
            TcpStream::connect((host.as_str(), port)).map_err(|e| BridgeError::LlmHttp {
                status: 0,
                detail: format!("connexion à {host}:{port} impossible : {e}"),
            })?;
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|e| BridgeError::LlmHttp {
                status: 0,
                detail: format!("timeout de lecture : {e}"),
            })?;
        let request = format!(
            "POST {path}/chat/completions HTTP/1.1\r\n\
             Host: {host}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {len}\r\n\
             Connection: close\r\n{auth}\
             \r\n{body}",
            len = body.len(),
            auth = self
                .api_key
                .as_ref()
                .map(|k| format!("Authorization: Bearer {k}\r\n"))
                .unwrap_or_default(),
        );
        stream
            .write_all(request.as_bytes())
            .map_err(|e| BridgeError::LlmHttp {
                status: 0,
                detail: format!("envoi de la requête impossible : {e}"),
            })?;
        let mut raw = Vec::new();
        stream
            .read_to_end(&mut raw)
            .map_err(|e| BridgeError::LlmHttp {
                status: 0,
                detail: format!("lecture de la réponse impossible : {e}"),
            })?;
        let response = String::from_utf8_lossy(&raw);
        let (head, body) = response
            .split_once("\r\n\r\n")
            .ok_or_else(|| BridgeError::LlmHttp {
                status: 0,
                detail: "réponse HTTP illisible".to_string(),
            })?;
        let status: u16 = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse().ok())
            .ok_or_else(|| BridgeError::LlmHttp {
                status: 0,
                detail: format!("ligne de statut illisible : {head}"),
            })?;
        if status != 200 {
            return Err(BridgeError::LlmHttp {
                status,
                detail: body.chars().take(300).collect(),
            });
        }
        let parsed: Value = serde_json::from_str(body.trim()).map_err(|e| BridgeError::LlmHttp {
            status,
            detail: format!("corps non JSON : {e}"),
        })?;
        let content = parsed
            .get("choices")
            .and_then(|c| c.get(0))
            .and_then(|c| c.get("message"))
            .and_then(|m| m.get("content"))
            .and_then(|c| c.as_str())
            .ok_or_else(|| BridgeError::InvalidLlmResponse(format!(
                "réponse sans choices[0].message.content : {}",
                parsed
            )))?;
        Ok(content.to_string())
    }
}

/// Retire les blocs de code Markdown éventuels autour du JSON de décision.
pub fn strip_code_fences(content: &str) -> &str {
    let trimmed = content.trim();
    let without_open = trimmed
        .strip_prefix("```json")
        .or_else(|| trimmed.strip_prefix("```"))
        .unwrap_or(trimmed);
    without_open
        .strip_suffix("```")
        .unwrap_or(without_open)
        .trim()
}

/// Prompt système minimal : le contexte du scénario + la commande attendue
/// + le format de décision. La température est fixée à 0 côté requête.
pub fn build_prompt(state: &ScenarioState, expected_command: &str) -> String {
    format!(
        "Tu pilotes le scénario comportemental « {scenario} » du banc Le Maillon.\n\
         Étape exécutée : {step}.\n\
         {last}\n\
         La seule commande permise à cette étape est : {expected_command}.\n\
         Réponds UNIQUEMENT avec un objet JSON de décision :\n\
         {{\"action\": \"run\", \"command\": \"{expected_command}\", \
         \"args\": [], \"note\": \"<justification courte>\"}}\n\
         ou {{\"action\": \"finish\", \"note\": \"...\"}} lorsque les \
         vérifications sont suffisantes.\n",
        scenario = state.scenario,
        step = state.step,
        last = match (&state.last_checks_passed, &state.last_error_kind) {
            (Some(true), _) => "La dernière commande a réussi toutes les vérifications.".to_string(),
            (Some(false), Some(kind)) => {
                format!("La dernière commande a échoué (erreur : {kind}).")
            }
            _ => "Aucune commande exécutée pour l'instant.".to_string(),
        },
        expected_command = expected_command,
    )
}

/// Planner réel (Gemma 4 via un serveur OpenAI-compatible).
pub struct OpenAiCompatPlanner {
    backend: Box<dyn LlmBackend>,
    model: String,
}

impl std::fmt::Debug for OpenAiCompatPlanner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Le transport n'est pas journalisé (il peut porter la clé API).
        f.debug_struct("OpenAiCompatPlanner").field("model", &self.model).finish()
    }
}

impl OpenAiCompatPlanner {
    /// Planner sur un transport donné (réel ou stub de test).
    pub fn new(backend: Box<dyn LlmBackend>, model: String) -> Self {
        OpenAiCompatPlanner { backend, model }
    }

    /// Modèle demandé (journalisé dans le rapport ; jamais la clé).
    pub fn model(&self) -> &str {
        &self.model
    }
}

impl Planner for OpenAiCompatPlanner {
    fn next_action(&mut self, state: &ScenarioState) -> Result<Action, BridgeError> {
        let expected_command = crate::scenarios::spec(&state.scenario)
            .map(|s| s.command)
            .unwrap_or("");
        let prompt = build_prompt(state, expected_command);
        let content = self.backend.complete(&prompt)?;
        let json_text = strip_code_fences(&content);
        let action: Action = serde_json::from_str(json_text).map_err(|e| {
            BridgeError::InvalidLlmResponse(format!(
                "décision JSON illisible : {e} ; contenu reçu : {}",
                content.chars().take(300).collect::<String>()
            ))
        })?;
        if action.action != "run" && action.action != "finish" {
            return Err(BridgeError::UnknownAction(action.action));
        }
        Ok(action)
    }
}

/// Transport de test (aucun réseau) : réponses **séquentielles** fixées à
/// l'avance ; après épuisement, renvoie toujours une décision `finish` (la
/// boucle du pont termine, le garde-fou anti-boucle reste un filet).
/// Utilisé uniquement dans les tests pour figer la validation des réponses.
pub struct StubLlmBackend {
    responses: std::sync::Mutex<std::collections::VecDeque<String>>,
}

impl StubLlmBackend {
    /// Réponses données dans l'ordre des appels.
    pub fn new(responses: &[&str]) -> Self {
        StubLlmBackend {
            responses: std::sync::Mutex::new(
                responses
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
            ),
        }
    }
}

impl LlmBackend for StubLlmBackend {
    fn complete(&self, _prompt: &str) -> Result<String, BridgeError> {
        let mut queue = self.responses.lock().expect("verrou du stub");
        Ok(queue.pop_front().unwrap_or_else(|| {
            "{\"action\": \"finish\", \"note\": \"stub épuisé : fin\"}".to_string()
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::planner::ScenarioState;

    fn state(scenario: &str) -> ScenarioState {
        ScenarioState {
            scenario: scenario.to_string(),
            ..ScenarioState::default()
        }
    }

    #[test]
    fn fenced_json_decision_is_parsed() {
        let mut planner = OpenAiCompatPlanner::new(
            Box::new(StubLlmBackend::new(&[
                "{\"action\": \"run\", \"command\": \"energy-isolated\", \
                 \"args\": [], \"note\": \"go\"}",
            ])),
            "gemma-4-27b".to_string(),
        );
        let action = planner.next_action(&state("load-ramp")).expect("décision");
        assert_eq!(action.action, "run");
        assert_eq!(action.command, "energy-isolated");
    }

    #[test]
    fn garbage_response_is_a_clean_error() {
        let mut planner = OpenAiCompatPlanner::new(
            Box::new(StubLlmBackend::new(&[
                "Je ne peux pas répondre en JSON.",
            ])),
            "gemma-4-27b".to_string(),
        );
        let error = planner
            .next_action(&state("load-ramp"))
            .expect_err("réponse invalide");
        assert_eq!(error.kind(), "invalid-llm-response");
    }

    #[test]
    fn unknown_action_is_rejected() {
        let mut planner = OpenAiCompatPlanner::new(
            Box::new(StubLlmBackend::new(&[
                "{\"action\": \"deploy\", \"command\": \"energy-isolated\"}",
            ])),
            "gemma-4-27b".to_string(),
        );
        let error = planner
            .next_action(&state("load-ramp"))
            .expect_err("action inconnue");
        assert_eq!(error.kind(), "unknown-action");
    }

    #[test]
    fn base_url_is_parsed_or_refused() {
        let backend = OpenAiCompatLlmBackend {
            base_url: "http://127.0.0.1:8080/v1".to_string(),
            model: "gemma-4-27b".to_string(),
            api_key: None,
            timeout: Duration::from_secs(2),
        };
        assert_eq!(
            backend.parse_base_url().expect("URL"),
            ("127.0.0.1".to_string(), 8080, "/v1".to_string())
        );
        let bad = OpenAiCompatLlmBackend {
            base_url: "https://exemple/v1".to_string(),
            ..backend
        };
        assert_eq!(bad.parse_base_url().expect_err("https refusé").kind(), "llm-http");
    }
}
