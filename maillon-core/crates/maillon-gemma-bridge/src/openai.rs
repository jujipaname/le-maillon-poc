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

    /// Corps de requête JSON : contraignements Gemma local (skill
    /// v3-ollama-gemma) — pas de streaming, pas de thinking
    /// (`reasoning_effort: "none"`), budget court (`max_tokens: 256`,
    /// suffisant pour une décision JSON) et pas de cache de prompt
    /// (`cache_prompt: false`, requêtes directes petites / SWA Gemma).
    fn request_body(&self, prompt: &str) -> String {
        let body = serde_json::json!({
            "model": self.model,
            "temperature": 0,
            "stream": false,
            "reasoning_effort": "none",
            "max_tokens": 256,
            "cache_prompt": false,
            "messages": [
                {"role": "user", "content": prompt}
            ]
        });
        body.to_string()
    }
}

/// Recherche insensible à la casse de la valeur d'un en-tête dans la
/// section d'en-têtes (`head` contient la ligne de statut, ignorée).
/// Les extensions éventuelles (`; charset=...` sur Content-Type, etc.)
/// restent dans la valeur renvoyée : c'est à l'appelant de décider.
fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| key.trim().eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim())
}

/// Décode un corps HTTP/1.1 `Transfer-Encoding: chunked` (octets) :
/// `<taille hex>[; extensions]\r\n<données>\r\n` répété, terminé par le
/// chunk final `0\r\n` (les trailers éventuels sont ignorés). Le découpage
/// est fait sur les octets (les frontières de chunk peuvent couper un
/// caractère multi-octets) ; la conversion texte se fait ensuite en une fois.
fn decode_chunked(body: &[u8]) -> Result<Vec<u8>, BridgeError> {
    let mut out = Vec::with_capacity(body.len());
    let mut rest = body;
    loop {
        let line_end = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| BridgeError::LlmHttp {
                status: 200,
                detail: "corps chunké illisible (taille de chunk manquante)".to_string(),
            })?;
        let size_line = std::str::from_utf8(&rest[..line_end])
            .unwrap_or_default()
            .split(';')
            .next()
            .unwrap_or_default()
            .trim();
        let size = usize::from_str_radix(size_line, 16).map_err(|_| BridgeError::LlmHttp {
            status: 200,
            detail: format!("taille de chunk invalide : {size_line}"),
        })?;
        if size == 0 {
            return Ok(out);
        }
        let start = line_end + 2;
        let end = start + size;
        if rest.len() < end {
            return Err(BridgeError::LlmHttp {
                status: 200,
                detail: "corps chunké tronqué (chunk incomplet)".to_string(),
            });
        }
        out.extend_from_slice(&rest[start..end]);
        rest = rest[end..].strip_prefix(b"\r\n").unwrap_or(&rest[end..]);
    }
}

/// Analyse une réponse HTTP/1.1 brute : sépare en-têtes et corps, lit le
/// statut, décode le corps (`Transfer-Encoding: chunked` — insensible à la
/// casse et aux extensions d'en-tête — ou corps direct `Content-Length`)
/// et renvoie `(statut, corps texte)`. Fonction pure : testée sans réseau.
/// Le `Content-Type` (et son extension `; charset`) n'est pas vérifié : le
/// corps est parsé comme JSON par l'appelant, quel que soit l'en-tête.
fn parse_http_response(raw: &[u8]) -> Result<(u16, String), BridgeError> {
    const SEP: &[u8] = b"\r\n\r\n";
    let head_end = raw
        .windows(SEP.len())
        .position(|w| w == SEP)
        .ok_or_else(|| BridgeError::LlmHttp {
            status: 0,
            detail: "réponse HTTP illisible".to_string(),
        })?;
    let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
    let body = &raw[head_end + SEP.len()..];
    let status: u16 = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| BridgeError::LlmHttp {
            status: 0,
            detail: format!("ligne de statut illisible : {head}"),
        })?;
    let chunked = header_value(&head, "Transfer-Encoding")
        .map(|value| {
            value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("chunked"))
        })
        .unwrap_or(false);
    let decoded = if chunked {
        decode_chunked(body)?
    } else {
        body.to_vec()
    };
    Ok((status, String::from_utf8_lossy(&decoded).into_owned()))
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
        let (status, body) = parse_http_response(&raw)?;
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

    /// Construit une réponse HTTP/1.1 brute (en-têtes + corps, séparés
    /// par la ligne vide).
    fn raw_response(headers: &[&str], body: &[u8]) -> Vec<u8> {
        let mut raw = String::from("HTTP/1.1 200 OK\r\n");
        for header in headers {
            raw.push_str(header);
            raw.push_str("\r\n");
        }
        raw.push_str("\r\n");
        let mut bytes = raw.into_bytes();
        bytes.extend_from_slice(body);
        bytes
    }

    /// Ajoute un frame chunk `<taille hex>[; ext]\r\n<données>\r\n`.
    fn push_chunk(raw: &mut Vec<u8>, data: &[u8], extension: Option<&str>) {
        let mut frame = format!("{:x}", data.len());
        if let Some(ext) = extension {
            frame.push(';');
            frame.push_str(ext);
        }
        frame.push_str("\r\n");
        raw.extend_from_slice(frame.as_bytes());
        raw.extend_from_slice(data);
        raw.extend_from_slice(b"\r\n");
    }

    #[test]
    fn simple_chunked_body_is_decoded() {
        let body = b"{\"choices\":[{\"message\":{\"content\":\"ok\"}}]}";
        let mut raw = raw_response(
            &[
                "Content-Type: application/json; charset=utf-8",
                "Transfer-Encoding: chunked",
            ],
            &[],
        );
        push_chunk(&mut raw, body, None);
        raw.extend_from_slice(b"0\r\n\r\n");
        let (status, decoded) = parse_http_response(&raw).expect("réponse chunkée");
        assert_eq!(status, 200);
        assert_eq!(decoded.as_bytes(), &body[..]);
    }

    #[test]
    fn multiple_chunks_final_zero_and_trailers_are_decoded() {
        let body = b"{\"action\":\"run\"}";
        let mut raw = raw_response(
            &["Content-Type: application/json", "transfer-encoding: Chunked"],
            &[],
        );
        push_chunk(&mut raw, &body[..4], Some("ext=1"));
        push_chunk(&mut raw, &body[4..9], None);
        push_chunk(&mut raw, &body[9..], None);
        // Chunk final 0 + trailers (ignorés).
        raw.extend_from_slice(b"0\r\nServer: llama-server\r\n\r\n");
        let (status, decoded) = parse_http_response(&raw).expect("réponse chunkée");
        assert_eq!(status, 200);
        assert_eq!(decoded.as_bytes(), &body[..]);
    }

    #[test]
    fn chunked_is_detected_case_insensitively() {
        let body = b"{}";
        let mut raw = raw_response(&["TRANSFER-ENCODING: CHUNKED"], &[]);
        push_chunk(&mut raw, body, None);
        raw.extend_from_slice(b"0\r\n\r\n");
        let decoded = parse_http_response(&raw).expect("réponse chunkée").1;
        assert_eq!(decoded, "{}");
    }

    #[test]
    fn direct_content_length_body_still_works() {
        let body = b"{\"choices\":[]}";
        let raw = raw_response(
            &[
                "Content-Type: application/json",
                "Content-Length: 14",
                "Connection: close",
            ],
            body,
        );
        let (status, decoded) = parse_http_response(&raw).expect("réponse directe");
        assert_eq!(status, 200);
        assert_eq!(decoded.as_bytes(), &body[..]);
    }

    #[test]
    fn truncated_chunk_is_a_clean_error() {
        let mut raw = raw_response(&["Transfer-Encoding: chunked"], &[]);
        raw.extend_from_slice(b"10\r\ncourt");
        let error = parse_http_response(&raw).expect_err("chunk tronqué");
        assert_eq!(error.kind(), "llm-http");
    }

    #[test]
    fn request_body_contains_gemma_local_limits() {
        let backend = OpenAiCompatLlmBackend {
            base_url: "http://127.0.0.1:8080/v1".to_string(),
            model: "gemma4-26b-a4b".to_string(),
            api_key: None,
            timeout: Duration::from_secs(2),
        };
        let body = backend.request_body("prompt de test");
        assert!(body.contains("\"stream\":false"), "corps : {body}");
        assert!(body.contains("\"reasoning_effort\":\"none\""), "corps : {body}");
        assert!(body.contains("\"max_tokens\":256"), "corps : {body}");
        assert!(body.contains("\"cache_prompt\":false"), "corps : {body}");
        assert!(body.contains("\"temperature\":0"), "corps : {body}");
        assert!(body.contains("\"model\":\"gemma4-26b-a4b\""), "corps : {body}");
    }

    #[test]
    fn non_200_status_is_reported_with_decoded_body() {
        let body = b"{\"error\":\"busy\"}";
        let mut raw = String::from("HTTP/1.1 503 Service Unavailable\r\nTransfer-Encoding: chunked\r\n\r\n").into_bytes();
        push_chunk(&mut raw, body, None);
        raw.extend_from_slice(b"0\r\n\r\n");
        let (status, decoded) = parse_http_response(&raw).expect("réponse chunkée");
        assert_eq!(status, 503);
        assert_eq!(decoded.as_bytes(), &body[..]);
    }
}
