//! Erreurs du pont — chaque cas limite a un variant propre : aucun `panic!`,
//! aucun échec masqué (chaque erreur est enregistrée dans le rapport JSON
//! avec son `kind`, cf. [`BridgeError::kind`]).
//!
//! Kinds stables (testés, utilisés comme clés dans le rapport) :
//! `binary-not-found`, `spawn`, `non-zero-exit`, `timeout`,
//! `invalid-metrics`, `invalid-llm-response`, `llm-http`,
//! `incoherent-action`, `unknown-action`, `report-write`, `io`,
//! `max-steps-exceeded`.

use thiserror::Error;

/// Erreurs du pont `maillon-gemma-bridge`.
#[derive(Debug, Error)]
pub enum BridgeError {
    /// Binaire `maillon-cli` introuvable (chemin explicite, `MAILLON_CLI`
    /// ou cibles cargo essayés, cf. `bridge::resolve_maillon_binary`).
    #[error("binaire maillon-cli introuvable : {path} (essayé : {tried})")]
    BinaryNotFound {
        /// Chemin demandé (explicite ou variable d'environnement).
        path: String,
        /// Chemins essayés (liste jointe, lisible dans le rapport).
        tried: String,
    },
    /// Lancement impossible (droits, format…).
    #[error("lancement du binaire {binary} impossible : {reason}")]
    Spawn {
        /// Binaire demandé.
        binary: String,
        /// Erreur E/S sous-jacente.
        reason: String,
    },
    /// Le vrai binaire a retourné un code non nul — jamais masqué.
    #[error("code retour non nul ({exit_code}) : {argv}")]
    NonZeroExit {
        /// Ligne de commande complète (binaire compris).
        argv: String,
        /// Code de retour.
        exit_code: i32,
        /// Sortie standard capturée.
        stdout: String,
        /// Sortie d'erreur capturée.
        stderr: String,
    },
    /// Le sous-processus a dépassé le délai : tué, sorties partielles
    /// conservées.
    #[error("timeout après {timeout_ms} ms : {argv}")]
    Timeout {
        /// Ligne de commande complète.
        argv: String,
        /// Délai configuré (ms).
        timeout_ms: u64,
        /// Sortie standard partielle.
        stdout: String,
        /// Sortie d'erreur partielle.
        stderr: String,
    },
    /// La sortie du binaire n'est pas le JSON de métriques attendu.
    #[error("métriques JSON invalides pour {argv} : {detail}")]
    InvalidMetrics {
        /// Ligne de commande complète.
        argv: String,
        /// Détail de l'erreur de décodage.
        detail: String,
    },
    /// La réponse LLM n'est pas la décision JSON attendue.
    #[error("réponse LLM invalide : {0}")]
    InvalidLlmResponse(String),
    /// L'appel HTTP au serveur OpenAI-compatible a échoué.
    #[error("appel LLM échoué (HTTP {status}) : {detail}")]
    LlmHttp {
        /// Code HTTP reçu (ou 0 si la connexion a échoué).
        status: u16,
        /// Détail.
        detail: String,
    },
    /// Décision LLM cohérente en forme mais hors périmètre du scénario
    /// (commande inattendue, argument non autorisé).
    #[error("action incohérente : {0}")]
    IncoherentAction(String),
    /// Décision LLM d'une action inconnue (ni `run` ni `finish`).
    #[error("action inconnue : {0}")]
    UnknownAction(String),
    /// Le fichier de rapport n'est pas inscriptible (répertoire, droits…).
    #[error("écriture du rapport {path} impossible : {reason}")]
    ReportWrite {
        /// Chemin demandé.
        path: String,
        /// Erreur E/S sous-jacente.
        reason: String,
    },
    /// Autre erreur E/S.
    #[error("E/S : {0}")]
    Io(String),
    /// Garde-fou anti-boucle du planner (décisions qui n'avancent pas).
    #[error("trop d'étapes ({limit}) : le planner ne termine pas ?")]
    MaxStepsExceeded {
        /// Limite d'étapes par scénario.
        limit: usize,
    },
}

impl BridgeError {
    /// Identifiant stable du variant (clé `error_kind` du rapport JSON).
    pub fn kind(&self) -> &'static str {
        match self {
            BridgeError::BinaryNotFound { .. } => "binary-not-found",
            BridgeError::Spawn { .. } => "spawn",
            BridgeError::NonZeroExit { .. } => "non-zero-exit",
            BridgeError::Timeout { .. } => "timeout",
            BridgeError::InvalidMetrics { .. } => "invalid-metrics",
            BridgeError::InvalidLlmResponse(_) => "invalid-llm-response",
            BridgeError::LlmHttp { .. } => "llm-http",
            BridgeError::IncoherentAction(_) => "incoherent-action",
            BridgeError::UnknownAction(_) => "unknown-action",
            BridgeError::ReportWrite { .. } => "report-write",
            BridgeError::Io(_) => "io",
            BridgeError::MaxStepsExceeded { .. } => "max-steps-exceeded",
        }
    }
}
