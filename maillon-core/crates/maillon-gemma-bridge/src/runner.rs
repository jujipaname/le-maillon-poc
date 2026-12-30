//! [`MaillonCliRunner`] — exécution du **vrai binaire** `maillon-cli` via
//! `std::process::Command` : stdout/stderr capturés, code retour conservé,
//! timeout avec kill. Un échec n'est **jamais** masqué : code non nul,
//! timeout ou échec de lancement remontent en [`BridgeError`].
//!
//! Limites honnêtes :
//! - le timeout tue le processus fils (`kill()` + `wait()`), pas ses
//!   éventuels petits-fils ; les commandes `maillon` de ce workspace ne
//!   laissent pas de descendants (les nœuds BFT écrivent leurs logs dans des
//!   fichiers, cf. `maillon-bft/src/e2e.rs`) ;
//! - après la mort du fils, les sorties partielles disponibles sont
//!   récupérées avec une petite période de grâce (les fils qui garderaient
//!   le tube ouvert bloqueraient sinon la lecture) ;
//! - la capture est threadée (threads std, `#![forbid(unsafe_code)]`).

use std::io::Read;
use std::net::ToSocketAddrs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::error::BridgeError;

/// Résultat d'une exécution réussie (code retour 0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutcome {
    /// Ligne de commande complète (binaire compris).
    pub argv: Vec<String>,
    /// Code de retour (0 ici ; `None` si le processus a été tué par un
    /// signal, cf. `MaillonCliRunner::run` pour la gestion d'erreur).
    pub exit_code: Option<i32>,
    /// Sortie standard capturée.
    pub stdout: String,
    /// Sortie d'erreur capturée.
    pub stderr: String,
    /// Durée d'exécution (ms).
    pub duration_ms: u64,
}

/// Grâce laissée aux tubes après la mort du fils pour récupérer les sorties
/// partielles (cf. limites en tête de module).
const PIPE_GRACE: Duration = Duration::from_millis(500);

/// Exécuteur du binaire `maillon-cli` réel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaillonCliRunner {
    binary: PathBuf,
    timeout: Duration,
}

impl MaillonCliRunner {
    /// Nouveau runner : chemin du binaire + délai par commande.
    pub fn new(binary: PathBuf, timeout: Duration) -> Self {
        MaillonCliRunner { binary, timeout }
    }

    /// Chemin du binaire exécuté.
    pub fn binary(&self) -> &Path {
        &self.binary
    }

    /// Délai configuré.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Lit tout un tube dans un thread dédié (aucun blocage du poll).
    fn read_pipe<R: Read + Send + 'static>(pipe: R) -> mpsc::Receiver<Vec<u8>> {
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let mut buffer = Vec::new();
            let mut pipe = pipe;
            let _ = pipe.read_to_end(&mut buffer);
            let _ = sender.send(buffer);
        });
        receiver
    }

    /// Récupère un tube avec une période de grâce (cf. limites).
    fn collect(receiver: mpsc::Receiver<Vec<u8>>) -> String {
        let deadline = Instant::now() + PIPE_GRACE;
        let mut buffer = Vec::new();
        loop {
            match receiver.try_recv() {
                Ok(chunk) => buffer.extend(chunk),
                Err(mpsc::TryRecvError::Disconnected) => break,
                Err(mpsc::TryRecvError::Empty) => {
                    if Instant::now() >= deadline {
                        break;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
            }
        }
        String::from_utf8_lossy(&buffer).into_owned()
    }

    /// Exécute `argv` (argv[0] = binaire). Erreurs propres :
    /// [`BridgeError::BinaryNotFound`] (binaire absent), [`BridgeError::Spawn`]
    /// (lancement impossible), [`BridgeError::NonZeroExit`] (code retour non
    /// nul), [`BridgeError::Timeout`] (délai dépassé, processus tué).
    pub fn run(&self, argv: &[String]) -> Result<RunOutcome, BridgeError> {
        if argv.is_empty() {
            return Err(BridgeError::Io("argv vide".to_string()));
        }
        if !self.binary.exists() {
            return Err(BridgeError::BinaryNotFound {
                path: self.binary.display().to_string(),
                tried: self.binary.display().to_string(),
            });
        }

        let started = Instant::now();
        let mut child = Command::new(&self.binary)
            .args(&argv[1..])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| BridgeError::Spawn {
                binary: self.binary.display().to_string(),
                reason: e.to_string(),
            })?;

        let stdout_pipe = child
            .stdout
            .take()
            .ok_or_else(|| BridgeError::Io("stdout indisponible".to_string()))?;
        let stderr_pipe = child
            .stderr
            .take()
            .ok_or_else(|| BridgeError::Io("stderr indisponible".to_string()))?;
        let stdout_receiver = Self::read_pipe(stdout_pipe);
        let stderr_receiver = Self::read_pipe(stderr_pipe);

        // Poll avec timeout (aucune dépendance externe).
        let deadline = started + self.timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                Ok(None) => thread::sleep(Duration::from_millis(10)),
                Err(e) => return Err(BridgeError::Io(format!("attente du processus : {e}"))),
            }
        };

        let stdout = Self::collect(stdout_receiver);
        let stderr = Self::collect(stderr_receiver);
        let duration_ms = started.elapsed().as_millis() as u64;

        match status {
            Some(status) if status.success() => Ok(RunOutcome {
                argv: argv.to_vec(),
                exit_code: status.code(),
                stdout,
                stderr,
                duration_ms,
            }),
            Some(status) => Err(BridgeError::NonZeroExit {
                argv: argv.join(" "),
                exit_code: status.code().unwrap_or(-1),
                stdout,
                stderr,
            }),
            None => Err(BridgeError::Timeout {
                argv: argv.join(" "),
                timeout_ms: self.timeout.as_millis() as u64,
                stdout,
                stderr,
            }),
        }
    }
}

/// Résout le chemin du binaire `maillon` : `--maillon-cli` explicite, puis
/// `MAILLON_CLI`, puis les cibles cargo du workspace (release, debug).
/// Aucune magie : si rien n'existe, [`BridgeError::BinaryNotFound`] liste
/// tout ce qui a été essayé.
pub fn resolve_maillon_binary(explicit: Option<&Path>) -> Result<PathBuf, BridgeError> {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let mut tried: Vec<String> = Vec::new();

    // Chemin explicite : il fait foi — s'il n'existe pas, erreur immédiate
    // (jamais de repli silencieux vers un autre binaire).
    if let Some(explicit) = explicit {
        if explicit.exists() {
            return Ok(explicit.canonicalize().unwrap_or_else(|_| explicit.to_path_buf()));
        }
        return Err(BridgeError::BinaryNotFound {
            path: explicit.display().to_string(),
            tried: explicit.display().to_string(),
        });
    }

    let candidates: Vec<(String, PathBuf)> = [
        std::env::var("MAILLON_CLI")
            .ok()
            .map(|p| (format!("MAILLON_CLI={p}"), PathBuf::from(p))),
        Some((
            "target/release/maillon".to_string(),
            PathBuf::from(manifest_dir).join("../../target/release/maillon"),
        )),
        Some((
            "target/debug/maillon".to_string(),
            PathBuf::from(manifest_dir).join("../../target/debug/maillon"),
        )),
    ]
    .into_iter()
    .flatten()
    .collect();

    for (label, path) in candidates {
        if path.exists() {
            return Ok(path.canonicalize().unwrap_or(path));
        }
        tried.push(label);
    }
    Err(BridgeError::BinaryNotFound {
        path: "défaut (MAILLON_CLI puis cibles cargo)".to_string(),
        tried: tried.join(" ; "),
    })
}

/// Vérifie qu'un hôte:port est joignable (test `#[ignore]` Gemma réel) :
/// `Ok(true)` si connecté, `Ok(false)` si refusé ou dépassé (500 ms).
pub fn endpoint_reachable(host: &str, port: u16) -> bool {
    use std::net::TcpStream;
    let Ok(addresses) = (host, port).to_socket_addrs() else {
        return false;
    };
    for addr in addresses {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_ok() {
            return true;
        }
    }
    false
}
