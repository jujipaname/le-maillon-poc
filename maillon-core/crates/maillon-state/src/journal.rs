//! Journal append-only d'enregistrements hachés BLAKE3, snapshot atomique et
//! reprise à froid par rejeu complet vérifié (plan §2).
//!
//! - chaque enregistrement (`JournalRecord`) est encodé canoniquement (postcard)
//!   et écrit avec un préfixe de longueur `u32 LE` ;
//! - `record_hash = BLAKE3("le-maillon/journal-record/v1" ‖ prev_record_hash ‖
//!   block_hash ‖ state_root)` : toute mutation d'un enregistrement rompt la
//!   chaîne ;
//! - snapshot : `SnapshotData` canonique écrit dans un fichier temporaire puis
//!   renommé (atomique). Un snapshot ne fait foi que si le journal se rejoue
//!   jusqu'à sa hauteur et que l'état recalculé est identique ;
//! - [`open_and_verify`] rejoue le journal depuis la genesis, vérifie chaque
//!   hash, chaque signature de bloc et la racine d'état finale, et s'arrête
//!   sur toute corruption ;
//! - le trait [`PayloadApplier`] est le point d'extension du noyau : le futur
//!   adaptateur BFT applique des payloads déjà ordonnés/finalisés sans que ce
//!   crate ne dépende de Malachite ni du module énergie.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use maillon_crypto::{hash_domain, Hash32, PublicKey};
use serde::{Deserialize, Serialize};

use crate::block::Block;
use crate::state::State;
use crate::StateError;

/// Nom du sous-dossier de persistance.
pub const JOURNAL_DIR_NAME: &str = "journal";
/// Nom du fichier journal append-only.
pub const JOURNAL_FILE_NAME: &str = "journal.bin";
/// Nom du fichier snapshot.
pub const SNAPSHOT_FILE_NAME: &str = "snapshot.bin";
/// Domaine de hachage des enregistrements du journal.
pub const JOURNAL_RECORD_DOMAIN: &str = "le-maillon/journal-record/v1";

/// Payload applicatif canonique (octets déjà encodés par la couche appelante,
/// ex. un lot d'énergie postcard).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Payload(Vec<u8>);

impl Payload {
    /// Construit un payload depuis ses octets canoniques.
    pub fn new(bytes: Vec<u8>) -> Payload {
        Payload(bytes)
    }

    /// Octets canoniques du payload.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Couche applicative d'application des payloads de bloc.
///
/// Implémenté par `maillon-energy` (lots d'énergie) et, à la vague B, par
/// l'adaptateur BFT qui transmet des payloads déjà ordonnés/finalisés par le
/// consensus. `maillon-state` ne connaît ni l'énergie ni Malachite.
pub trait PayloadApplier {
    /// Applique les effets applicatifs du payload sur l'état.
    ///
    /// La fonction doit être déterministe et rejeter tout payload invalide
    /// sans muter `state` (application atomique garantie par `verify_and_apply`).
    fn apply_payload(&self, state: &mut State, payload: &Payload) -> Result<(), StateError>;
}

/// Enregistrement du journal, chaîné par BLAKE3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalRecord {
    /// Hauteur du bloc enregistré.
    pub height: u64,
    /// Hash de l'enregistrement précédent (`Hash32::ZERO` pour le premier).
    pub prev_hash: Hash32,
    /// Hash du bloc enregistré.
    pub block_hash: Hash32,
    /// Bloc complet (payload, racines, signature).
    pub block: Block,
    /// Racine d'état après application du bloc.
    pub state_root: Hash32,
    /// `BLAKE3(domain ‖ prev_hash ‖ block_hash ‖ state_root)`.
    pub record_hash: Hash32,
}

/// Calcule le hash d'enregistrement à partir des éléments engagés.
fn compute_record_hash(prev_hash: Hash32, block_hash: Hash32, state_root: Hash32) -> Hash32 {
    let mut buf = Vec::with_capacity(32 + 32 + 32);
    buf.extend_from_slice(prev_hash.as_bytes());
    buf.extend_from_slice(block_hash.as_bytes());
    buf.extend_from_slice(state_root.as_bytes());
    hash_domain(JOURNAL_RECORD_DOMAIN, &buf)
}

/// Journal append-only sur disque.
#[derive(Debug, Clone)]
pub struct Journal {
    dir: PathBuf,
    records: usize,
    last_record_hash: Hash32,
}

impl Journal {
    /// Répertoire de persistance.
    fn dir_of(dir: &Path) -> PathBuf {
        dir.join(JOURNAL_DIR_NAME)
    }

    /// Chemin du fichier journal.
    fn journal_path(dir: &Path) -> PathBuf {
        Self::dir_of(dir).join(JOURNAL_FILE_NAME)
    }

    /// Ouvre (ou crée) un journal : si des enregistrements existent déjà, la
    /// chaîne est re-vérifiée avant de continuer à écrire.
    pub fn create(dir: &Path) -> Result<Journal, StateError> {
        std::fs::create_dir_all(Self::dir_of(dir))?;
        let path = Self::journal_path(dir);
        if path.exists() {
            let records = read_journal_records(&path)?;
            let last = records.last().map(|r| r.record_hash).unwrap_or(Hash32::ZERO);
            Ok(Journal {
                dir: dir.to_path_buf(),
                records: records.len(),
                last_record_hash: last,
            })
        } else {
            std::fs::File::create(&path)?;
            Ok(Journal {
                dir: dir.to_path_buf(),
                records: 0,
                last_record_hash: Hash32::ZERO,
            })
        }
    }

    /// Nombre d'enregistrements déjà écrits.
    pub fn records(&self) -> usize {
        self.records
    }

    /// Hash du dernier enregistrement (`Hash32::ZERO` si vide).
    pub fn last_record_hash(&self) -> Hash32 {
        self.last_record_hash
    }

    /// Ajoute l'enregistrement d'un bloc déjà appliqué à l'état
    /// (`block.state_root` doit être la racine obtenue après application).
    pub fn append(&mut self, block: &Block) -> Result<(), StateError> {
        let block_hash = block.hash();
        let record = JournalRecord {
            height: block.height,
            prev_hash: self.last_record_hash,
            block_hash,
            block: block.clone(),
            state_root: block.state_root,
            record_hash: compute_record_hash(self.last_record_hash, block_hash, block.state_root),
        };
        let bytes = maillon_crypto::canonical_encode(&record)?;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(Self::journal_path(&self.dir))?;
        file.write_all(&(bytes.len() as u32).to_le_bytes())?;
        file.write_all(&bytes)?;
        file.flush()?;
        self.records += 1;
        self.last_record_hash = record.record_hash;
        Ok(())
    }
}

/// Lit et vérifie la chaîne complète du fichier journal.
///
/// Rejette : longueur non alignée, encodage non canonique, `record_hash`
/// faux, chaînage rompu, `block_hash` faux, hauteurs non consécutives.
pub fn read_journal_records(path: &Path) -> Result<Vec<JournalRecord>, StateError> {
    let raw = std::fs::read(path)?;
    let mut records = Vec::new();
    let mut offset = 0usize;
    let mut prev_record_hash = Hash32::ZERO;
    let mut expected_height = 1u64;

    while offset < raw.len() {
        if raw.len() - offset < 4 {
            return Err(StateError::CorruptedJournal(
                "fin de fichier tronquée (préfixe de longueur incomplet)".into(),
            ));
        }
        let len = u32::from_le_bytes(raw[offset..offset + 4].try_into().expect("4 octets")) as usize;
        offset += 4;
        if len == 0 || raw.len() - offset < len {
            return Err(StateError::CorruptedJournal(format!(
                "enregistrement {} tronqué (longueur annoncée {len})",
                records.len()
            )));
        }
        let record: JournalRecord = maillon_crypto::canonical_decode(&raw[offset..offset + len])
            .map_err(|e| {
                StateError::CorruptedJournal(format!(
                    "enregistrement {} non canonique : {e}",
                    records.len()
                ))
            })?;
        offset += len;

        // Chaînage des enregistrements.
        if record.prev_hash != prev_record_hash {
            return Err(StateError::CorruptedJournal(format!(
                "chaînage rompu à l'enregistrement {} : prev_hash inattendu",
                records.len()
            )));
        }
        // Hash d'enregistrement.
        let recomputed = compute_record_hash(record.prev_hash, record.block_hash, record.state_root);
        if recomputed != record.record_hash {
            return Err(StateError::CorruptedJournal(format!(
                "record_hash invalide à l'enregistrement {}",
                records.len()
            )));
        }
        // Hash de bloc et hauteurs consécutives.
        if record.block.hash() != record.block_hash {
            return Err(StateError::CorruptedJournal(format!(
                "block_hash invalide à l'enregistrement {}",
                records.len()
            )));
        }
        if record.height != expected_height {
            return Err(StateError::CorruptedJournal(format!(
                "hauteur non consécutive à l'enregistrement {} : attendu {expected_height}",
                records.len()
            )));
        }
        prev_record_hash = record.record_hash;
        expected_height += 1;
        records.push(record);
    }
    Ok(records)
}

/// Données du snapshot : état complet + racine engagée.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SnapshotData {
    state_root: Hash32,
    state: State,
}

/// Écrit un snapshot de manière atomique (fichier temporaire + `rename`).
pub fn write_snapshot(dir: &Path, state: &State) -> Result<(), StateError> {
    let journal_dir = Journal::dir_of(dir);
    std::fs::create_dir_all(&journal_dir)?;
    let data = SnapshotData {
        state_root: state.state_root().0,
        state: state.clone(),
    };
    let bytes = maillon_crypto::canonical_encode(&data)?;
    let tmp = journal_dir.join(format!("{SNAPSHOT_FILE_NAME}.tmp"));
    let dst = journal_dir.join(SNAPSHOT_FILE_NAME);
    {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(&bytes)?;
        file.flush()?;
    }
    std::fs::rename(&tmp, &dst)?;
    Ok(())
}

/// Reprise à froid : rejoue intégralement le journal en vérifiant chaque
/// enregistrement (hash, chaînage, signature de bloc, racine d'état), puis
/// confronte le snapshot s'il existe.
///
/// Renvoie l'état rejoué et un [`Journal`] prêt à continuer l'écriture.
pub fn open_and_verify<A: PayloadApplier>(
    dir: &Path,
    trusted_keys: &BTreeMap<Hash32, PublicKey>,
    applier: &A,
) -> Result<(State, Journal), StateError> {
    let journal_dir = Journal::dir_of(dir);
    let journal_path = journal_dir.join(JOURNAL_FILE_NAME);
    let snapshot_path = journal_dir.join(SNAPSHOT_FILE_NAME);

    if !journal_path.exists() {
        if snapshot_path.exists() {
            return Err(StateError::CorruptedJournal(
                "snapshot présent sans journal : impossible de rejouer la chaîne".into(),
            ));
        }
        let journal = Journal::create(dir)?;
        return Ok((State::genesis(), journal));
    }

    let records = read_journal_records(&journal_path)?;

    // Rejeu complet depuis la genesis.
    let mut state = State::genesis();
    for record in &records {
        let signer = trusted_keys
            .get(&record.block.signer)
            .ok_or_else(|| StateError::UnknownSigner(record.block.signer.to_string()))?;
        state.verify_and_apply(&record.block, signer, applier)?;
        if state.state_root().0 != record.state_root {
            return Err(StateError::CorruptedJournal(format!(
                "racine d'état incohérente au bloc {}",
                record.height
            )));
        }
    }

    // Le snapshot ne fait foi que s'il correspond exactement au rejeu.
    if snapshot_path.exists() {
        let bytes = std::fs::read(&snapshot_path)?;
        let snapshot: SnapshotData = maillon_crypto::canonical_decode(&bytes).map_err(|e| {
            StateError::SnapshotMismatch(format!("snapshot non canonique : {e}"))
        })?;
        if snapshot.state_root != state.state_root().0 {
            return Err(StateError::SnapshotMismatch(format!(
                "racine du snapshot {root} != racine rejouée {replayed}",
                root = snapshot.state_root,
                replayed = state.state_root().0
            )));
        }
        if snapshot.state != state {
            return Err(StateError::SnapshotMismatch(
                "l'état du snapshot diffère de l'état rejoué".into(),
            ));
        }
    }

    let last = records.last().map(|r| r.record_hash).unwrap_or(Hash32::ZERO);
    let journal = Journal {
        dir: dir.to_path_buf(),
        records: records.len(),
        last_record_hash: last,
    };
    Ok((state, journal))
}
