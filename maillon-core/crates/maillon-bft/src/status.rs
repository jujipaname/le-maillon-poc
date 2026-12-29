//! État publié par chaque nœud BFT (écrit atomiquement après chaque hauteur
//! décidée) : noyau d'état appliqué, totaux, conservation, déduplication,
//! preuves de Merkle et horodatages de décision (finalité).

use std::path::Path;

/// État publié d'un nœud.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NodeStatus {
    /// Mode d'exécution.
    pub mode: String,
    /// Scénario exécuté.
    pub scenario: String,
    /// Moniker du nœud.
    pub node: String,
    /// Index du nœud dans le testnet.
    pub index: usize,
    /// Dernière hauteur BFT décidée et appliquée par ce nœud.
    pub height: u64,
    /// Racine du noyau d'état (BLAKE3 canonique).
    pub state_root: String,
    /// Total Wh injectés.
    pub wh_in_total: u64,
    /// Total Wh sortis.
    pub wh_out_total: u64,
    /// Wh stockés.
    pub stored_wh: u64,
    /// Conservation stricte vérifiée.
    pub conservation_ok: bool,
    /// Lots appliqués (payloads décidés valides).
    pub batches_applied: u64,
    /// Payloads décidés refusés par le noyau (doit rester 0).
    pub batches_rejected: u64,
    /// Deltas ignorés par déduplication idempotente.
    pub duplicates_ignored: u64,
    /// Preuves d'inclusion Merkle vérifiées contre les lots décidés.
    pub merkle_proofs_verified: u64,
    /// Octets de payload cumulés (lots décidés).
    pub total_payload_bytes: u64,
    /// Horodatage (epoch ms) de chaque hauteur décidée (index 0 = hauteur 1).
    pub decided_at_ms: Vec<u64>,
    /// Horodatage de la dernière écriture.
    pub updated_at_ms: u64,
}

impl NodeStatus {
    /// État initial d'un nœud.
    pub fn new(node: &str, index: usize) -> NodeStatus {
        NodeStatus {
            mode: "village-bft".to_string(),
            scenario: "energy_microgrid".to_string(),
            node: node.to_string(),
            index,
            height: 0,
            state_root: maillon_state::State::genesis().state_root().0.to_string(),
            wh_in_total: 0,
            wh_out_total: 0,
            stored_wh: 0,
            conservation_ok: true,
            batches_applied: 0,
            batches_rejected: 0,
            duplicates_ignored: 0,
            merkle_proofs_verified: 0,
            total_payload_bytes: 0,
            decided_at_ms: Vec::new(),
            updated_at_ms: 0,
        }
    }

    /// Octets moyens d'un payload décidé.
    pub fn avg_payload_bytes(&self) -> u64 {
        if self.batches_applied > 0 {
            self.total_payload_bytes / self.batches_applied
        } else {
            0
        }
    }

    /// Écrit l'état de manière atomique (`tmp` + `rename`).
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self)?)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Lit un état publié.
    pub fn load(path: &Path) -> std::io::Result<NodeStatus> {
        let bytes = std::fs::read(path)?;
        serde_json::from_slice(&bytes).map_err(std::io::Error::other)
    }
}

/// Horodatage epoch en millisecondes.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
