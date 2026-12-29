//! Harnais BFT local (benchmark isolé du schéma ; le runtime Malachite réel
//! est exécuté à part, voir `runtime/tests/network_p1.rs`).
//!
//! Ce harnais simule une chaîne de consensus :
//! - chaque bloc est proposé par un validateur qui **signe son en-tête** avec ML-DSA-65 ;
//! - chaque validateur émet un vote `Prevote` puis un vote `Precommit`, signés
//!   ML-DSA-65, sur le hachage d'en-tête ;
//! - tous les votes sont vérifiés par tous les validateurs participants (maillage complet) ;
//! - un bloc est **finalisé** lorsque quorum est atteint (3/4 pour 4 validateurs,
//!   5/7 pour 7 validateurs — règle Malachite/CometBFT `quorum = n - (n-1)/3`).
//!
//! Seul le **schéma de signature** est branché sur le trait Malachite réel
//! `SigningScheme` (voir `scheme::MlDsa65Scheme`) ; les étapes de consensus
//! (proposition, prevote, precommit, quorum, finalisation) sont mimétiques et
//! explicitement nommées ci-dessous.

use std::time::{Duration, Instant};

use blake3::Hasher;

use crate::scheme::{MlDsa65Scheme, MlDsaPrivateKey, MlDsaPublicKey, MLDSA65_PRIVATE_SEED_LEN};
use malachitebft_core_types::SigningScheme;

/// Type de vote (sémantique Malachite/Tendermint).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoteType {
    Prevote,
    Precommit,
}

/// Transaction factice (payload déterministe).
#[derive(Clone, Debug)]
pub struct Tx {
    pub id: u64,
    pub payload: [u8; 64],
}

impl Tx {
    pub fn new(height: u64, index: u64) -> Self {
        let mut payload = [0u8; 64];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = ((height as usize * 31 + index as usize * 7 + i) & 0xff) as u8;
        }
        Tx { id: height * 1000 + index, payload }
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(72);
        b.extend_from_slice(&self.id.to_le_bytes());
        b.extend_from_slice(&self.payload);
        b
    }
}

/// En-tête de bloc (sémantique Malachite : height / prev / value).
#[derive(Clone, Debug)]
pub struct Header {
    pub height: u64,
    pub prev_hash: [u8; 32],
    pub txs_root: [u8; 32],
    pub proposer_id: u32,
    pub timestamp_ms: u64,
}

impl Header {
    /// Octets canoniques signés par le proposeur.
    pub fn to_sign_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(96);
        b.extend_from_slice(b"LEMAILLON-HEADER-v1");
        b.extend_from_slice(&self.height.to_le_bytes());
        b.extend_from_slice(&self.prev_hash);
        b.extend_from_slice(&self.txs_root);
        b.extend_from_slice(&self.proposer_id.to_le_bytes());
        b.extend_from_slice(&self.timestamp_ms.to_le_bytes());
        b
    }
}

/// En-tête signé par le proposeur.
#[derive(Clone, Debug)]
pub struct SignedHeader {
    pub header: Header,
    pub signature: Vec<u8>,
}

impl SignedHeader {
    /// Taille filaire : octets canoniques + signature ML-DSA-65 (3309).
    pub fn wire_size(&self) -> usize {
        self.header.to_sign_bytes().len() + self.signature.len()
    }
}

/// Vote (Prevote/Precommit) sur le hachage de l'en-tête proposé.
#[derive(Clone, Copy, Debug)]
pub struct Vote {
    pub height: u64,
    pub round: u32,
    pub vote_type: VoteType,
    pub block_hash: [u8; 32],
    pub validator_id: u32,
}

impl Vote {
    /// Octets canoniques signés par le votant.
    pub fn to_sign_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(64);
        b.extend_from_slice(b"LEMAILLON-VOTE-v1");
        b.extend_from_slice(&self.height.to_le_bytes());
        b.extend_from_slice(&self.round.to_le_bytes());
        b.push(match self.vote_type {
            VoteType::Prevote => 0,
            VoteType::Precommit => 1,
        });
        b.extend_from_slice(&self.block_hash);
        b.extend_from_slice(&self.validator_id.to_le_bytes());
        b
    }
}

/// Vote signé.
#[derive(Clone, Debug)]
pub struct SignedVote {
    pub vote: Vote,
    pub signature: Vec<u8>,
}

impl SignedVote {
    /// Taille filaire : octets canoniques + signature ML-DSA-65 (3309).
    pub fn wire_size(&self) -> usize {
        self.vote.to_sign_bytes().len() + self.signature.len()
    }
}

/// Validateurs : clés déterministes dérivées d'une graine par validateur.
pub struct Validator {
    pub id: u32,
    pub sk: MlDsaPrivateKey,
    pub pk: MlDsaPublicKey,
}

impl Validator {
    /// Clé déterministe : graine = BLAKE3("LEMAILLON-P1-MLDSA65-VALIDATOR-{id}").
    pub fn from_deterministic_seed(id: u32) -> Self {
        let mut hasher = Hasher::new();
        hasher.update(format!("LEMAILLON-P1-MLDSA65-VALIDATOR-{id}").as_bytes());
        let seed = hasher.finalize();
        let seed_bytes: [u8; 32] = *seed.as_bytes();
        let sk = MlDsaPrivateKey::from_seed(&seed_bytes).expect("graine 32 octets valide");
        let pk = sk.public_key();
        assert_eq!(seed_bytes.len(), MLDSA65_PRIVATE_SEED_LEN);
        Validator { id, sk, pk }
    }
}

/// Ensemble de validateurs avec quorum Malachite (2f+1 : quorum = n - (n-1)/3).
pub struct ValidatorSet {
    pub validators: Vec<Validator>,
    pub quorum: usize,
}

impl ValidatorSet {
    /// Quorum BFT standard : pour n=4 -> 3, pour n=7 -> 5.
    pub fn quorum_for(n: usize) -> usize {
        n - (n - 1) / 3
    }

    pub fn generate(n: usize) -> Self {
        let validators = (0..n as u32).map(Validator::from_deterministic_seed).collect();
        let quorum = Self::quorum_for(n);
        ValidatorSet { validators, quorum }
    }
}

/// Hachage d'un en-tête (identifiant de la valeur proposée).
pub fn header_hash(header: &Header) -> [u8; 32] {
    *blake3::hash(&header.to_sign_bytes()).as_bytes()
}

/// Racine des transactions d'un bloc.
pub fn txs_root(txs: &[Tx]) -> [u8; 32] {
    let mut hasher = Hasher::new();
    for tx in txs {
        hasher.update(&tx.to_bytes());
    }
    *hasher.finalize().as_bytes()
}

fn make_txs(height: u64, count: usize) -> Vec<Tx> {
    (0..count as u64).map(|i| Tx::new(height, i)).collect()
}

/// Mesure agrégée : moyenne, p95, nombre d'échantillons.
#[derive(Clone, Debug)]
pub struct Metrics {
    pub mean_us: f64,
    pub p95_us: f64,
    pub n: usize,
}

fn metrics(samples: &[Duration]) -> Metrics {
    let n = samples.len();
    let mut us: Vec<f64> = samples.iter().map(|d| d.as_nanos() as f64 / 1_000.0).collect();
    if n == 0 {
        return Metrics { mean_us: 0.0, p95_us: 0.0, n: 0 };
    }
    let mean = us.iter().sum::<f64>() / n as f64;
    us.sort_by(|a, b| a.partial_cmp(b).expect("pas de NaN"));
    let idx = ((n as f64 * 0.95).ceil() as usize).max(1) - 1;
    Metrics { mean_us: mean, p95_us: us[idx], n }
}

/// Rapport d'une exécution de harnais (configuration de réseau donnée).
#[derive(Clone, Debug)]
pub struct RunReport {
    pub validators: usize,
    pub honest_validators: usize,
    pub quorum: usize,
    pub blocks_attempted: usize,
    pub blocks_finalized: usize,
    /// Temps de signature ML-DSA-65 (en-têtes + votes).
    pub sign: Metrics,
    /// Vérifications ML-DSA-65 (maillage complet : chaque vote vérifié par chaque validateur).
    pub verify: Metrics,
    /// Finalité par bloc (cycle proposition -> prevote -> precommit -> quorum).
    pub block_finality: Metrics,
    pub signature_len: usize,
    pub public_key_len: usize,
    pub private_seed_len: usize,
    /// Taille filaire d'un vote signé (message canonique + signature 3309).
    pub vote_wire_size: usize,
    /// Taille filaire d'un en-tête signé par le proposeur.
    pub signed_header_size: usize,
    pub prevotes_signed: usize,
    pub precommits_signed: usize,
    pub header_signatures: usize,
    pub signatures_verified: usize,
}

/// Exécute le harnais : `blocks` blocs sur un réseau de `validators` validateurs,
/// dont les `honest` premiers participent (signent et vérifient).
///
/// Panique si une signature légitime est rejetée (preuve d'intégrité du harnais).
/// Les blocs ne sont finalisés que si quorum est atteint ; avec `honest < quorum`
/// aucun bloc n'est finalisé (cas négatif).
pub fn run_network(validators: usize, blocks: usize, honest: usize) -> RunReport {
    assert!(honest >= 1 && honest <= validators);
    let quorum = ValidatorSet::quorum_for(validators);
    let set = ValidatorSet::generate(validators);
    let txs_per_block = 8;

    let genesis: [u8; 32] = *blake3::hash(b"LEMAILLON-P1-GENESIS").as_bytes();
    let mut prev_hash = genesis;

    let mut sign_samples: Vec<Duration> = Vec::new();
    let mut verify_samples: Vec<Duration> = Vec::new();
    let mut finality_samples: Vec<Duration> = Vec::new();

    let mut finalized = 0;
    let mut prevotes_signed = 0;
    let mut precommits_signed = 0;
    let mut header_signatures = 0;
    let mut signatures_verified = 0;

    // Mesures de tailles (prises sur le premier bloc).
    let mut vote_wire_size = 0;
    let mut signed_header_size = 0;
    let mut signature_len = 0;
    let mut public_key_len = 0;
    let mut private_seed_len = 0;

    for height in 1..=blocks as u64 {
        let t_block = Instant::now();
        let proposer_idx = ((height - 1) % validators as u64) as usize;
        let proposer_honest = proposer_idx < honest;

        // --- Étape 1 : proposition + signature de l'en-tête par le proposeur.
        let txs = make_txs(height, txs_per_block);
        let header = Header {
            height,
            prev_hash,
            txs_root: txs_root(&txs),
            proposer_id: set.validators[proposer_idx].id,
            timestamp_ms: 0, // déterministe
        };
        let block_hash = header_hash(&header);
        let header_msg = header.to_sign_bytes();

        let mut signed_header: Option<SignedHeader> = None;
        if proposer_honest {
            let t = Instant::now();
            let sig = set.validators[proposer_idx].sk.sign(&header_msg).expect("signature en-tête");
            sign_samples.push(t.elapsed());
            signed_header = Some(SignedHeader { header: header.clone(), signature: sig });
            header_signatures += 1;
            signature_len = signed_header.as_ref().unwrap().signature.len();
            signed_header_size = signed_header.as_ref().unwrap().wire_size();
            public_key_len = set.validators[proposer_idx].pk.as_bytes().len();
            private_seed_len = set.validators[proposer_idx].sk.to_seed().len();
        }

        // --- Étape 2 : prevote + precommit signés par chaque validateur honnête.
        let mut sign_votes = |vote_type: VoteType| -> Vec<SignedVote> {
            let mut out = Vec::with_capacity(honest);
            for i in 0..honest {
                let vote = Vote {
                    height,
                    round: 0,
                    vote_type,
                    block_hash,
                    validator_id: set.validators[i].id,
                };
                let msg = vote.to_sign_bytes();
                let t = Instant::now();
                let sig = set.validators[i].sk.sign(&msg).expect("signature vote");
                sign_samples.push(t.elapsed());
                if vote_wire_size == 0 {
                    vote_wire_size = msg.len() + sig.len();
                }
                out.push(SignedVote { vote, signature: sig });
            }
            out
        };
        let prevotes = sign_votes(VoteType::Prevote);
        let precommits = sign_votes(VoteType::Precommit);
        prevotes_signed += prevotes.len();
        precommits_signed += precommits.len();

        // --- Étape 3 : vérification (maillage complet) : chaque validateur honnête
        //     vérifie chaque vote reçu et l'en-tête signé du proposeur.
        for batch in [&prevotes, &precommits] {
            for sv in batch {
                let msg = sv.vote.to_sign_bytes();
                let pk = &set.validators[sv.vote.validator_id as usize].pk;
                for _ in 0..honest {
                    let t = Instant::now();
                    let ok = pk.verify(
                        &msg,
                        &MlDsa65Scheme::decode_signature(&sv.signature).expect("longueur ML-DSA-65"),
                    );
                    verify_samples.push(t.elapsed());
                    assert!(ok, "signature légitime rejetée (validateur {})", sv.vote.validator_id);
                    signatures_verified += 1;
                }
            }
        }
        if let Some(sh) = &signed_header {
            let msg = sh.header.to_sign_bytes();
            let pk = &set.validators[sh.header.proposer_id as usize].pk;
            for _ in 0..honest {
                let t = Instant::now();
                let ok = pk.verify(
                    &msg,
                    &MlDsa65Scheme::decode_signature(&sh.signature).expect("longueur ML-DSA-65"),
                );
                verify_samples.push(t.elapsed());
                assert!(ok, "en-tête légitime rejeté");
                signatures_verified += 1;
            }
        }

        // --- Étape 4 : quorum + finalisation.
        if proposer_honest
            && signed_header.is_some()
            && prevotes.len() >= quorum
            && precommits.len() >= quorum
        {
            finalized += 1;
            prev_hash = block_hash;
        }
        finality_samples.push(t_block.elapsed());
    }

    RunReport {
        validators,
        honest_validators: honest,
        quorum,
        blocks_attempted: blocks,
        blocks_finalized: finalized,
        sign: metrics(&sign_samples),
        verify: metrics(&verify_samples),
        block_finality: metrics(&finality_samples),
        signature_len,
        public_key_len,
        private_seed_len,
        vote_wire_size,
        signed_header_size,
        prevotes_signed,
        precommits_signed,
        header_signatures,
        signatures_verified,
    }
}

/// Petit pont interne : décode les octets filaires vers le type `Signature`
/// du trait Malachite via `MlDsa65Scheme::decode_signature` (utilisé dans les vérifications ci-dessus).

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quorum_matches_bft_rule() {
        assert_eq!(ValidatorSet::quorum_for(4), 3);
        assert_eq!(ValidatorSet::quorum_for(7), 5);
    }

    #[test]
    fn four_validators_finalize_twenty_blocks() {
        let r = run_network(4, 20, 4);
        assert_eq!(r.blocks_finalized, 20);
        assert_eq!(r.quorum, 3);
        assert_eq!(r.signature_len, 3309);
        assert_eq!(r.public_key_len, 1952);
        assert_eq!(r.header_signatures, 20);
        assert_eq!(r.prevotes_signed, 80);
        assert_eq!(r.precommits_signed, 80);
        assert!(r.signatures_verified >= 80 * 4 + 20 * 4);
    }

    #[test]
    fn seven_validators_finalize_twenty_blocks() {
        let r = run_network(7, 20, 7);
        assert_eq!(r.blocks_finalized, 20);
        assert_eq!(r.quorum, 5);
        assert_eq!(r.prevotes_signed, 140);
        assert_eq!(r.precommits_signed, 140);
    }

    #[test]
    fn not_enough_honest_validators_blocks_finalization() {
        let r = run_network(4, 20, 2); // 2 < quorum 3
        assert_eq!(r.blocks_finalized, 0, "sans quorum, aucun bloc finalisé");
    }
}
