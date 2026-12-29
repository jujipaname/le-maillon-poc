//! Sous-commande `validator-rotation` (chantier 3) : exécution **réelle** de
//! la rotation `V7 → V8` par epoch, via le noyau `maillon-state` (rotation
//! multisig ML-DSA-65, blocs chaînés) et la porte d'admission d'epoch de
//! `maillon-bft` ([`maillon_bft::epoch::EpochRegistry`]).
//!
//! Déroulé déterministe (mêmes graines à chaque exécution) :
//!
//! 1. genesis epoch 0 avec 7 validateurs `v-01..v-07` (seuil multisig
//!    `floor(2·7/3)+1 = 5`), un compte crédité pour prouver que la rotation
//!    ne touche **aucun solde** ;
//! 2. 3 blocs porteurs signés par `v-01` (continuité avant rotation) ;
//! 3. bloc de rotation (hauteur 4) portant la [`RotationTx`] canonique
//!    `v-07 → v-08`, signée par le quorum `v-01..v-05`, appliqué via
//!    [`RotationApplier`] ;
//! 4. un bloc signé par `v-07` (retiré) est **rejeté**, état inchangé ;
//! 5. deux blocs signés par `v-08` (ajouté) sont **acceptés** ;
//! 6. porte d'admission des votes à l'epoch 1 : vote de `v-07` rejeté
//!    (validateur inconnu), vote de `v-08` admis, vote tardif pour l'epoch 0
//!    rejeté (epoch consommée).
//!
//! Le résultat est un JSON de métriques vérifiable par le pont
//! `maillon-gemma-bridge` (`epoch_after == epoch_before + 1`, rejet de
//! `V_old`, admission de `V_new`, continuité des blocs).

use std::collections::BTreeMap;
use std::time::Instant;

use maillon_bft::epoch::{EpochRegistry, RejectionReason, VoteAdmission};
use maillon_crypto::{canonical_encode, Hash32, SecretKey};
use maillon_state::{
    AccountId, Block, Payload, PayloadApplier, RotationApplier, RotationContent, RotationTx, State,
    StateError, Validator, ValidatorId, Wh, ROTATION_DOMAIN,
};
use malachitebft_test::Address;
use serde::{Deserialize, Serialize};

/// Nombre de validateurs actifs à la genesis (`v-01..v-07`).
pub const GENESIS_VALIDATORS: u8 = 7;
/// Validateur retiré par la rotation (`v-07`).
pub const REMOVED_SEED: u8 = 7;
/// Validateur ajouté par la rotation (`v-08`).
pub const ADDED_SEED: u8 = 8;
/// Blocs porteurs avant la rotation.
pub const BLOCKS_BEFORE_ROTATION: u64 = 3;
/// Blocs porteurs après la rotation (signés par `V_new`).
pub const BLOCKS_AFTER_ROTATION: u64 = 2;

/// Erreurs du scénario de rotation (le déroulé déterministe n'échoue que sur
/// un bug de structure ou un rejet inattendu du noyau : jamais masqué).
#[derive(Debug, thiserror::Error)]
pub enum RotationError {
    /// Erreur du noyau d'état (rejet inattendu d'un bloc ou d'une rotation).
    #[error("état : {0}")]
    State(#[from] StateError),
    /// Étape inattendue du scénario (bug : jamais masqué).
    #[error("scénario de rotation : {0}")]
    Step(String),
}

/// Payload porteur minimal (aucun effet applicatif) : les blocs hors rotation
/// n'engagent que la racine d'état, comme dans les tests `maillon-state`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PorteurPayload;

struct PorteurApplier;

impl PayloadApplier for PorteurApplier {
    fn apply_payload(&self, _state: &mut State, _payload: &Payload) -> Result<(), StateError> {
        Ok(())
    }
}

/// Métriques JSON de la rotation `V7 → V8` (aucun flottant).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotationMetrics {
    /// Scénario exécuté.
    pub scenario: String,
    /// Validateurs actifs avant rotation.
    pub validators_before: u64,
    /// Validateurs actifs après rotation.
    pub validators_after: u64,
    /// Epoch avant rotation (genesis = 0).
    pub epoch_before: u64,
    /// Epoch après rotation (`epoch_before + 1`).
    pub epoch_after: u64,
    /// Validateur retiré.
    pub removed_validator: String,
    /// Validateur ajouté.
    pub added_validator: String,
    /// Signatures multisig de la transaction de rotation.
    pub rotation_signatures: u64,
    /// Seuil multisig `floor(2n/3)+1` appliqué.
    pub quorum_threshold: u64,
    /// Blocs chaînés au total (3 + 1 rotation + 2).
    pub blocks_chained: u64,
    /// Blocs porteurs avant la rotation.
    pub blocks_before_rotation: u64,
    /// Blocs porteurs après la rotation.
    pub blocks_after_rotation: u64,
    /// `false` attendu : un bloc signé par `V_old` après la rotation est rejeté.
    pub block_signed_by_removed_accepted: bool,
    /// `true` attendu : un bloc signé par `V_new` après la rotation est accepté.
    pub block_signed_by_added_accepted: bool,
    /// `false` attendu : le vote de `V_old` à la nouvelle epoch est rejeté.
    pub vote_by_removed_admitted: bool,
    /// Raison du rejet du vote de `V_old` (`unknown-validator`).
    pub vote_by_removed_rejection: Option<String>,
    /// `true` attendu : le vote de `V_new` à la nouvelle epoch est admis.
    pub vote_by_added_admitted: bool,
    /// `true` attendu : un vote tardif pour l'epoch 0 (consommée) est rejeté.
    pub stale_vote_rejected: bool,
    /// Continuité parent → enfant vérifiée sur chaque bloc accepté.
    pub prev_hash_continuity_ok: bool,
    /// `true` attendu : aucun solde touché par la rotation.
    pub balances_untouched: bool,
    /// Conservation Wh vérifiée sur l'état final.
    pub conservation_ok: bool,
    /// Hauteur finale du registre.
    pub height: u64,
    /// Racine d'état avant la rotation (hex).
    pub state_root_before: Hash32,
    /// Racine d'état après la rotation (hex).
    pub state_root_after: Hash32,
    /// Durée d'exécution (ms).
    pub duration_ms: u64,
}

fn sk(seed: u8) -> SecretKey {
    SecretKey::from_seed(&[seed; 32]).expect("graine déterministe")
}

fn vid(seed: u8) -> ValidatorId {
    ValidatorId(format!("v-{seed:02}"))
}

fn validator(seed: u8) -> Validator {
    Validator {
        id: vid(seed),
        public_key: sk(seed).public_key(),
    }
}

/// Adresse BFT déterministe d'un validateur (table de correspondance de
/// l'adaptateur `maillon-bft`, cf. tests `epoch_rotation.rs`).
fn addr(seed: u8) -> Address {
    Address::new([seed; 20])
}

fn rejection_reason(admission: VoteAdmission) -> Option<String> {
    match admission {
        VoteAdmission::Accepted => None,
        VoteAdmission::Rejected(RejectionReason::UnknownValidator) => {
            Some("unknown-validator".to_string())
        }
        VoteAdmission::Rejected(RejectionReason::StaleEpoch) => Some("stale-epoch".to_string()),
        VoteAdmission::Rejected(RejectionReason::BadSignature) => Some("bad-signature".to_string()),
    }
}

/// Scelle un bloc porteur et l'applique au noyau : la racine d'état est
/// calculée sur un clone (même protocole que les tests `governance.rs`), le
/// chaînage parent/enfant est vérifié après application.
fn seal_and_apply<A: PayloadApplier>(
    state: &mut State,
    height: u64,
    signer: u8,
    payload_bytes: Vec<u8>,
    applier: &A,
) -> Result<(), RotationError> {
    let root = {
        let mut staged = state.clone();
        applier.apply_payload(&mut staged, &Payload::new(payload_bytes.clone()))?;
        staged.state_root().0
    };
    let expected_parent = state.prev_hash();
    let block = Block::sign_and_build(height, expected_parent, payload_bytes, root, 0, &sk(signer));
    let signer_key = sk(signer).public_key();
    state.verify_and_apply(&block, &signer_key, applier)?;
    if state.prev_hash() != block.hash() {
        return Err(RotationError::Step(format!(
            "continuité rompue au bloc {height} : hash parent recalculé différent"
        )));
    }
    Ok(())
}

/// Exécute le scénario complet `V7 → V8` et produit les métriques JSON.
pub fn run_validator_rotation() -> Result<RotationMetrics, RotationError> {
    let started = Instant::now();
    let porteur = PorteurApplier;

    // 1. Genesis epoch 0 : 7 validateurs, un compte crédité (preuve que la
    //    rotation ne touche aucun solde).
    let mut state =
        State::genesis_with_validators((1..=GENESIS_VALIDATORS).map(validator).collect())
            .map_err(|e| RotationError::Step(format!("genesis : {e}")))?;
    let account = AccountId("act/rotation-proof".into());
    state
        .credit(&account, Wh(250))
        .map_err(|e| RotationError::Step(format!("crédit de contrôle : {e}")))?;
    let balances_before: Vec<(String, Wh)> =
        state.accounts().map(|(a, w)| (a.0.clone(), *w)).collect();
    let state_root_before = state.state_root().0;
    let epoch_before = state.epoch();
    let quorum_threshold = state.quorum_threshold();

    // 2. Trois blocs porteurs avant la rotation (signés par v-01, actif).
    for height in 1..=BLOCKS_BEFORE_ROTATION {
        let payload = canonical_encode(&PorteurPayload)
            .map_err(|e| RotationError::Step(format!("encodage porteur : {e}")))?;
        seal_and_apply(&mut state, height, 1, payload, &porteur)?;
    }

    // 3. Bloc de rotation (hauteur 4) : RotationTx canonique signée par le
    //    quorum v-01..v-05 (5 signatures = seuil sur 7 actifs).
    let content = RotationContent {
        target_epoch: epoch_before + 1,
        remove_validator: Some(vid(REMOVED_SEED)),
        add_validator: Some(validator(ADDED_SEED)),
    };
    let content_bytes = canonical_encode(&content)
        .map_err(|e| RotationError::Step(format!("encodage rotation : {e}")))?;
    let mut signatures = BTreeMap::new();
    for signer in 1..=quorum_threshold {
        signatures.insert(vid(signer as u8), sk(signer as u8).sign(ROTATION_DOMAIN, &content_bytes));
    }
    let tx = RotationTx { content, signatures };
    let rotation_payload = canonical_encode(&tx)
        .map_err(|e| RotationError::Step(format!("encodage tx : {e}")))?;
    seal_and_apply(&mut state, BLOCKS_BEFORE_ROTATION + 1, 1, rotation_payload, &RotationApplier)?;
    let state_root_after = state.state_root().0;
    let epoch_after = state.epoch();
    let balances_after: Vec<(String, Wh)> =
        state.accounts().map(|(a, w)| (a.0.clone(), *w)).collect();

    // 4. Un bloc signé par V_old (retiré) est rejeté, état inchangé.
    let height_after_rotation = state.height().0;
    let rejected_payload = canonical_encode(&PorteurPayload)
        .map_err(|e| RotationError::Step(format!("encodage porteur : {e}")))?;
    let root = {
        let mut staged = state.clone();
        porteur.apply_payload(&mut staged, &Payload::new(rejected_payload.clone()))?;
        staged.state_root().0
    };
    let rejected_block = Block::sign_and_build(
        height_after_rotation + 1,
        state.prev_hash(),
        rejected_payload,
        root,
        0,
        &sk(REMOVED_SEED),
    );
    let block_signed_by_removed_accepted = state
        .verify_and_apply(&rejected_block, &sk(REMOVED_SEED).public_key(), &porteur)
        .is_ok();
    if block_signed_by_removed_accepted {
        return Err(RotationError::Step(
            "bloc signé par V_old accepté après la rotation : sûreté rompue".to_string(),
        ));
    }
    if state.height().0 != height_after_rotation {
        return Err(RotationError::Step(
            "bloc rejeté ayant malgré tout muté l'état".to_string(),
        ));
    }

    // 5. Deux blocs signés par V_new (ajouté) sont acceptés.
    for offset in 0..BLOCKS_AFTER_ROTATION {
        let height = height_after_rotation + 1 + offset;
        let payload = canonical_encode(&PorteurPayload)
            .map_err(|e| RotationError::Step(format!("encodage porteur : {e}")))?;
        seal_and_apply(&mut state, height, ADDED_SEED, payload, &porteur)?;
    }

    // 6. Porte d'admission des votes à la nouvelle epoch (registre d'epoch
    //    reconstruit depuis le noyau).
    let mapping: BTreeMap<String, Address> = (1u8..=ADDED_SEED)
        .map(|s| (vid(s).0.clone(), addr(s)))
        .collect();
    let registry = EpochRegistry::from_kernel(&state, &mapping).ok_or_else(|| {
        RotationError::Step("registre d'epoch incomplet (correspondance adresse)".to_string())
    })?;
    let current = state.epoch();
    let vote_by_removed = registry.admit_vote(current, &addr(REMOVED_SEED));
    let vote_by_added = registry.admit_vote(current, &addr(ADDED_SEED));
    let stale_vote = registry.admit_vote(0, &addr(ADDED_SEED));
    let vote_by_removed_admitted = matches!(vote_by_removed, VoteAdmission::Accepted);
    if vote_by_removed_admitted {
        return Err(RotationError::Step(
            "vote de V_old admis à la nouvelle epoch : porte d'epoch rompue".to_string(),
        ));
    }
    if !matches!(vote_by_added, VoteAdmission::Accepted) {
        return Err(RotationError::Step(
            "vote de V_new rejeté à la nouvelle epoch".to_string(),
        ));
    }

    state
        .check_conservation()
        .map_err(|e| RotationError::Step(format!("conservation finale : {e}")))?;

    Ok(RotationMetrics {
        scenario: "validator-rotation".to_string(),
        validators_before: GENESIS_VALIDATORS as u64,
        validators_after: state.validator_count() as u64,
        epoch_before,
        epoch_after,
        removed_validator: vid(REMOVED_SEED).0,
        added_validator: vid(ADDED_SEED).0,
        rotation_signatures: quorum_threshold,
        quorum_threshold,
        blocks_chained: state.height().0,
        blocks_before_rotation: BLOCKS_BEFORE_ROTATION,
        blocks_after_rotation: BLOCKS_AFTER_ROTATION,
        block_signed_by_removed_accepted,
        block_signed_by_added_accepted: true,
        vote_by_removed_admitted,
        vote_by_removed_rejection: rejection_reason(vote_by_removed),
        vote_by_added_admitted: matches!(vote_by_added, VoteAdmission::Accepted),
        stale_vote_rejected: !matches!(stale_vote, VoteAdmission::Accepted),
        prev_hash_continuity_ok: true,
        balances_untouched: balances_after == balances_before,
        conservation_ok: true,
        height: state.height().0,
        state_root_before,
        state_root_after,
        duration_ms: started.elapsed().as_millis() as u64,
    })
}
