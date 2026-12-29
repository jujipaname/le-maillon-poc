//! Gouvernance minimale : validateurs actifs versionnés par `epoch` et
//! rotation multisig `V_old → V_new` (Chantier 1, P1 phase 2).
//!
//! - l'`epoch` (genesis = 0) et l'ensemble des validateurs actifs (identifiant
//!   stable + clé publique ML-DSA-65) font partie du contenu engagé par
//!   `state_root` : toute rotation change la racine de manière déterministe ;
//! - [`RotationTx`] est la transaction de rotation canonique : epoch cible,
//!   retrait, ajout, signatures multisig ;
//! - le seuil multisig est **dérivé** des validateurs actifs :
//!   `floor(2n/3)+1` (`quorum_threshold_for`), i.e. le quorum BFT — aucun
//!   paramètre caché, il est recalculé à chaque application ;
//! - [`State::apply_rotation`] (cf. `state.rs`) vérifie les signatures
//!   ML-DSA-65 des signataires actifs sur l'encodage canonique du contenu,
//!   puis applique la porte pure [`rotation_gate`] ; tout rejet laisse
//!   l'état strictement inchangé (application sur un clone) ;
//! - [`RotationApplier`] intègre la transaction au chemin bloc/journal : un
//!   payload canonique de `RotationTx` appliqué au `Decided` (utilisable
//!   aussi par `maillon-bft`).

use std::collections::BTreeMap;

use maillon_crypto::{canonical_decode, canonical_encode, PublicKey, Signature};
use serde::{Deserialize, Serialize};

use crate::journal::{Payload, PayloadApplier};
use crate::StateError;

/// Domaine de signature d'une transaction de rotation.
pub const ROTATION_DOMAIN: &str = "le-maillon/rotation/v1";

/// Identifiant stable d'un validateur (chaîne canonique, ex. `v-07`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ValidatorId(pub String);

/// Validateurs actifs à une epoch donnée : identifiant stable + clé publique
/// ML-DSA-65 (1952 octets, validée au décodage).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Validator {
    /// Identifiant stable.
    pub id: ValidatorId,
    /// Clé publique ML-DSA-65.
    pub public_key: PublicKey,
}

/// Contenu engagé (et signé) d'une rotation, sans les signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotationContent {
    /// Epoch cible : doit être exactement `epoch courante + 1`.
    pub target_epoch: u64,
    /// Validateurs retiré (actif à l'epoch courante), le cas échéant.
    pub remove_validator: Option<ValidatorId>,
    /// Validateur ajouté (nouvelle clé ML-DSA-65), le cas échéant.
    pub add_validator: Option<Validator>,
}

/// Transaction de rotation canonique : contenu + signatures multisig.
///
/// Les signataires sont identifiés par [`ValidatorId`] (une `BTreeMap`
/// exclut tout doublon d'identifiant) ; chaque signature est ML-DSA-65 sur
/// l'encodage canonique du [`RotationContent`] sous [`ROTATION_DOMAIN`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotationTx {
    /// Contenu signé.
    pub content: RotationContent,
    /// Signatures multisig, par identifiant de signataire.
    pub signatures: BTreeMap<ValidatorId, Signature>,
}

/// Enregistrement d'une rotation réussie (historique minimal), indexé par
/// l'epoch **atteinte** : permet de reconstituer l'ensemble actif à toute
/// epoch passée ([`State::validator_set_at_epoch`], cf. `state.rs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotationRecord {
    /// Validateur retiré à cette epoch, le cas échéant.
    pub removed: Option<Validator>,
    /// Validateur ajouté à cette epoch, le cas échéant.
    pub added: Option<Validator>,
}

/// Seuil multisig dérivé du nombre de validateurs actifs : `floor(2n/3)+1`
/// (quorum BFT). Aucun paramètre de gouvernance séparé : le seuil suit
/// automatiquement l'ensemble actif.
pub fn quorum_threshold_for(validators: usize) -> u64 {
    let n = u64::try_from(validators).unwrap_or(u64::MAX);
    n.checked_mul(2)
        .map(|x| x / 3 + 1)
        .unwrap_or(u64::MAX)
}

/// Décision de la porte de rotation (helper pur, prouvé par Kani :
/// `rotation_gate_exact_decision_table_never_panics`, cf. `proofs.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotationDecision {
    /// Rotation appliquée.
    Apply,
    /// Epoch cible != epoch courante + 1.
    BadTargetEpoch,
    /// Aucun retrait ni ajout : la transaction n'a aucun effet.
    NoChange,
    /// Retrait d'un validateur non actif.
    UnknownRemoval,
    /// Ajout d'un validateur déjà actif.
    DuplicateAddition,
    /// Signatures valides insuffisantes pour le seuil.
    InsufficientSignatures,
}

/// Porte de rotation — décisions exactes de `State::apply_rotation`, dans
/// l'**ordre de production** :
///
/// 1. `target_is_next` : l'epoch cible doit être exactement `courante + 1`
///    (le débordement `u64` est exclu en amont par `checked_add`) ;
/// 2. la transaction doit modifier l'ensemble (retrait ou ajout) ;
/// 3. le validateur retiré doit être actif ;
/// 4. le validateur ajouté ne doit pas déjà être actif ;
/// 5. les signatures valides doivent atteindre le seuil.
///
/// Les paramètres booléens sont contextualisés par l'appelant
/// (`removal_known` est trivialement vrai s'il n'y a pas de retrait) :
/// aucune entrée n'est une collection — harnais Kani pur (`u64`/`bool`).
pub fn rotation_gate(
    target_is_next: bool,
    changes_something: bool,
    removal_known: bool,
    addition_free: bool,
    valid_signatures: u64,
    threshold: u64,
) -> RotationDecision {
    if !target_is_next {
        RotationDecision::BadTargetEpoch
    } else if !changes_something {
        RotationDecision::NoChange
    } else if !removal_known {
        RotationDecision::UnknownRemoval
    } else if !addition_free {
        RotationDecision::DuplicateAddition
    } else if valid_signatures < threshold {
        RotationDecision::InsufficientSignatures
    } else {
        RotationDecision::Apply
    }
}

/// Applier minimal intégrant la rotation au chemin bloc : le payload
/// canonique d'un bloc est décodé en [`RotationTx`] puis appliqué via
/// `State::apply_rotation`. Tout payload invalide est rejeté sans muter
/// l'état (atomicité garantie par `State::verify_and_apply`).
///
/// Ce n'est PAS l'applier général du noyau : `maillon-energy` (lots
/// d'énergie) et `RotationApplier` peuvent être composés par la couche
/// appelante (un applier par bloc, cf. `verify_and_apply`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RotationApplier;

impl PayloadApplier for RotationApplier {
    fn apply_payload(&self, state: &mut crate::State, payload: &Payload) -> Result<(), StateError> {
        let tx: RotationTx = canonical_decode(payload.as_bytes()).map_err(StateError::Encoding)?;
        state.apply_rotation(&tx)
    }
}

/// Encodage canonique du contenu d'une rotation (message signé).
pub fn rotation_content_bytes(content: &RotationContent) -> Result<Vec<u8>, StateError> {
    canonical_encode(content).map_err(StateError::Encoding)
}
