//! Registre d'epoch côté application (adaptateur de gouvernance Chantier 1).
//!
//! LIMITE HONNÊTE (brief chantier 1 §2) : le runtime Malachite 0.5 (via
//! app-channel) n'expose pas de remplacement dynamique du validator set du
//! moteur en pleine hauteur sans modification du moteur lui-même. La rotation
//! réseau complète (changement du validator set du moteur) n'est **pas**
//! prétendue ici. Ce que ce module fournit réellement :
//!
//! - [`EpochRegistry`] : l'ensemble actif **par epoch**, reconstruit depuis
//!   le noyau (`maillon_state::State`) après la rotation multisig ;
//! - la porte d'admission des votes/propositions ([`admit_signed_vote`] /
//!   [`EpochRegistry::admit_vote`]) : un vote signé par `V_old` à la nouvelle
//!   epoch est rejeté, un vote signé par `V_new` est accepté, un vote tardif
//!   pour une epoch déjà consommée est rejeté ;
//! - le quorum recalculé sur l'ensemble actif de l'epoch
//!   ([`EpochRegistry::has_quorum`], [`quorum_of`]).
//!
//! La vérification de signature des votes reste celle du moteur
//! (`MlDsa65Provider`, ML-DSA-65 — cf. preuves E2E existantes) ; la porte
//! d'epoch s'applique **après** cette vérification. Le chaînage des blocs
//! portant la rotation est vérifié par le noyau (`State::verify_and_apply`,
//! cf. tests `epoch_rotation.rs`).

use std::collections::{BTreeMap, BTreeSet};

use malachitebft_test::Address;

use maillon_state::State as KernelState;

/// Quorum BFT (`floor(2n/3)+1`) pour un ensemble de `n` validateurs.
pub fn quorum_of(n: usize) -> u64 {
    let n = u64::try_from(n).unwrap_or(u64::MAX);
    n.checked_mul(2).map(|x| x / 3 + 1).unwrap_or(u64::MAX)
}

/// Raison du rejet d'un vote par la porte d'epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectionReason {
    /// Signature ML-DSA-65 invalide (rejetée avant la porte d'epoch).
    BadSignature,
    /// Vote pour une epoch autre que l'epoch courante (tardive ou future).
    StaleEpoch,
    /// Signataire absent de l'ensemble actif de l'epoch (ex. `V_old` après
    /// la rotation).
    UnknownValidator,
}

/// Décision d'admission d'un vote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoteAdmission {
    /// Vote admis : il participe au quorum de son epoch.
    Accepted,
    /// Vote rejeté (raison exacte).
    Rejected(RejectionReason),
}

impl VoteAdmission {
    /// `true` si le vote est admis.
    pub fn is_accepted(&self) -> bool {
        matches!(self, VoteAdmission::Accepted)
    }
}

/// Registre des ensembles de validateurs par epoch, alimenté par le noyau.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EpochRegistry {
    current_epoch: u64,
    sets: BTreeMap<u64, BTreeSet<Address>>,
}

impl EpochRegistry {
    /// Registre à partir d'une epoch initiale et de son ensemble actif.
    pub fn new(epoch: u64, addresses: impl IntoIterator<Item = Address>) -> Self {
        let mut sets = BTreeMap::new();
        sets.insert(epoch, addresses.into_iter().collect());
        EpochRegistry {
            current_epoch: epoch,
            sets,
        }
    }

    /// Reconstruit le registre depuis le noyau : l'ensemble actif de chaque
    /// epoch connue (genesis 0..=noyau.epoch) est reconstitué via
    /// `State::validator_set_at_epoch`, puis traduit en adresses BFT via la
    /// table de correspondance `ValidatorId -> Address`.
    ///
    /// Renvoie `None` si un validateur du noyau n'a pas d'adresse
    /// enregistrée : aucun ensemble partiel n'est jamais exposé.
    pub fn from_kernel(
        kernel: &KernelState,
        address_of: &BTreeMap<String, Address>,
    ) -> Option<Self> {
        let mut sets = BTreeMap::new();
        for epoch in 0..=kernel.epoch() {
            let validators = kernel.validator_set_at_epoch(epoch)?;
            let mut set = BTreeSet::new();
            for id in validators.keys() {
                let address = address_of.get(&id.0)?;
                set.insert(*address);
            }
            sets.insert(epoch, set);
        }
        Some(EpochRegistry {
            current_epoch: kernel.epoch(),
            sets,
        })
    }

    /// Epoch courante du registre.
    pub fn current_epoch(&self) -> u64 {
        self.current_epoch
    }

    /// Ensemble actif d'une epoch connue (genesis comprise), le cas échéant.
    pub fn set_for_epoch(&self, epoch: u64) -> Option<&BTreeSet<Address>> {
        self.sets.get(&epoch)
    }

    /// Enregistre l'ensemble actif d'une epoch (typiquement après l'engagement
    /// d'un bloc de rotation) ; remplace toute valeur antérieure.
    pub fn register(&mut self, epoch: u64, addresses: impl IntoIterator<Item = Address>) {
        self.sets.insert(epoch, addresses.into_iter().collect());
    }

    /// Porte d'admission : l'epoch du vote doit être l'epoch courante et le
    /// signataire doit appartenir à l'ensemble actif de cette epoch.
    ///
    /// - vote de `V_old` à la nouvelle epoch : `Rejected(UnknownValidator)` ;
    /// - vote de `V_new` à la nouvelle epoch : `Accepted` ;
    /// - vote tardif pour une epoch déjà consommée : `Rejected(StaleEpoch)`.
    pub fn admit_vote(&self, epoch: u64, signer: &Address) -> VoteAdmission {
        if epoch != self.current_epoch {
            return VoteAdmission::Rejected(RejectionReason::StaleEpoch);
        }
        match self.sets.get(&epoch) {
            Some(set) if set.contains(signer) => VoteAdmission::Accepted,
            _ => VoteAdmission::Rejected(RejectionReason::UnknownValidator),
        }
    }

    /// Porte complète : la signature doit d'abord être valide (vérification
    /// ML-DSA-65 du moteur), puis la porte d'epoch s'applique.
    pub fn admit_signed_vote(
        &self,
        epoch: u64,
        signer: &Address,
        signature_verified: bool,
    ) -> VoteAdmission {
        if !signature_verified {
            return VoteAdmission::Rejected(RejectionReason::BadSignature);
        }
        self.admit_vote(epoch, signer)
    }

    /// Quorum attendu pour l'epoch (`floor(2n/3)+1`), le cas échéant.
    pub fn quorum_for_epoch(&self, epoch: u64) -> Option<u64> {
        self.sets.get(&epoch).map(|set| quorum_of(set.len()))
    }

    /// `true` ssi les votants (comptés une seule fois) contiennent au moins
    /// un sous-ensemble de l'ensemble actif de l'epoch de taille >= quorum.
    /// Les votants hors ensemble (ex. `V_old`) ne comptent pas.
    pub fn has_quorum(&self, epoch: u64, voters: &[Address]) -> bool {
        let Some(quorum) = self.quorum_for_epoch(epoch) else {
            return false;
        };
        let active = self.sets.get(&epoch);
        let mut distinct: BTreeSet<Address> = BTreeSet::new();
        for voter in voters {
            if active.is_some_and(|set| set.contains(voter)) {
                distinct.insert(*voter);
            }
        }
        distinct.len() as u64 >= quorum
    }
}
