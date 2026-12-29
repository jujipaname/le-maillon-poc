//! [`State`] : noyau d'état déterministe ordonné (`BTreeMap`).
//!
//! Invariants :
//! - solde jamais négatif (`checked_sub`), débordements rejetés (`checked_add`) ;
//! - `meter_seq` strictement croissante par compteur ;
//! - déduplication `(meter_id, meter_seq)` : même digest => idempotent sans
//!   mutation, digest différent => rejet ;
//! - conservation `wh_in_total == wh_out_total + stored_wh` à tout instant
//!   (la consommation ne peut pas dépasser le stock disponible).
//!
//! `state_root = BLAKE3(encodage canonique du contenu de l'état trié)`. La
//! hauteur et le hash parent sont des curseurs de chaîne portés par les blocs
//! et le journal ; ils ne font pas partie du contenu engagé, de sorte que la
//! racine d'un état appliqué correspond exactement à celle scellée dans le
//! bloc.

use std::collections::BTreeMap;

use maillon_crypto::{hash32, Hash32, PublicKey};
use serde::{Deserialize, Serialize};

use crate::block::Block;
use crate::governance::{
    quorum_threshold_for, rotation_content_bytes, rotation_gate, RotationDecision,
    RotationRecord, RotationTx, Validator, ValidatorId,
};
use crate::journal::PayloadApplier;
use crate::types::{meter_account, AccountId, Height, MeterId, StateRoot, Wh};
use crate::StateError;

/// Contenu engagé par `state_root` (ordre de sérialisation fixe, `BTreeMap`
/// triés) — la hauteur et le hash parent n'en font pas partie.
///
/// Gouvernance (Chantier 1) : `epoch` (genesis = 0), l'ensemble des
/// validateurs actifs (identifiant stable + clé publique ML-DSA-65) et
/// l'historique minimal des rotations font partie du contenu engagé : toute
/// rotation change `state_root` de manière déterministe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StateContent {
    accounts: BTreeMap<AccountId, Wh>,
    seqs: BTreeMap<MeterId, u64>,
    seen: BTreeMap<(MeterId, u64), Hash32>,
    wh_in_total: u64,
    wh_out_total: u64,
    stored_wh: u64,
    /// Epoch de gouvernance (genesis = 0).
    epoch: u64,
    /// Validateurs actifs à l'epoch courante.
    validators: BTreeMap<ValidatorId, PublicKey>,
    /// Historique minimal des rotations, indexé par l'epoch atteinte.
    rotations: BTreeMap<u64, RotationRecord>,
}

/// État déterministe du noyau P1, prêt à être piloté par le mode Site Isolé
/// ou par le futur adaptateur BFT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    /// Curseur de chaîne : hauteur du dernier bloc appliqué (0 = genesis).
    height: u64,
    /// Curseur de chaîne : hash du dernier bloc appliqué (ZERO = genesis).
    prev_hash: Hash32,
    content: StateContent,
}

impl Default for State {
    fn default() -> Self {
        State::genesis()
    }
}

// ---------------------------------------------------------------------------
// Helpers purs (arithmétique vérifiée + décisions de déduplication).
//
// Extrait du code de production pour être prouvé par Kani sur des entrées
// symboliques `u64`/`bool` (rapides et peu gourmands) : aucun `BTreeMap`,
// aucun `String` ni type de hachage symbolique n'apparaît dans leurs entrées.
// Chaque méthode de [`State`] les utilise réellement.
// ---------------------------------------------------------------------------

/// Décision de la porte `(meter, seq)` d'un relevé d'énergie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateDecision {
    /// `(meter, seq)` déjà vu avec le même digest : réémission idempotente,
    /// ignorer sans aucune mutation.
    Ignored,
    /// `(meter, seq)` déjà vu avec un digest différent : rejet.
    Conflicting,
    /// Séquence non strictement croissante par compteur : rejet.
    SequenceNotIncreasing,
    /// Relevé à appliquer.
    Apply,
}

/// Porte de déduplication/séquence d'un relevé — décisions exactes de
/// `State::record_reading`, extraites pour être prouvées symboliquement :
///
/// 1. `(meter, seq)` déjà vu : digest identique => [`GateDecision::Ignored`],
///    digest différent => [`GateDecision::Conflicting`] ;
/// 2. jamais vu : `seq <= last` => [`GateDecision::SequenceNotIncreasing`],
///    sinon [`GateDecision::Apply`].
pub fn dedup_gate(seen: bool, same_digest: bool, seq: u64, last: u64) -> GateDecision {
    if seen {
        if same_digest {
            GateDecision::Ignored
        } else {
            GateDecision::Conflicting
        }
    } else if seq <= last {
        GateDecision::SequenceNotIncreasing
    } else {
        GateDecision::Apply
    }
}

/// Crédit vérifié : `Some` (avec le nouveau solde exact) ssi
/// `current + wh <= u64::MAX`, sinon débordement.
pub fn checked_credit(current: u64, wh: u64) -> Result<u64, StateError> {
    current.checked_add(wh).ok_or(StateError::Overflow)
}

/// Débit vérifié : `Some` (avec le nouveau solde exact) ssi `wh <= current`
/// (jamais de solde négatif), sinon [`Insufficient`]. L'erreur est pure
/// (pas d'identifiant de compte) : l'appelant (`State::debit`) construit
/// l'erreur complète avec le compte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Insufficient {
    /// Solde disponible.
    pub available: u64,
    /// Montant demandé.
    pub requested: u64,
}

/// Débit vérifié : `Some` (avec le nouveau solde exact) ssi `wh <= current`,
/// sinon [`Insufficient`] — jamais de solde négatif.
pub fn checked_debit(current: u64, wh: u64) -> Result<u64, Insufficient> {
    current
        .checked_sub(wh)
        .ok_or(Insufficient {
            available: current,
            requested: wh,
        })
}

/// Arithmétique de conservation d'un relevé, telle qu'appliquée par
/// `State::record_reading` :
///
/// 1. le stock absorbe l'injection puis la sortie
///    `new_stored = stored + wh_in - wh_out` (rejet `ConservationBroken` si
///    `wh_out` dépasserait le stock disponible) ;
/// 2. les totaux avancent `new_in = wh_in_total + wh_in`,
///    `new_out = wh_out_total + wh_out` (rejet `Overflow` si une opération
///    vérifiée déborde).
///
/// Retour : `(new_in, new_out, new_stored)`. Fonction pure : aucun état
/// n'est lu ni muté, `State::record_reading` n'écrit que si elle renvoie
/// `Ok`.
pub fn record_reading_arithmetic(
    stored: u64,
    wh_in_total: u64,
    wh_out_total: u64,
    wh_in: u64,
    wh_out: u64,
) -> Result<(u64, u64, u64), StateError> {
    // Ordre des vérifications = ordre de production exact (tests + Kani).
    let stored = stored.checked_add(wh_in).ok_or(StateError::Overflow)?;
    let stored = stored.checked_sub(wh_out).ok_or(StateError::ConservationBroken {
        wh_in_total: wh_in_total.checked_add(wh_in).ok_or(StateError::Overflow)?,
        wh_out_total: wh_out_total.checked_add(wh_out).ok_or(StateError::Overflow)?,
    })?;
    let wh_in_total = wh_in_total.checked_add(wh_in).ok_or(StateError::Overflow)?;
    let wh_out_total = wh_out_total.checked_add(wh_out).ok_or(StateError::Overflow)?;
    Ok((wh_in_total, wh_out_total, stored))
}

impl State {
    /// État initial (hauteur 0, hash parent nul, contenu vide : epoch 0,
    /// aucun validateur, aucune rotation).
    pub fn genesis() -> State {
        State {
            height: 0,
            prev_hash: Hash32::ZERO,
            content: StateContent {
                accounts: BTreeMap::new(),
                seqs: BTreeMap::new(),
                seen: BTreeMap::new(),
                wh_in_total: 0,
                wh_out_total: 0,
                stored_wh: 0,
                epoch: 0,
                validators: BTreeMap::new(),
                rotations: BTreeMap::new(),
            },
        }
    }

    /// État initial avec validateurs (epoch 0) : les validateurs actifs
    /// font partie du contenu engagé par `state_root`.
    ///
    /// Sans casser [`State::genesis`] : `genesis_with_validators(vec![])`
    /// produit exactement le même état (et la même racine). Rejette les
    /// identifiants dupliqués (les clés publiques sont validées par leur
    /// type [`maillon_crypto::PublicKey`]).
    pub fn genesis_with_validators(validators: Vec<Validator>) -> Result<State, StateError> {
        let mut state = State::genesis();
        for v in validators {
            if state.content.validators.contains_key(&v.id) {
                return Err(StateError::DuplicateValidatorId(v.id.0));
            }
            state.content.validators.insert(v.id, v.public_key);
        }
        Ok(state)
    }

    /// Hauteur du dernier bloc appliqué.
    pub fn height(&self) -> Height {
        Height(self.height)
    }

    /// Hash du dernier bloc appliqué (`Hash32::ZERO` à la genesis).
    pub fn prev_hash(&self) -> Hash32 {
        self.prev_hash
    }

    /// Solde Wh d'un compte (0 si compte inconnu).
    pub fn balance(&self, account: &AccountId) -> Wh {
        self.content.accounts.get(account).copied().unwrap_or(Wh(0))
    }

    /// Itère les comptes et leurs soldes Wh.
    pub fn accounts(&self) -> impl Iterator<Item = (&AccountId, &Wh)> {
        self.content.accounts.iter()
    }

    // ------------------------------------------------------------------
    // Gouvernance (Chantier 1) : epoch, validateurs, rotation multisig.
    // ------------------------------------------------------------------

    /// Epoch de gouvernance courante (genesis = 0).
    pub fn epoch(&self) -> u64 {
        self.content.epoch
    }

    /// Validateurs actifs à l'epoch courante (identifiant -> clé publique).
    pub fn validators(&self) -> &BTreeMap<ValidatorId, PublicKey> {
        &self.content.validators
    }

    /// Nombre de validateurs actifs.
    pub fn validator_count(&self) -> usize {
        self.content.validators.len()
    }

    /// `true` si l'identifiant est un validateur actif.
    pub fn is_validator(&self, id: &ValidatorId) -> bool {
        self.content.validators.contains_key(id)
    }

    /// Clé publique ML-DSA-65 d'un validateur actif, le cas échéant.
    pub fn validator(&self, id: &ValidatorId) -> Option<&PublicKey> {
        self.content.validators.get(id)
    }

    /// Seuil multisig courant : `floor(2n/3)+1` sur l'ensemble actif
    /// ([`quorum_threshold_for`]) — recalculé, jamais stocké.
    pub fn quorum_threshold(&self) -> u64 {
        quorum_threshold_for(self.content.validators.len())
    }

    /// Historique des rotations (epoch atteinte -> retrait/ajout).
    pub fn rotations(&self) -> &BTreeMap<u64, RotationRecord> {
        &self.content.rotations
    }

    /// Enregistrement de rotation de l'epoch donnée, le cas échéant.
    pub fn rotation_at_epoch(&self, epoch: u64) -> Option<&RotationRecord> {
        self.content.rotations.get(&epoch)
    }

    /// Ensemble actif à une epoch passée : reconstitué en annulant, à
    /// rebours, les rotations postérieures à `epoch` (historique minimal
    /// stocké dans l'état). `None` si l'epoch est inconnue ou si l'historique
    /// est incomplet.
    pub fn validator_set_at_epoch(&self, epoch: u64) -> Option<BTreeMap<ValidatorId, PublicKey>> {
        if epoch > self.content.epoch {
            return None;
        }
        let mut set = self.content.validators.clone();
        let mut e = self.content.epoch;
        while e > epoch {
            let record = self.content.rotations.get(&e)?;
            if let Some(added) = &record.added {
                set.remove(&added.id);
            }
            if let Some(removed) = &record.removed {
                set.insert(removed.id.clone(), removed.public_key.clone());
            }
            e -= 1;
        }
        Some(set)
    }

    /// Applique une transaction de rotation multisig `V_old → V_new`
    /// (`epoch + 1`), de manière **atomique** : tout rejet laisse l'état
    /// strictement inchangé.
    ///
    /// Ordre de production (ordre exact des rejets, porte pure
    /// [`rotation_gate`] prouvée par Kani) :
    ///
    /// 1. **signatures** : chaque signataire doit être un validateur actif
    ///    et sa signature ML-DSA-65 valide sur l'encodage canonique du
    ///    contenu (domaine [`ROTATION_DOMAIN`]) — un signataire inconnu ou
    ///    une signature invalide arrête tout ;
    /// 2. **porte** : epoch cible == courante + 1 (débordement exclu), la
    ///    transaction modifie l'ensemble, retrait connu, ajout libre, seuil
    ///    multisig `floor(2n/3)+1` atteint ;
    /// 3. **engagement** (sur un clone, rollback libre) : retrait, ajout,
    ///    `epoch += 1`, enregistrement de l'historique. Les soldes, séquences,
    ///    totaux Wh et le stock ne sont JAMAIS touchés.
    ///
    /// Le rejeu d'une transaction déjà appliquée est rejeté : son epoch cible
    /// n'est plus « courante + 1 ».
    pub fn apply_rotation(&mut self, tx: &RotationTx) -> Result<(), StateError> {
        // 1. Signatures multisig (valide + signataire actif).
        let content_bytes = rotation_content_bytes(&tx.content)?;
        let mut valid_signatures: u64 = 0;
        for (signer, signature) in &tx.signatures {
            let Some(public_key) = self.content.validators.get(signer) else {
                return Err(StateError::RotationUnknownSigner(signer.0.clone()));
            };
            if !PublicKey::verify(crate::governance::ROTATION_DOMAIN, &content_bytes, public_key, signature) {
                return Err(StateError::RotationBadSignature(signer.0.clone()));
            }
            valid_signatures += 1;
        }

        // 2. Porte de rotation (ordre exact des rejets).
        let expected_epoch = self.content.epoch.checked_add(1).ok_or(StateError::Overflow)?;
        let target_is_next = tx.content.target_epoch == expected_epoch;
        let changes_something =
            tx.content.remove_validator.is_some() || tx.content.add_validator.is_some();
        let removal_known = match &tx.content.remove_validator {
            None => true,
            Some(id) => self.content.validators.contains_key(id),
        };
        let addition_free = match &tx.content.add_validator {
            None => true,
            Some(v) => !self.content.validators.contains_key(&v.id),
        };
        let threshold = self.quorum_threshold();
        match rotation_gate(
            target_is_next,
            changes_something,
            removal_known,
            addition_free,
            valid_signatures,
            threshold,
        ) {
            RotationDecision::Apply => {}
            RotationDecision::BadTargetEpoch => {
                return Err(StateError::RotationTargetEpoch {
                    expected: expected_epoch,
                    got: tx.content.target_epoch,
                })
            }
            RotationDecision::NoChange => return Err(StateError::RotationNoChange),
            RotationDecision::UnknownRemoval => {
                let id = tx
                    .content
                    .remove_validator
                    .as_ref()
                    .map(|i| i.0.clone())
                    .unwrap_or_default();
                return Err(StateError::RotationUnknownRemoval(id));
            }
            RotationDecision::DuplicateAddition => {
                let id = tx
                    .content
                    .add_validator
                    .as_ref()
                    .map(|v| v.id.0.clone())
                    .unwrap_or_default();
                return Err(StateError::RotationDuplicateAddition(id));
            }
            RotationDecision::InsufficientSignatures => {
                return Err(StateError::RotationInsufficientSignatures {
                    got: valid_signatures,
                    required: threshold,
                })
            }
        }

        // 3. Engagement sur un clone (aucune mutation partielle possible).
        let mut staged = self.clone();
        if let Some(id) = &tx.content.remove_validator {
            staged.content.validators.remove(id);
        }
        if let Some(v) = &tx.content.add_validator {
            staged.content.validators.insert(v.id.clone(), v.public_key.clone());
        }
        staged.content.epoch = expected_epoch;
        staged.content.rotations.insert(
            expected_epoch,
            RotationRecord {
                removed: tx.content.remove_validator.as_ref().map(|id| Validator {
                    id: id.clone(),
                    public_key: self.content.validators.get(id).cloned().expect(
                        "validateur retiré actif à l'epoch courante (vérifié par la porte)",
                    ),
                }),
                added: tx.content.add_validator.clone(),
            },
        );
        *self = staged;
        Ok(())
    }

    /// Total Wh injectés (tous compteurs).
    pub fn wh_in_total(&self) -> u64 {
        self.content.wh_in_total
    }

    /// Total Wh sortis (tous compteurs).
    pub fn wh_out_total(&self) -> u64 {
        self.content.wh_out_total
    }

    /// Stock disponible (Wh) : `wh_in_total - wh_out_total`.
    pub fn stored_wh(&self) -> u64 {
        self.content.stored_wh
    }

    /// Dernière séquence connue d'un compteur (0 si inconnu).
    pub fn meter_seq(&self, meter: &MeterId) -> u64 {
        self.content.seqs.get(meter).copied().unwrap_or(0)
    }

    /// Vérifie l'invariant de conservation.
    pub fn check_conservation(&self) -> Result<(), StateError> {
        let stored = self
            .content
            .wh_in_total
            .checked_sub(self.content.wh_out_total)
            .ok_or(StateError::ConservationBroken {
                wh_in_total: self.content.wh_in_total,
                wh_out_total: self.content.wh_out_total,
            })?;
        if stored != self.content.stored_wh {
            return Err(StateError::ConservationBroken {
                wh_in_total: self.content.wh_in_total,
                wh_out_total: self.content.wh_out_total,
            });
        }
        Ok(())
    }

    /// Crédite `wh` Wh sur `account` (débordement rejeté).
    pub fn credit(&mut self, account: &AccountId, wh: Wh) -> Result<(), StateError> {
        let current = self.balance(account).0;
        let next = checked_credit(current, wh.0)?;
        self.content.accounts.insert(account.clone(), Wh(next));
        Ok(())
    }

    /// Débite `wh` Wh de `account` ; tout débit supérieur au solde est rejeté
    /// (jamais de solde négatif) et ne mute pas l'état.
    pub fn debit(&mut self, account: &AccountId, wh: Wh) -> Result<(), StateError> {
        let current = self.balance(account).0;
        let next = checked_debit(current, wh.0)
            .map_err(|Insufficient { available, requested }| StateError::InsufficientBalance {
                account: account.0.clone(),
                available,
                requested,
            })?;
        self.content.accounts.insert(account.clone(), Wh(next));
        Ok(())
    }

    /// Enregistre un relevé d'énergie dans l'état.
    ///
    /// Règles, dans l'ordre :
    /// 1. `(meter, seq)` déjà vu : digest identique => `RecordOutcome::Ignored`
    ///    (idempotent, aucune mutation) ; digest différent => rejet ;
    /// 2. `seq` doit être strictement supérieure à la dernière connue ;
    /// 3. la consommation ne peut pas dépasser le stock (conservation stricte) ;
    /// 4. le compteur producteur est crédité de `wh_in` Wh sur son compte.
    pub fn record_reading(
        &mut self,
        meter: &MeterId,
        seq: u64,
        digest: Hash32,
        wh_in: u64,
        wh_out: u64,
    ) -> Result<crate::types::RecordOutcome, StateError> {
        let key = (meter.clone(), seq);
        let last = self.content.seqs.get(meter).copied().unwrap_or(0);
        let decision = match self.content.seen.get(&key) {
            Some(&previous) => dedup_gate(true, previous == digest, seq, last),
            None => dedup_gate(false, false, seq, last),
        };
        match decision {
            GateDecision::Ignored => return Ok(crate::types::RecordOutcome::Ignored),
            GateDecision::Conflicting => {
                return Err(StateError::ConflictingDuplicate {
                    meter: meter.0.clone(),
                    seq,
                })
            }
            GateDecision::SequenceNotIncreasing => {
                return Err(StateError::SequenceNotIncreasing {
                    meter: meter.0.clone(),
                    last,
                    got: seq,
                })
            }
            GateDecision::Apply => {}
        }

        // Conservation + totaux via le helper pur (aucune écriture tant que
        // `Err`) : le stock absorbe l'injection, puis la sortie.
        let (wh_in_total, wh_out_total, stored) = record_reading_arithmetic(
            self.content.stored_wh,
            self.content.wh_in_total,
            self.content.wh_out_total,
            wh_in,
            wh_out,
        )?;

        // Crédit Wh du compteur producteur (Actifs à règles) : le compte du
        // compteur accumule ce qu'il injecte.
        self.credit(&meter_account(meter), Wh(wh_in))?;

        self.content.stored_wh = stored;
        self.content.wh_in_total = wh_in_total;
        self.content.wh_out_total = wh_out_total;
        self.content.seqs.insert(meter.clone(), seq);
        self.content.seen.insert(key, digest);
        Ok(crate::types::RecordOutcome::Applied)
    }

    /// Racine d'état : `BLAKE3(encodage canonique du contenu trié)`.
    /// L'encodage d'un type propre du crate est infaillible ; toute erreur
    /// serait un bug de structure, d'où le `expect`.
    pub fn state_root(&self) -> StateRoot {
        let bytes = maillon_crypto::canonical_encode(&self.content)
            .expect("encodage canonique de StateContent infaillible");
        StateRoot(hash32(&bytes))
    }

    /// Vérifie un bloc entrant (chaînage, payload_root, signature) puis
    /// applique son payload via `applier`, puis vérifie la racine d'état.
    /// En cas d'échec, l'état n'est pas muté (application sur un clone).
    ///
    /// C'est le point d'entrée utilisé aussi bien par le mode Site Isolé que
    /// par le futur adaptateur BFT (payload déjà ordonné et finalisé).
    pub fn verify_and_apply(
        &mut self,
        block: &Block,
        signer: &maillon_crypto::PublicKey,
        applier: &impl PayloadApplier,
    ) -> Result<(), StateError> {
        // 1. Cohérence interne du bloc.
        block.check_integrity()?;

        // 2. Chaînage : hauteur + 1 et hash parent (coût faible, avant crypto).
        let expected_height = self.height.checked_add(1).ok_or(StateError::Overflow)?;
        if block.height != expected_height || block.prev_hash != self.prev_hash {
            return Err(StateError::ChainMismatch {
                expected_height,
                expected_parent: self.prev_hash.to_string(),
                got_height: block.height,
                got_parent: block.prev_hash.to_string(),
            });
        }

        // 3. Le signataire annoncé doit correspondre à la clé fournie.
        if block.signer != signer.id() {
            return Err(StateError::BadSignature);
        }

        // 3 bis. Gouvernance (Chantier 1) : si l'état déclare des validateurs
        // actifs, le signataire du bloc doit en faire partie — un bloc signé
        // par un validateur retiré (V_old) est rejeté après la rotation. Les
        // états sans validateurs (genesis vide, modes hors gouvernance) ne
        // sont pas concernés : compatibilité ascendante totale.
        if !self.content.validators.is_empty() {
            let active = self
                .content
                .validators
                .values()
                .any(|pk| pk.id() == block.signer);
            if !active {
                return Err(StateError::UnknownSigner(block.signer.to_string()));
            }
        }

        // 4. Signature ML-DSA-65 sur l'en-tête canonique (sans signature).
        let header = block.canonical_header_bytes();
        let sig = maillon_crypto::Signature::try_from_bytes(&block.signature)
            .map_err(|_| StateError::BadSignature)?;
        if !maillon_crypto::PublicKey::verify(
            crate::block::BLOCK_HEADER_DOMAIN,
            &header,
            signer,
            &sig,
        ) {
            return Err(StateError::BadSignature);
        }

        // 5. Application applicative du payload sur un clone (rollback libre).
        let mut staged = self.clone();
        applier.apply_payload(&mut staged, &crate::journal::Payload::new(block.payload.clone()))?;

        // 6. La racine d'état du bloc doit être celle obtenue.
        let computed = staged.state_root();
        if computed != StateRoot(block.state_root) {
            return Err(StateError::StateRootMismatch {
                expected: computed.0.to_string(),
                got: block.state_root.to_string(),
            });
        }

        // 7. Engagement : hauteur et hash parent avancent.
        staged.height = block.height;
        staged.prev_hash = block.hash();
        *self = staged;
        Ok(())
    }
}
