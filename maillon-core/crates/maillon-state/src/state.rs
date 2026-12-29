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

use maillon_crypto::{hash32, Hash32};
use serde::{Deserialize, Serialize};

use crate::block::Block;
use crate::journal::PayloadApplier;
use crate::types::{meter_account, AccountId, Height, MeterId, StateRoot, Wh};
use crate::StateError;

/// Contenu engagé par `state_root` (ordre de sérialisation fixe, `BTreeMap`
/// triés) — la hauteur et le hash parent n'en font pas partie.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StateContent {
    accounts: BTreeMap<AccountId, Wh>,
    seqs: BTreeMap<MeterId, u64>,
    seen: BTreeMap<(MeterId, u64), Hash32>,
    wh_in_total: u64,
    wh_out_total: u64,
    stored_wh: u64,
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

impl State {
    /// État initial (hauteur 0, hash parent nul, contenu vide).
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
            },
        }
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
        let next = current.checked_add(wh.0).ok_or(StateError::Overflow)?;
        self.content.accounts.insert(account.clone(), Wh(next));
        Ok(())
    }

    /// Débite `wh` Wh de `account` ; tout débit supérieur au solde est rejeté
    /// (jamais de solde négatif) et ne mute pas l'état.
    pub fn debit(&mut self, account: &AccountId, wh: Wh) -> Result<(), StateError> {
        let current = self.balance(account).0;
        let next = current.checked_sub(wh.0).ok_or_else(|| StateError::InsufficientBalance {
            account: account.0.clone(),
            available: current,
            requested: wh.0,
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
        if let Some(&previous) = self.content.seen.get(&key) {
            if previous == digest {
                return Ok(crate::types::RecordOutcome::Ignored);
            }
            return Err(StateError::ConflictingDuplicate {
                meter: meter.0.clone(),
                seq,
            });
        }

        let last = self.content.seqs.get(meter).copied().unwrap_or(0);
        if seq <= last {
            return Err(StateError::SequenceNotIncreasing {
                meter: meter.0.clone(),
                last,
                got: seq,
            });
        }

        // Conservation : le stock absorbe d'abord l'injection, puis la sortie.
        let stored = self
            .content
            .stored_wh
            .checked_add(wh_in)
            .ok_or(StateError::Overflow)?;
        let stored = stored
            .checked_sub(wh_out)
            .ok_or(StateError::ConservationBroken {
                wh_in_total: self.content.wh_in_total.checked_add(wh_in).ok_or(StateError::Overflow)?,
                wh_out_total: self
                    .content
                    .wh_out_total
                    .checked_add(wh_out)
                    .ok_or(StateError::Overflow)?,
            })?;

        let wh_in_total = self
            .content
            .wh_in_total
            .checked_add(wh_in)
            .ok_or(StateError::Overflow)?;
        let wh_out_total = self
            .content
            .wh_out_total
            .checked_add(wh_out)
            .ok_or(StateError::Overflow)?;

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
