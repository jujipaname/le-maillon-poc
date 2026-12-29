//! Grand livre monnaie locale déterministe : tranches datées, carence,
//! sélection FIFO avec découpe partielle, application **atomique** (staging
//! sur un clone) et racine propre
//! `BLAKE3(hash_domain(LEDGER_ROOT_DOMAIN, encodage canonique du contenu))`.
//!
//! Invariants (cf. plan de clôture P1, § Review Focus) :
//! - conservation `minted_total == Σ soldes + burned_total` après chaque
//!   tentative (succès **ou** rejet) ;
//! - tout rejet (signature, nonce, montant, rôle, carence, débordement)
//!   laisse l'encodage canonique du grand livre — donc `ledger_root` —
//!   strictement identique ;
//! - ordre FIFO `(unlock_at_ms, minted_at_ms, id)` ; la part dépensée garde
//!   l'id source, le reliquat devient `"{ancien_id}:rest:{tx_id}"` avec les
//!   mêmes métadonnées, le destinataire reçoit `"{tx_id}:out:{index}"` ;
//! - nonce séquentiel par compte : une transaction est acceptée ssi
//!   `nonce == next_nonce`, puis incrémenté (rejeu => `NonceMismatch`).

use std::collections::BTreeMap;

use maillon_crypto::{canonical_encode, hash_domain, Hash32, PublicKey};
use maillon_state::AccountId;
use serde::{Deserialize, Serialize};

use crate::helpers::{carence_gate, mul_bps, net_amount, unlock_time, BPS_DENOMINATOR, CarenceDecision};
use crate::tx::{CurrencyTx, CurrencyTxKind};
use crate::types::{Role, Tranche, TrancheId, TxId, Units};
use crate::CurrencyError;

/// Domaine de la racine du grand livre monnaie locale.
pub const LEDGER_ROOT_DOMAIN: &str = "le-maillon/currency-ledger/v1";

/// Frais de reconversion par défaut : 300 bps = 3 % (vecteur P0).
pub const DEFAULT_FEE_BPS: u64 = 300;

/// Compte du grand livre : rôle, clé publique enregistrée (vérification des
/// signatures), nonce séquentiel et tranches datées.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerAccount {
    /// Rôle du compte (`Mint` réservé à [`Role::Association`]).
    pub role: Role,
    /// Clé publique ML-DSA-65 enregistrée à la création.
    pub public_key: PublicKey,
    /// Nonce séquentiel : la prochaine transaction doit porter ce nonce.
    pub nonce: u64,
    /// Tranches datées du solde (ordre FIFO après re-tri).
    pub tranches: Vec<Tranche>,
}

/// Contenu canonique du grand livre (encodé pour `ledger_root`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurrencyContent {
    /// Comptes ordonnés (`BTreeMap` : encodage canonique trié).
    pub accounts: BTreeMap<AccountId, LedgerAccount>,
    /// Total émis (mint) depuis genesis.
    pub minted_total: u64,
    /// Total brûlé (reconversions brutes) depuis genesis.
    pub burned_total: u64,
    /// Total des frais de reconversion accumulés.
    pub fees_total: u64,
    /// Total brut reconvertis.
    pub reconverted_gross_total: u64,
    /// Total net simulé sorti (après frais, sans euros réels).
    pub simulated_exit_total: u64,
    /// Frais en points de base (fixe à genesis, <= [`BPS_DENOMINATOR`]).
    pub fee_bps: u64,
}

/// Grand livre monnaie locale : déterministe, ordonné, application
/// atomique par staging. La monnaie n'est pas encore branchée sur le BFT
/// (`PayloadApplier`) en P1 — socle « mode test », limite assumée.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurrencyLedger {
    /// Contenu canonique (comptes + agrégats + frais).
    content: CurrencyContent,
}

/// Effet d'une transaction appliquée : identifiant, tranches consommées et
/// créées, frais et net de reconversion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerEffect {
    /// Identifiant canonique de la transaction.
    pub tx_id: TxId,
    /// Ids des tranches sources consommées (dans l'ordre FIFO).
    pub spent_tranche_ids: Vec<TrancheId>,
    /// Ids des tranches nouvellement créées (destinataire + reliquats).
    pub new_tranche_ids: Vec<TrancheId>,
    /// Frais de reconversion (`0` pour mint/transfert).
    pub fee: Units,
    /// Net de reconversion après frais (`amount` pour mint/transfert).
    pub net: Units,
    /// Montant brut brûlé (reconversion seulement, `0` sinon).
    pub burned: Units,
}

/// Part consommée d'une tranche source (découpe partielle FIFO).
#[derive(Debug, Clone)]
struct Part {
    /// Id de la tranche source (la part dépensée garde l'id source).
    source_id: TrancheId,
    /// Métadonnées d'origine conservées.
    minted_at_ms: i64,
    unlock_at_ms: i64,
    origin_tx_id: TxId,
    /// Montant consommé de cette tranche.
    amount: u64,
}

/// Clé de tri FIFO : `(unlock_at_ms, minted_at_ms, id)`.
fn tranche_key(t: &Tranche) -> (i64, i64, &str) {
    (t.unlock_at_ms, t.minted_at_ms, t.id.0.as_str())
}

/// Re-trie les tranches d'un compte dans l'ordre FIFO canonique.
fn sort_tranches(tranches: &mut Vec<Tranche>) {
    tranches.sort_by(|a, b| tranche_key(a).cmp(&tranche_key(b)));
}

/// Somme vérifiée des montants de tranches (`Err(Overflow)` sinon).
fn checked_sum(tranches: &[Tranche]) -> Result<u64, CurrencyError> {
    let mut total: u64 = 0;
    for tranche in tranches {
        total = total.checked_add(tranche.amount.0).ok_or(CurrencyError::Overflow)?;
    }
    Ok(total)
}

/// Somme vérifiée des tranches dont `unlock_at_ms <= now_ms`.
fn checked_sum_unlocked(tranches: &[Tranche], now_ms: i64) -> Result<u64, CurrencyError> {
    let mut total: u64 = 0;
    for tranche in tranches {
        if tranche.unlock_at_ms <= now_ms {
            total = total.checked_add(tranche.amount.0).ok_or(CurrencyError::Overflow)?;
        }
    }
    Ok(total)
}

/// Sélection FIFO de `requested` unités parmi les tranches, restreinte aux
/// tranches débloquées si `unlocked_only` (`unlock_at_ms <= now_ms`).
///
/// Renvoie `(parts consommées, tranches restantes, ids de reliquats)` :
/// la part dépensée garde l'id source, le reliquat devient
/// `"{ancien_id}:rest:{tx_id}"` avec les mêmes métadonnées.
fn select_fifo(
    tranches: &[Tranche],
    requested: u64,
    tx_id: &TxId,
    unlocked_only: bool,
    now_ms: i64,
) -> (Vec<Part>, Vec<Tranche>, Vec<TrancheId>) {
    // Indices éligibles, dans l'ordre FIFO.
    let mut eligible: Vec<usize> = tranches
        .iter()
        .enumerate()
        .filter(|(_, t)| !unlocked_only || t.unlock_at_ms <= now_ms)
        .map(|(i, _)| i)
        .collect();
    eligible.sort_by(|&a, &b| tranche_key(&tranches[a]).cmp(&tranche_key(&tranches[b])));

    let mut parts: Vec<Part> = Vec::new();
    let mut rest_ids: Vec<TrancheId> = Vec::new();
    let mut kept: Vec<Tranche> = Vec::new();
    let mut remaining = requested;
    let mut next_eligible = 0usize;

    for (i, tranche) in tranches.iter().enumerate() {
        let selected =
            next_eligible < eligible.len() && eligible[next_eligible] == i && remaining > 0;
        if selected {
            next_eligible += 1;
            let take = tranche.amount.0.min(remaining);
            parts.push(Part {
                source_id: tranche.id.clone(),
                minted_at_ms: tranche.minted_at_ms,
                unlock_at_ms: tranche.unlock_at_ms,
                origin_tx_id: tranche.origin_tx_id.clone(),
                amount: take,
            });
            remaining -= take;
            let rest = tranche.amount.0 - take;
            if rest > 0 {
                // Découpe partielle : le reliquat garde les métadonnées.
                let rest_id = TrancheId(format!("{}:rest:{}", tranche.id.0, tx_id.0));
                rest_ids.push(rest_id.clone());
                kept.push(Tranche {
                    id: rest_id,
                    amount: Units(rest),
                    minted_at_ms: tranche.minted_at_ms,
                    unlock_at_ms: tranche.unlock_at_ms,
                    origin_tx_id: tranche.origin_tx_id.clone(),
                });
            }
        } else {
            kept.push(tranche.clone());
        }
    }
    (parts, kept, rest_ids)
}

impl CurrencyLedger {
    /// Grand livre vide avec `fee_bps` points de base de frais
    /// (`<= BPS_DENOMINATOR`).
    pub fn genesis(fee_bps: u64) -> Result<CurrencyLedger, CurrencyError> {
        if fee_bps > BPS_DENOMINATOR {
            return Err(CurrencyError::InvalidFeeBps(fee_bps));
        }
        Ok(CurrencyLedger {
            content: CurrencyContent {
                accounts: BTreeMap::new(),
                minted_total: 0,
                burned_total: 0,
                fees_total: 0,
                reconverted_gross_total: 0,
                simulated_exit_total: 0,
                fee_bps,
            },
        })
    }

    /// Enregistre un compte (rôle + clé publique ML-DSA-65, nonce à 0,
    /// aucune tranche). Rejet `DuplicateAccount` si déjà enregistré.
    pub fn add_account(
        &mut self,
        account: AccountId,
        role: Role,
        public_key: PublicKey,
    ) -> Result<(), CurrencyError> {
        if self.content.accounts.contains_key(&account) {
            return Err(CurrencyError::DuplicateAccount(account.0));
        }
        self.content.accounts.insert(
            account,
            LedgerAccount {
                role,
                public_key,
                nonce: 0,
                tranches: Vec::new(),
            },
        );
        Ok(())
    }

    /// Applique une transaction de manière **atomique** : tout est calculé
    /// sur un clone (staging), le commit `*self = staged` n'a lieu qu'en cas
    /// de succès complet — tout rejet laisse `ledger_root` inchangé.
    pub fn apply_tx(&mut self, tx: &CurrencyTx, now_ms: i64) -> Result<LedgerEffect, CurrencyError> {
        let mut staged = self.clone();
        let effect = staged.stage_tx(tx, now_ms)?;
        *self = staged;
        Ok(effect)
    }

    /// Ordre exact de validation sur l'état de staging.
    fn stage_tx(&mut self, tx: &CurrencyTx, now_ms: i64) -> Result<LedgerEffect, CurrencyError> {
        let tx_id = tx.tx_id();
        // 1. émetteur connu du grand livre
        let from = tx.body.from.clone();
        let Some(sender) = self.content.accounts.get(&from) else {
            return Err(CurrencyError::UnknownAccount(from.0));
        };
        // 2. signature contre la clé publique enregistrée
        if !tx.verify_signature(&sender.public_key) {
            return Err(CurrencyError::InvalidSignature);
        }
        // 3. nonce séquentiel exact (rejeu => NonceMismatch)
        if tx.body.nonce != sender.nonce {
            return Err(CurrencyError::NonceMismatch {
                expected: sender.nonce,
                got: tx.body.nonce,
            });
        }
        // Données de lecture (les emprunts immuables sont libérés ensuite).
        let role = sender.role;
        let sender_total = self.balance(&from).0;
        let sender_unlocked = self.unlocked_balance(&from, now_ms).0;
        let sender_tranches = sender.tranches.clone();

        // 4. branche selon le contenu de la transaction
        let effect = match tx.body.kind.clone() {
            CurrencyTxKind::Mint {
                to,
                amount,
                lock_duration_ms,
            } => {
                if amount.0 == 0 {
                    return Err(CurrencyError::ZeroAmount);
                }
                if role != Role::Association {
                    return Err(CurrencyError::UnauthorizedMint(from.0));
                }
                if !self.content.accounts.contains_key(&to) {
                    return Err(CurrencyError::UnknownAccount(to.0));
                }
                let unlock = unlock_time(tx.body.created_at_ms, lock_duration_ms)?;
                self.content.minted_total = self
                    .content
                    .minted_total
                    .checked_add(amount.0)
                    .ok_or(CurrencyError::Overflow)?;
                let tranche = Tranche {
                    id: TrancheId(format!("{}:0", tx_id.0)),
                    amount,
                    minted_at_ms: tx.body.created_at_ms,
                    unlock_at_ms: unlock,
                    origin_tx_id: tx_id.clone(),
                };
                let new_id = tranche.id.clone();
                let account = self.content.accounts.get_mut(&to).expect("destinataire vérifié");
                account.tranches.push(tranche);
                sort_tranches(&mut account.tranches);
                LedgerEffect {
                    tx_id: tx_id.clone(),
                    spent_tranche_ids: Vec::new(),
                    new_tranche_ids: vec![new_id],
                    fee: Units(0),
                    net: amount,
                    burned: Units(0),
                }
            }
            CurrencyTxKind::Transfer { to, amount } => {
                if amount.0 == 0 {
                    return Err(CurrencyError::ZeroAmount);
                }
                if to == from {
                    return Err(CurrencyError::SelfTransfer);
                }
                if !self.content.accounts.contains_key(&to) {
                    return Err(CurrencyError::UnknownAccount(to.0));
                }
                // Paiement local : la carence n'est qu'une information —
                // la porte compare au solde total (verrouillé inclus).
                let decision = carence_gate(amount.0, sender_total, sender_total);
                if decision != CarenceDecision::Apply {
                    return Err(CurrencyError::InsufficientBalance {
                        available: sender_total,
                        requested: amount.0,
                    });
                }
                let (parts, kept, rest_ids) =
                    select_fifo(&sender_tranches, amount.0, &tx_id, false, now_ms);
                let mut consumed: u64 = 0;
                for part in &parts {
                    consumed = consumed
                        .checked_add(part.amount)
                        .ok_or(CurrencyError::Overflow)?;
                }
                if consumed < amount.0 {
                    return Err(CurrencyError::InsufficientBalance {
                        available: consumed,
                        requested: amount.0,
                    });
                }
                // Le reliquat reste chez l'émetteur (mêmes métadonnées).
                let sender_account = self.content.accounts.get_mut(&from).expect("émetteur connu");
                sender_account.tranches = kept;
                sort_tranches(&mut sender_account.tranches);
                // Le destinataire reçoit une tranche par part consommée.
                let mut new_tranche_ids = rest_ids;
                let mut outs = Vec::with_capacity(parts.len());
                for (index, part) in parts.iter().enumerate() {
                    let out_id = TrancheId(format!("{}:out:{}", tx_id.0, index));
                    new_tranche_ids.push(out_id.clone());
                    outs.push(Tranche {
                        id: out_id,
                        amount: Units(part.amount),
                        minted_at_ms: part.minted_at_ms,
                        unlock_at_ms: part.unlock_at_ms,
                        origin_tx_id: part.origin_tx_id.clone(),
                    });
                }
                let spent_tranche_ids: Vec<TrancheId> =
                    parts.iter().map(|p| p.source_id.clone()).collect();
                let to_account = self.content.accounts.get_mut(&to).expect("destinataire vérifié");
                to_account.tranches.extend(outs);
                sort_tranches(&mut to_account.tranches);
                LedgerEffect {
                    tx_id: tx_id.clone(),
                    spent_tranche_ids,
                    new_tranche_ids,
                    fee: Units(0),
                    net: amount,
                    burned: Units(0),
                }
            }
            CurrencyTxKind::Reconvert { amount } => {
                if amount.0 == 0 {
                    return Err(CurrencyError::ZeroAmount);
                }
                // Carence : seules les tranches débloquées sont éligibles.
                match carence_gate(amount.0, sender_total, sender_unlocked) {
                    CarenceDecision::Apply => {}
                    CarenceDecision::ZeroAmount => return Err(CurrencyError::ZeroAmount),
                    CarenceDecision::InsufficientBalance => {
                        return Err(CurrencyError::InsufficientBalance {
                            available: sender_total,
                            requested: amount.0,
                        })
                    }
                    CarenceDecision::LockedBalance => {
                        return Err(CurrencyError::LockedBalance {
                            eligible: sender_unlocked,
                            requested: amount.0,
                        })
                    }
                }
                let (parts, kept, rest_ids) =
                    select_fifo(&sender_tranches, amount.0, &tx_id, true, now_ms);
                let mut consumed: u64 = 0;
                for part in &parts {
                    consumed = consumed
                        .checked_add(part.amount)
                        .ok_or(CurrencyError::Overflow)?;
                }
                if consumed < amount.0 {
                    return Err(CurrencyError::InsufficientBalance {
                        available: consumed,
                        requested: amount.0,
                    });
                }
                // Frais exacts : floor(amount * fee_bps / 10_000), sans
                // overflow silencieux ; le brut est brûlé, le net est
                // `amount - fee` (soustraction vérifiée, `net_amount`).
                let fee = mul_bps(amount.0, self.content.fee_bps)?;
                let net = net_amount(amount.0, fee)?;
                self.content.burned_total = self
                    .content
                    .burned_total
                    .checked_add(amount.0)
                    .ok_or(CurrencyError::Overflow)?;
                self.content.reconverted_gross_total = self
                    .content
                    .reconverted_gross_total
                    .checked_add(amount.0)
                    .ok_or(CurrencyError::Overflow)?;
                self.content.fees_total = self
                    .content
                    .fees_total
                    .checked_add(fee)
                    .ok_or(CurrencyError::Overflow)?;
                self.content.simulated_exit_total = self
                    .content
                    .simulated_exit_total
                    .checked_add(net)
                    .ok_or(CurrencyError::Overflow)?;
                let spent_tranche_ids: Vec<TrancheId> =
                    parts.iter().map(|p| p.source_id.clone()).collect();
                let sender_account = self.content.accounts.get_mut(&from).expect("émetteur connu");
                sender_account.tranches = kept;
                sort_tranches(&mut sender_account.tranches);
                LedgerEffect {
                    tx_id: tx_id.clone(),
                    spent_tranche_ids,
                    new_tranche_ids: rest_ids,
                    fee: Units(fee),
                    net: Units(net),
                    burned: amount,
                }
            }
        };

        // 5. nonce séquentiel du compte émetteur (addition vérifiée)
        let sender_account = self.content.accounts.get_mut(&from).expect("émetteur connu");
        sender_account.nonce = sender_account.nonce.checked_add(1).ok_or(CurrencyError::Overflow)?;

        Ok(effect)
    }

    /// Solde total (tranches débloquées + verrouillées), somme vérifiée.
    pub fn balance(&self, account: &AccountId) -> Units {
        match self.content.accounts.get(account) {
            Some(entry) => Units(checked_sum(&entry.tranches).expect("somme de soldes sans overflow (conservation garantie)")),
            None => Units(0),
        }
    }

    /// Part du solde débloquée à `now_ms` (`unlock_at_ms <= now_ms`).
    pub fn unlocked_balance(&self, account: &AccountId, now_ms: i64) -> Units {
        match self.content.accounts.get(account) {
            Some(entry) => Units(checked_sum_unlocked(&entry.tranches, now_ms)
                .expect("somme de soldes sans overflow (conservation garantie)")),
            None => Units(0),
        }
    }

    /// Tranches du compte (ordre FIFO), `None` si compte inconnu.
    pub fn tranches(&self, account: &AccountId) -> Option<&[Tranche]> {
        self.content.accounts.get(account).map(|e| e.tranches.as_slice())
    }

    /// Rôle du compte, `None` si inconnu.
    pub fn role(&self, account: &AccountId) -> Option<Role> {
        self.content.accounts.get(account).map(|e| e.role)
    }

    /// Prochain nonce attendu du compte, `None` si inconnu.
    pub fn next_nonce(&self, account: &AccountId) -> Option<u64> {
        self.content.accounts.get(account).map(|e| e.nonce)
    }

    /// Frais de reconversion en points de base.
    pub fn fee_bps(&self) -> u64 {
        self.content.fee_bps
    }

    /// Total émis (mint) depuis genesis.
    pub fn minted_total(&self) -> u64 {
        self.content.minted_total
    }

    /// Total brûlé (reconversions brutes) depuis genesis.
    pub fn burned_total(&self) -> u64 {
        self.content.burned_total
    }

    /// Total des frais de reconversion accumulés.
    pub fn fees_total(&self) -> u64 {
        self.content.fees_total
    }

    /// Total brut reconvertis.
    pub fn reconverted_gross_total(&self) -> u64 {
        self.content.reconverted_gross_total
    }

    /// Total net simulé sorti (après frais, sans euros réels).
    pub fn simulated_exit_total(&self) -> u64 {
        self.content.simulated_exit_total
    }

    /// Invariant de conservation :
    /// `minted_total.checked_sub(burned_total) == Some(Σ soldes)`.
    pub fn check_conservation(&self) -> Result<(), CurrencyError> {
        let mut total_balances: u64 = 0;
        for entry in self.content.accounts.values() {
            total_balances = total_balances
                .checked_add(checked_sum(&entry.tranches)?)
                .ok_or(CurrencyError::ConservationBroken)?;
        }
        if self.content.minted_total.checked_sub(self.content.burned_total) == Some(total_balances) {
            Ok(())
        } else {
            Err(CurrencyError::ConservationBroken)
        }
    }

    /// Racine du grand livre : `BLAKE3(hash_domain(LEDGER_ROOT_DOMAIN,
    /// encodage canonique du contenu trié))`.
    pub fn ledger_root(&self) -> Hash32 {
        let bytes = canonical_encode(&self.content)
            .expect("encodage canonique infaillible du grand livre");
        hash_domain(LEDGER_ROOT_DOMAIN, &bytes)
    }
}
