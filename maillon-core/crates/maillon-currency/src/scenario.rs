//! Scénario déterministe `currency_ong` — clôture P1 : une association
//! émet une monnaie locale **mode test** (sans euros réels) à 5 citoyens
//! avec carence de 30 jours, paiements locaux avant déblocage, une
//! reconversion anticipée refusée (`LockedBalance`), puis une reconversion
//! acceptée à 3 % après déblocage (vecteur P0 : fee 375 000,
//! net 12 125 000).
//!
//! Graines fixes → toutes les clés ML-DSA-65, nonces et racines sont
//! déterministes : deux exécutions produisent le même grand livre et la
//! même métrique JSON (aucune durée, aucun flottant).

use maillon_crypto::SecretKey;
use maillon_state::AccountId;
use serde::{Deserialize, Serialize};

use crate::ledger::CurrencyLedger;
use crate::tx::{CurrencyTx, CurrencyTxKind, TxBody};
use crate::types::{Role, Units};
use crate::CurrencyError;

/// Instant de référence du scénario (ms, epoch Unix).
pub const T0_MS: i64 = 1_700_000_000_000;
/// Carence de 30 jours (ms).
pub const LOCK_MS: i64 = 30 * 86_400_000;

/// Émission par citoyen : 20 MDS.
const MINT_PER_CITIZEN: u64 = 20_000_000;
/// Paiement local avant déblocage : 6 MDS.
const PAYMENT: u64 = 6_000_000;
/// Reconversion anticipée (carence) refusée : 5 MDS.
const RECONVERT_EARLY: u64 = 5_000_000;
/// Reconversion finale acceptée : 12,5 MDS (vecteur P0).
const RECONVERT_FINAL: u64 = 12_500_000;

/// Nombre de citoyens du scénario.
const CITIZENS: usize = 5;

/// Métriques du scénario `currency_ong` (JSON déterministe, aucune durée).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurrencyMetrics {
    /// Nom du scénario (`"currency_ong"`).
    pub scenario: String,
    /// Mode d'exécution (`"test_sans_euros"` — aucun euro réel).
    pub mode: String,
    /// Nombre de comptes du grand livre (8 : 1 association, 5 citoyens,
    /// 2 commerçants).
    pub accounts: u64,
    /// Émissions appliquées.
    pub mints: u64,
    /// Paiements locaux appliqués (avant déblocage).
    pub transfers: u64,
    /// Reconversions refusées pour part verrouillée (`LockedBalance`).
    pub reconversions_refused_locked: u64,
    /// Reconversions acceptées (après déblocage).
    pub reconversions_accepted: u64,
    /// Total émis (micro-MDS).
    pub minted_total: u64,
    /// Total brûlé (reconversions brutes, micro-MDS).
    pub burned_total: u64,
    /// Total des frais de reconversion (micro-MDS).
    pub fees_total: u64,
    /// Total net simulé sorti (micro-MDS).
    pub simulated_exit_total: u64,
    /// Somme des soldes (micro-MDS).
    pub balances_total: u64,
    /// Invariant de conservation vérifié.
    pub conservation_ok: bool,
    /// Racine du grand livre (hex minuscule 64 caractères).
    pub ledger_root: String,
}

/// Clé de test : graine de 32 octets dérivée du `seed` (les graines du
/// plan — 101, 301…402 — ne tiennent pas dans un `u8` seul, on encode en
/// LE dans les 2 premiers octets, même convention que `tests/ledger.rs`).
fn key(seed: u16) -> SecretKey {
    let mut bytes = [0u8; 32];
    bytes[..2].copy_from_slice(&seed.to_le_bytes());
    SecretKey::from_seed(&bytes).expect("clé")
}

fn acc(name: &str) -> AccountId {
    AccountId(name.into())
}

/// Graine du citoyen `index` (1-based) : 301..=305.
fn citoyen_seed(index: usize) -> u16 {
    300 + index as u16
}

/// Graine du commerçant `index` (1-based) : 401, 402.
fn commercant_seed(index: usize) -> u16 {
    400 + index as u16
}

/// Signe une transaction au nonce courant du compte émetteur.
fn signed(
    ledger: &CurrencyLedger,
    from: &str,
    seed: u16,
    created_at_ms: i64,
    kind: CurrencyTxKind,
) -> CurrencyTx {
    let nonce = ledger.next_nonce(&acc(from)).expect("nonce du compte");
    let body = TxBody {
        from: acc(from),
        kind,
        created_at_ms,
        nonce,
    };
    CurrencyTx::sign(body, &key(seed))
}

/// Exécute le scénario `currency_ong` complet et retourne les métriques
/// réelles relevées dans le grand livre.
pub fn run_currency_ong() -> CurrencyMetrics {
    let mut ledger = CurrencyLedger::genesis(300).expect("genesis (frais 300 bps = 3 %)");

    // 8 comptes : association, 5 citoyens, 2 commerçants.
    ledger
        .add_account(acc("assoc"), Role::Association, key(101).public_key())
        .expect("add assoc");
    for i in 1..=CITIZENS {
        ledger
            .add_account(acc(&format!("citoyen-{i}")), Role::Citizen, key(citoyen_seed(i)).public_key())
            .expect("add citoyen");
    }
    for i in 1..=2 {
        ledger
            .add_account(
                acc(&format!("commercant-{i}")),
                Role::Merchant,
                key(commercant_seed(i)).public_key(),
            )
            .expect("add commercant");
    }

    let mut mints: u64 = 0;
    let mut transfers: u64 = 0;
    let mut reconversions_refused_locked: u64 = 0;
    let mut reconversions_accepted: u64 = 0;

    // 5 émissions de 20 MDS à carence 30 jours (nonces association 0..=4).
    for i in 1..=CITIZENS {
        let tx = signed(
            &ledger,
            "assoc",
            101,
            T0_MS,
            CurrencyTxKind::Mint {
                to: acc(&format!("citoyen-{i}")),
                amount: Units(MINT_PER_CITIZEN),
                lock_duration_ms: LOCK_MS,
            },
        );
        ledger
            .apply_tx(&tx, T0_MS)
            .expect("mint du scénario");
        mints += 1;
    }

    // 5 paiements locaux avant déblocage : les citoyens impairs paient le
    // commerçant 1, les pairs le commerçant 2.
    for i in 1..=CITIZENS {
        let to = if i % 2 == 1 { "commercant-1" } else { "commercant-2" };
        let tx = signed(
            &ledger,
            &format!("citoyen-{i}"),
            citoyen_seed(i),
            T0_MS + 1_000,
            CurrencyTxKind::Transfer {
                to: acc(to),
                amount: Units(PAYMENT),
            },
        );
        ledger
            .apply_tx(&tx, T0_MS + 1_000)
            .expect("paiement local avant déblocage");
        transfers += 1;
    }

    // Reconversion anticipée de citoyen-1 : refusée (carence, part
    // verrouillée) et strictement sans effet sur le grand livre.
    let tx = signed(
        &ledger,
        "citoyen-1",
        301,
        T0_MS + 1_000,
        CurrencyTxKind::Reconvert {
            amount: Units(RECONVERT_EARLY),
        },
    );
    match ledger.apply_tx(&tx, T0_MS + 1_000) {
        Err(CurrencyError::LockedBalance { .. }) => reconversions_refused_locked += 1,
        other => panic!("reconversion anticipée attendue refusée LockedBalance, obtenu : {other:?}"),
    }

    // Horloge simulée avancée de 30 jours + 1 ms : reconversion du
    // commerçant 1 acceptée (vecteur P0 : fee 375 000, net 12 125 000).
    let now_final = T0_MS + LOCK_MS + 1;
    let tx = signed(
        &ledger,
        "commercant-1",
        401,
        now_final,
        CurrencyTxKind::Reconvert {
            amount: Units(RECONVERT_FINAL),
        },
    );
    let effect = ledger
        .apply_tx(&tx, now_final)
        .expect("reconversion finale acceptée");
    assert_eq!(
        effect.fee,
        Units(375_000),
        "vecteur P0 : 3 % de 12 500 000"
    );
    assert_eq!(effect.net, Units(12_125_000), "vecteur P0 : net exact");
    reconversions_accepted += 1;

    // Invariant de conservation vérifié sur l'état final.
    ledger.check_conservation().expect("conservation stricte");

    // Métriques relevées dans l'état réel du grand livre.
    let mut balances_total: u64 = 0;
    let mut accounts: u64 = 0;
    for i in 1..=CITIZENS {
        let name = format!("citoyen-{i}");
        balances_total += ledger.balance(&acc(&name)).0;
        accounts += 1;
    }
    for name in ["assoc", "commercant-1", "commercant-2"] {
        balances_total += ledger.balance(&acc(name)).0;
        accounts += 1;
    }

    CurrencyMetrics {
        scenario: "currency_ong".into(),
        mode: "test_sans_euros".into(),
        accounts,
        mints,
        transfers,
        reconversions_refused_locked,
        reconversions_accepted,
        minted_total: ledger.minted_total(),
        burned_total: ledger.burned_total(),
        fees_total: ledger.fees_total(),
        simulated_exit_total: ledger.simulated_exit_total(),
        balances_total,
        conservation_ok: true,
        ledger_root: crate::tx::hex32(&ledger.ledger_root()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scenario_is_deterministic_and_conserves() {
        let first = run_currency_ong();
        let second = run_currency_ong();
        assert_eq!(first, second, "scénario 100 % déterministe");
        assert_eq!(first.accounts, 8);
        assert_eq!(first.mints, 5);
        assert_eq!(first.transfers, 5);
        assert_eq!(first.reconversions_refused_locked, 1);
        assert_eq!(first.reconversions_accepted, 1);
        assert_eq!(first.minted_total, 100_000_000);
        assert_eq!(first.burned_total, 12_500_000);
        assert_eq!(first.fees_total, 375_000);
        assert_eq!(first.simulated_exit_total, 12_125_000);
        assert_eq!(first.balances_total, 87_500_000);
        assert!(first.conservation_ok);
        assert_eq!(first.ledger_root.len(), 64);
    }
}
