//! Proptests sur le grand livre monnaie locale **concret** — complément aux
//! preuves Kani sur les helpers purs (cf. README § Vérification formelle).
//!
//! Ce que Kani ne peut pas raisonner symboliquement (`BTreeMap`, `String`,
//! digests BLAKE3, signatures réelles) est couvert ici par des séquences
//! aléatoires d'opérations (64 cas, seed fixe) :
//! - conservation stricte `minted_total == Σ soldes + burned_total` après
//!   chaque opération (succès **ou** rejet) ;
//! - absence de panic / d'overflow silencieux (arithmétique `checked_*`,
//!   overflow-checks actifs en release) ;
//! - rejets **strictement atomiques** : tout échec d'`apply_tx` laisse
//!   l'encodage canonique du grand livre avant/après strictement identique.

use proptest::prelude::*;
use maillon_crypto::{canonical_encode, SecretKey};
use maillon_currency::{CurrencyLedger, CurrencyTxKind, Role, TxBody, Units};
use maillon_state::AccountId;

/// Configuration proptest identique à `proptests_state.rs` : 64 cas, seed
/// fixe (reproductible), aucune persistance d'échec dans le dépôt.
fn prop_config() -> proptest::test_runner::Config {
    proptest::test_runner::Config {
        cases: 64,
        max_shrink_iters: 512,
        failure_persistence: None,
        rng_seed: proptest::test_runner::RngSeed::Fixed(42),
        ..proptest::test_runner::Config::default()
    }
}

/// Instant de référence du scénario (ms, epoch Unix).
const T0: i64 = 1_700_000_000_000;
/// Millisecondes par jour.
const MS_PER_DAY: i64 = 86_400_000;
/// 1 MDS en unités (micro-MDS).
const MDS: u64 = 1_000_000;

/// Montants 0..50 MDS (unités).
fn amount_units() -> impl Strategy<Value = u64> {
    0..(50 * MDS)
}

/// Écarts d'horloge 0..60 jours (ms).
fn offset_ms() -> impl Strategy<Value = i64> {
    0..(60 * MS_PER_DAY)
}

/// Opération aléatoire : indices de comptes 0..4 (0 = assoc, 1..2 = citoyens,
/// 3 = commerçant).
#[derive(Debug, Clone)]
enum Op {
    Mint {
        to: u8,
        amount: u64,
        lock: i64,
        at: i64,
    },
    Transfer {
        from: u8,
        to: u8,
        amount: u64,
        at: i64,
    },
    Reconvert {
        from: u8,
        amount: u64,
        at: i64,
    },
}

/// Grand livre initialisé avec les 4 comptes du scénario (graines fixes).
fn ledger_with_accounts() -> (CurrencyLedger, Vec<(AccountId, SecretKey)>) {
    let mut ledger = CurrencyLedger::genesis(300).expect("genesis");
    let mut accounts = Vec::new();
    for (name, seed, role) in [
        ("assoc", 101u16, Role::Association),
        ("citoyen-1", 301, Role::Citizen),
        ("citoyen-2", 302, Role::Citizen),
        ("commercant-1", 401, Role::Merchant),
    ] {
        let mut seed_bytes = [0u8; 32];
        seed_bytes[..2].copy_from_slice(&seed.to_le_bytes());
        let sk = SecretKey::from_seed(&seed_bytes).expect("clé");
        let account = AccountId(name.into());
        ledger
            .add_account(account.clone(), role, sk.public_key())
            .expect("compte unique");
        accounts.push((account, sk));
    }
    (ledger, accounts)
}

fn run_sequence(ops: &[Op]) -> Result<(), TestCaseError> {
    let (mut ledger, accounts) = ledger_with_accounts();

    for op in ops {
        let (from_index, kind, created_at_ms) = match op {
            Op::Mint { to, amount, lock, at } => (
                0usize,
                CurrencyTxKind::Mint {
                    to: accounts[*to as usize].0.clone(),
                    amount: Units(*amount),
                    lock_duration_ms: *lock,
                },
                T0 + *at,
            ),
            Op::Transfer { from, to, amount, at } => (
                *from as usize,
                CurrencyTxKind::Transfer {
                    to: accounts[*to as usize].0.clone(),
                    amount: Units(*amount),
                },
                T0 + *at,
            ),
            Op::Reconvert { from, amount, at } => (
                *from as usize,
                CurrencyTxKind::Reconvert { amount: Units(*amount) },
                T0 + *at,
            ),
        };
        let (from_account, from_key) = &accounts[from_index];
        let nonce = ledger.next_nonce(from_account).expect("compte enregistré");
        let body = TxBody {
            from: from_account.clone(),
            kind,
            created_at_ms,
            nonce,
        };
        let tx = maillon_currency::CurrencyTx::sign(body, from_key);

        // Encodage canonique avant l'appel (engagement d'atomicité).
        let before = canonical_encode(&ledger).expect("encodage du grand livre");
        let result = ledger.apply_tx(&tx, created_at_ms);

        // Après chaque opération (succès ou erreur) : conservation stricte,
        // jamais de panic/overflow (les panics failent le proptest).
        prop_assert!(ledger.check_conservation().is_ok(), "conservation interne");

        let mut balances_total = 0u64;
        for (account, _) in &accounts {
            balances_total = balances_total
                .checked_add(ledger.balance(account).0)
                .expect("somme des soldes sans overflow");
        }
        prop_assert_eq!(
            ledger.minted_total(),
            balances_total.checked_add(ledger.burned_total()).expect("somme sans overflow"),
            "minted_total == Σ soldes + burned_total"
        );

        // Tout échec d'apply_tx est strictement atomique.
        if result.is_err() {
            let after = canonical_encode(&ledger).expect("encodage du grand livre");
            prop_assert_eq!(before, after, "rejet strictement atomique");
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(prop_config())]
    #[test]
    fn ledger_conserves_is_atomic_and_never_panics(
        ops in prop::collection::vec(
            prop_oneof![
                // mint : destinataire 0..4, montant, carence 0..60 j, temps
                (0..4u8, amount_units(), offset_ms(), offset_ms())
                    .prop_map(|(to, amount, lock, at)| Op::Mint { to, amount, lock, at }),
                // transfer : émetteur, destinataire, montant, temps
                (0..4u8, 0..4u8, amount_units(), offset_ms())
                    .prop_map(|(from, to, amount, at)| Op::Transfer { from, to, amount, at }),
                // reconvert : émetteur, montant, temps
                (0..4u8, amount_units(), offset_ms())
                    .prop_map(|(from, amount, at)| Op::Reconvert { from, amount, at }),
            ],
            1..40
        )
    ) {
        run_sequence(&ops)?;
    }
}
