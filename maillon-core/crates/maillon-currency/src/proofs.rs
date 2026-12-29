//! Preuves Kani sur les **helpers purs** de la monnaie locale — compilées
//! uniquement avec `--cfg kani` (`cargo kani`).
//!
//! Méthode (cf. README § Vérification formelle) : Kani/CBMC ne peut pas
//! raisonner sur un `BTreeMap`, un `String` ou un hachage BLAKE3
//! symboliques ; aucun harnais n'est donc lancé sur [`crate::CurrencyLedger`]
//! (interdit). Les trois harnais portent sur les helpers purs réellement
//! utilisés par `apply_tx` (`carence_gate`, `unlock_time`, `net_amount`),
//! dont toutes les entrées sont `u64`/`i64` symboliques. NOTE : PAS de
//! harnais Kani sur `mul_bps` — la multiplication 64×64 symbolique sature
//! CBMC (mesuré > 10 min à 99 % CPU sur la V3 avant arrêt) ; `mul_bps` reste
//! couvert par les tests unitaires (`helpers.rs`) et le proptest
//! (`tests/proptests_currency.rs`). Les propriétés de niveau grand livre
//! (conservation, atomicité, FIFO) sont couvertes par **proptest** dans
//! `tests/proptests_currency.rs`.
//!
//! Invariants prouvés ici (chaque harnais est vérifié individuellement,
//! commandes et sorties réelles dans `maillon-core/KANI_RESULTS.md`) :
//! 1. `carence_gate` : table de décision exacte des 4 variantes
//!    (ZeroAmount / InsufficientBalance / LockedBalance / Apply) ;
//! 2. `unlock_time` : jamais de panic ; `Ok` ssi `lock >= 0` et
//!    `created_at_ms + lock` tient dans `i64` (résultat exact),
//!    `Err(InvalidLockDuration)` ssi `lock < 0`, `Err(Overflow)` sinon ;
//! 3. `net_amount` : jamais de panic ; `Ok(v)` ssi `fee <= amount` avec
//!    `v == amount - fee` exact, `Err(Overflow)` ssi `fee > amount`.

#[cfg(kani)]
mod kani_proofs {
    use crate::helpers::{carence_gate, net_amount, unlock_time, CarenceDecision};
    use crate::CurrencyError;

    /// `carence_gate` : table de décision exacte des 4 variantes pour
    /// toutes les entrées `u64` symboliques (porte de carence : paiement
    /// local autorisé sur tranches verrouillées, reconversion non).
    #[kani::proof]
    fn carence_gate_exact_decision_table() {
        let amount: u64 = kani::any();
        let total: u64 = kani::any();
        let unlocked: u64 = kani::any();

        match carence_gate(amount, total, unlocked) {
            CarenceDecision::ZeroAmount => {
                kani::assert(amount == 0, "ZeroAmount ssi amount == 0");
            }
            CarenceDecision::InsufficientBalance => {
                kani::assert(
                    amount > 0 && unlocked < amount && total < amount,
                    "InsufficientBalance ssi amount > 0 && unlocked < amount && total < amount",
                );
            }
            CarenceDecision::LockedBalance => {
                kani::assert(
                    amount > 0 && unlocked < amount && total >= amount,
                    "LockedBalance ssi amount > 0 && unlocked < amount && total >= amount",
                );
            }
            CarenceDecision::Apply => {
                kani::assert(
                    amount > 0 && unlocked >= amount,
                    "Apply ssi amount > 0 && unlocked >= amount",
                );
            }
        }
    }

    /// `unlock_time` : jamais de panic ; `Ok(v)` ssi `lock >= 0` et
    /// `created_at_ms + lock` tient dans `i64` (résultat exact) ;
    /// `Err(InvalidLockDuration(lock))` ssi `lock < 0` (durée exacte) ;
    /// `Err(Overflow)` ssi `lock >= 0` et l'addition déborde.
    #[kani::proof]
    fn unlock_time_exact_or_rejected_never_panics() {
        let created_at_ms: i64 = kani::any();
        let lock: i64 = kani::any();

        match unlock_time(created_at_ms, lock) {
            Ok(v) => {
                kani::assert(lock >= 0, "Ok ssi durée non négative");
                assert_eq!(
                    v,
                    created_at_ms
                        .checked_add(lock)
                        .expect("Ok => pas d'overflow"),
                    "horodatage de déblocage exact"
                );
            }
            Err(CurrencyError::InvalidLockDuration(d)) => {
                kani::assert(lock < 0, "InvalidLockDuration ssi durée négative");
                assert_eq!(d, lock, "durée refusée exacte");
            }
            Err(CurrencyError::Overflow) => {
                kani::assert(
                    lock >= 0 && created_at_ms.checked_add(lock).is_none(),
                    "Overflow ssi durée valide mais addition débordante",
                );
            }
            Err(_) => panic!("unlock_time ne renvoie que Ok, InvalidLockDuration ou Overflow"),
        }
    }

    /// `net_amount` : jamais de panic ; `Ok(v)` ssi `fee <= amount` avec
    /// `v == amount - fee` exact (soustraction vérifiée, jamais de wrap
    /// silencieux) ; `Err(Overflow)` ssi `fee > amount`.
    #[kani::proof]
    fn net_amount_exact_or_rejected_never_panics() {
        let amount: u64 = kani::any();
        let fee: u64 = kani::any();

        match net_amount(amount, fee) {
            Ok(v) => {
                kani::assert(fee <= amount, "Ok ssi fee <= amount");
                assert_eq!(v, amount.checked_sub(fee).expect("Ok => pas d'overflow"), "net exact");
            }
            Err(CurrencyError::Overflow) => {
                kani::assert(fee > amount, "Overflow ssi fee > amount");
            }
            Err(_) => panic!("net_amount ne renvoie que Ok ou Overflow"),
        }
    }
}
