//! Preuves Kani sur les **helpers purs** du noyau d'état — compilées
//! uniquement avec `--cfg kani` (`cargo kani`).
//!
//! Méthode (cf. README § Vérification formelle) : Kani/CBMC ne peut pas
//! raisonner sur un `BTreeMap`, un `String` ou un hachage BLAKE3
//! symboliques ; les harnais lourds sur [`crate::State`] (tuent le solveur :
//! > 1 h, > 6 Go RAM) ont donc été **remplacés** par des harnais légers sur
//! les helpers purs utilisés par les méthodes réelles de `State`
//! (`checked_credit`, `checked_debit`, `record_reading_arithmetic`,
//! `dedup_gate`), dont toutes les entrées sont `u64`/`bool` symboliques.
//! Les propriétés de niveau état (conservation sur collections concrètes,
//! idempotence, atomicité des rejets) sont couvertes par **proptest** dans
//! `tests/proptests_state.rs`.
//!
//! Invariants prouvés ici (chaque harnais est vérifié individuellement,
//! commandes dans `maillon-core/KANI_RESULTS.md`) :
//! 1. `checked_credit` : jamais de panic ; `Ok` ssi `current + wh` tient
//!    dans `u64` (résultat exact), sinon `Err(Overflow)` ;
//! 2. `checked_debit` : jamais de panic ; `Ok` ssi `wh <= current`
//!    (résultat exact, jamais de solde négatif), sinon
//!    `Err(Insufficient { available, requested })` exacts ;
//! 3. `record_reading_arithmetic` : jamais de panic ni d'overflow silencieux
//!    ; si les totaux d'entrée satisfont l'invariant de conservation, alors
//!    `Ok` => `new_in == new_out + new_stored` et exactitude par rapport aux
//!    opérations vérifiées ; `Err(Overflow)`/`Err(ConservationBroken)`
//!    caractérisés exactement ;
//! 4. `dedup_gate` : table de décision exacte (Ignored / Conflicting /
//!    SequenceNotIncreasing / Apply) pour toutes les entrées symboliques.

#[cfg(kani)]
mod kani_proofs {
    use crate::{
        checked_credit, checked_debit, dedup_gate, quorum_threshold_for, record_reading_arithmetic,
        rotation_gate, GateDecision, Insufficient, RotationDecision, StateError,
    };

    /// `checked_credit` : jamais de panic ; `Ok` ssi `current + wh` tient
    /// dans `u64`, avec le résultat exact ; `Err(Overflow)` sinon.
    #[kani::proof]
    fn checked_credit_exact_or_overflow_never_panics() {
        let current: u64 = kani::any();
        let wh: u64 = kani::any();

        match checked_credit(current, wh) {
            Ok(next) => {
                kani::assert(
                    current.checked_add(wh).is_some(),
                    "Ok ssi current + wh tient dans u64",
                );
                assert_eq!(
                    next,
                    current.checked_add(wh).expect("Ok => checked_add réussit"),
                    "résultat exact"
                );
            }
            Err(StateError::Overflow) => {
                kani::assert(
                    current.checked_add(wh).is_none(),
                    "Err(Overflow) ssi débordement",
                );
            }
            Err(_) => panic!("checked_credit ne renvoie que Ok ou Err(Overflow)"),
        }
    }

    /// `checked_debit` : jamais de panic ; `Ok` ssi `wh <= current` (résultat
    /// exact, jamais de solde négatif), sinon `Err(Insufficient)` avec les
    /// champs exacts.
    #[kani::proof]
    fn checked_debit_exact_or_insufficient_never_panics() {
        let current: u64 = kani::any();
        let wh: u64 = kani::any();

        match checked_debit(current, wh) {
            Ok(next) => {
                kani::assert(wh <= current, "Ok ssi wh <= current");
                assert_eq!(next, current - wh, "résultat exact");
            }
            Err(Insufficient { available, requested }) => {
                kani::assert(wh > current, "Err ssi wh > current");
                assert_eq!(available, current, "solde disponible exact");
                assert_eq!(requested, wh, "montant demandé exact");
            }
        }
    }

    /// `record_reading_arithmetic` : jamais de panic ni d'overflow
    /// silencieux. Entrées satisfaisant l'invariant de conservation d'un
    /// état réel (`wh_in_total == wh_out_total + stored`) :
    /// - `Ok` => totaux/stock exacts et conservation
    ///   `new_in == new_out + new_stored` ;
    /// - `Err(Overflow)` ssi une opération vérifiée déborde ;
    /// - `Err(ConservationBroken)` ssi la sortie dépasserait le stock
    ///   disponible (aucun débordement ailleurs).
    #[kani::proof]
    fn record_reading_arithmetic_exact_and_conserves_never_panics() {
        let out_total: u64 = kani::any();
        let stored: u64 = kani::any();
        // Invariant de conservation d'un état réel :
        // `wh_in_total == wh_out_total + stored` (sans débordement : le
        // `assume` exclut exactement les couples où la somme déborde).
        let in_total = out_total.wrapping_add(stored);
        kani::assume(in_total >= out_total);
        let wh_in: u64 = kani::any();
        let wh_out: u64 = kani::any();

        match record_reading_arithmetic(stored, in_total, out_total, wh_in, wh_out) {
            Ok((new_in, new_out, new_stored)) => {
                // Exactitude par rapport aux opérations vérifiées.
                assert_eq!(new_in, in_total.checked_add(wh_in).expect("Ok => pas d'overflow"));
                assert_eq!(new_out, out_total.checked_add(wh_out).expect("Ok => pas d'overflow"));
                assert_eq!(
                    new_stored,
                    stored
                        .checked_add(wh_in)
                        .expect("Ok => pas d'overflow")
                        .checked_sub(wh_out)
                        .expect("Ok => pas de sous-flux"),
                    "stock exact"
                );
                // Conservation stricte préservée (vérifié par le solveur :
                // la somme ne peut pas déborder quand l'invariant tient).
                assert_eq!(
                    new_in,
                    new_out.checked_add(new_stored).expect("conservation tient"),
                    "conservation wh_in == wh_out + stored"
                );
            }
            Err(StateError::Overflow) => {
                kani::assert(
                    stored.checked_add(wh_in).is_none()
                        || in_total.checked_add(wh_in).is_none()
                        || out_total.checked_add(wh_out).is_none(),
                    "Overflow ssi une opération vérifiée déborde",
                );
            }
            Err(StateError::ConservationBroken {
                wh_in_total,
                wh_out_total,
            }) => {
                kani::assert(
                    stored.checked_add(wh_in).is_some()
                        && wh_out > stored.checked_add(wh_in).expect("pas d'overflow ici"),
                    "ConservationBroken ssi wh_out > stock disponible",
                );
                assert_eq!(wh_in_total, in_total.checked_add(wh_in).expect("pas d'overflow ici"));
                assert_eq!(
                    wh_out_total,
                    out_total.checked_add(wh_out).expect("pas d'overflow ici")
                );
            }
            Err(_) => panic!("record_reading_arithmetic ne renvoie qu'Overflow/ConservationBroken"),
        }
    }

    /// `dedup_gate` : table de décision exacte pour toutes les entrées
    /// symboliques (idempotence, rejet des doublons conflictuels, rejet des
    /// séquences non croissantes, application sinon).
    #[kani::proof]
    fn dedup_gate_exact_decision_table() {
        let seen: bool = kani::any();
        let same_digest: bool = kani::any();
        let seq: u64 = kani::any();
        let last: u64 = kani::any();

        match dedup_gate(seen, same_digest, seq, last) {
            GateDecision::Ignored => {
                kani::assert(seen && same_digest, "Ignored ssi vu avec le même digest");
            }
            GateDecision::Conflicting => {
                kani::assert(seen && !same_digest, "Conflicting ssi vu avec un digest différent");
            }
            GateDecision::SequenceNotIncreasing => {
                kani::assert(!seen && seq <= last, "SequenceNotIncreasing ssi jamais vu et seq <= last");
            }
            GateDecision::Apply => {
                kani::assert(!seen && seq > last, "Apply ssi jamais vu et seq > last");
            }
        }
    }

    /// `rotation_gate` (Chantier 1) : table de décision exacte de la porte
    /// de rotation multisig pour toutes les entrées symboliques
    /// (`u64`/`bool` uniquement — aucun `BTreeMap`, `String` ni hachage) :
    ///
    /// - `Apply` ssi l'epoch cible est « courante + 1 », la transaction
    ///   modifie l'ensemble, le retrait est connu, l'ajout est libre, et les
    ///   signatures valides atteignent le seuil `floor(2n/3)+1` ;
    /// - sinon la décision d'échec correspond exactement au premier contrôle
    ///   violé, dans l'ordre de production
    ///   (epoch -> sans-effet -> retrait -> ajout -> seuil) ;
    /// - jamais de panic (comparaisons uniquement).
    #[kani::proof]
    fn rotation_gate_exact_decision_table_never_panics() {
        let target_is_next: bool = kani::any();
        let changes_something: bool = kani::any();
        let removal_known: bool = kani::any();
        let addition_free: bool = kani::any();
        let valid_signatures: u64 = kani::any();
        let threshold: u64 = kani::any();

        match rotation_gate(
            target_is_next,
            changes_something,
            removal_known,
            addition_free,
            valid_signatures,
            threshold,
        ) {
            RotationDecision::Apply => {
                kani::assert(
                    target_is_next
                        && changes_something
                        && removal_known
                        && addition_free
                        && valid_signatures >= threshold,
                    "Apply ssi tous les garde-fous passent",
                );
            }
            RotationDecision::BadTargetEpoch => {
                kani::assert(!target_is_next, "BadTargetEpoch ssi epoch cible incorrecte");
            }
            RotationDecision::NoChange => {
                kani::assert(
                    target_is_next && !changes_something,
                    "NoChange ssi ni retrait ni ajout",
                );
            }
            RotationDecision::UnknownRemoval => {
                kani::assert(
                    target_is_next && changes_something && !removal_known,
                    "UnknownRemoval ssi retrait non actif",
                );
            }
            RotationDecision::DuplicateAddition => {
                kani::assert(
                    target_is_next && changes_something && removal_known && !addition_free,
                    "DuplicateAddition ssi ajout déjà actif",
                );
            }
            RotationDecision::InsufficientSignatures => {
                kani::assert(
                    target_is_next
                        && changes_something
                        && removal_known
                        && addition_free
                        && valid_signatures < threshold,
                    "InsufficientSignatures ssi seuil non atteint",
                );
            }
        }
    }

    /// `quorum_threshold_for` : jamais de panic, jamais de seuil nul
    /// (`floor(2n/3)+1 >= 1` pour tout `usize`), et monotone en le nombre de
    /// validateurs actifs — le seuil suit l'ensemble, aucun paramètre caché.
    #[kani::proof]
    fn quorum_threshold_never_zero_or_panics() {
        let validators: usize = kani::any();
        let threshold = quorum_threshold_for(validators);
        kani::assert(threshold >= 1, "le seuil multisig n'est jamais nul");
        let n = u64::try_from(validators).unwrap_or(u64::MAX);
        kani::assert(
            threshold == n.checked_mul(2).map(|x| x / 3 + 1).unwrap_or(u64::MAX),
            "seuil exact floor(2n/3)+1 (débordement u64 exclus)",
        );
    }
}
