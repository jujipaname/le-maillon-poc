//! Preuves Kani sur les **helpers purs** de `maillon-energy` — compilées
//! uniquement avec `--cfg kani` (`cargo kani`).
//!
//! Méthode (cf. README § Vérification formelle) : le hachage BLAKE3
//! (`delta_digest`, encodage postcard) n'est pas symbolisable par CBMC ; les
//! harnais construisant des lots complets avec 3309 octets de signature
//! ML-DSA symbolique ne terminent pas en temps/mémoire raisonnables. Ils ont
//! été **remplacés** par un harnais léger sur le helper pur
//! [`checked_totals_step`] (toutes entrées `u64` symboliques), utilisé
//! réellement par `EnergyBatch::recompute_totals`, `EnergyBatch::check_structure`
//! et `Gateway::seal_batch`.
//!
//! Les propriétés de niveau état (`apply_deltas_atomically` : conservation,
//! idempotence, **atomicité** — aucune mutation partielle) sont couvertes
//! par **proptest** sur collections concrètes dans
//! `tests/proptests_energy.rs`.
//!
//! Invariant prouvé ici : `checked_totals_step` ne panique jamais ;
//! `Ok` ssi les deux additions tiennent dans `u64` (résultats exacts),
//! sinon `Err(EnergyError::Overflow)`.

#[cfg(kani)]
mod kani_proofs {
    use crate::batch::checked_totals_step;
    use crate::EnergyError;

    /// `checked_totals_step` : jamais de panic ; `Ok` ssi les **deux**
    /// additions tiennent dans `u64`, avec les résultats exacts ;
    /// `Err(Overflow)` ssi l'une d'elles déborde.
    #[kani::proof]
    fn checked_totals_step_exact_or_overflow_never_panics() {
        let acc_in: u64 = kani::any();
        let acc_out: u64 = kani::any();
        let wh_in: u64 = kani::any();
        let wh_out: u64 = kani::any();

        match checked_totals_step(acc_in, acc_out, wh_in, wh_out) {
            Ok((new_in, new_out)) => {
                kani::assert(
                    acc_in.checked_add(wh_in).is_some() && acc_out.checked_add(wh_out).is_some(),
                    "Ok ssi les deux additions tiennent dans u64",
                );
                assert_eq!(
                    new_in,
                    acc_in.checked_add(wh_in).expect("Ok => pas d'overflow"),
                    "total entrée exact"
                );
                assert_eq!(
                    new_out,
                    acc_out.checked_add(wh_out).expect("Ok => pas d'overflow"),
                    "total sortie exact"
                );
            }
            Err(EnergyError::Overflow) => {
                kani::assert(
                    acc_in.checked_add(wh_in).is_none() || acc_out.checked_add(wh_out).is_none(),
                    "Overflow ssi l'une des deux additions déborde",
                );
            }
            Err(_) => panic!("checked_totals_step ne renvoie que Ok ou Err(Overflow)"),
        }
    }
}
