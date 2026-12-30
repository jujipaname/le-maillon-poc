//! Helpers purs de la monnaie locale — aucun état, aucune panique :
//! arithmétique vérifiée (`checked_*`) et tables de décision exactes.
//!
//! Ce sont les cibles des preuves Kani (Tâche 3, `src/proofs.rs`) :
//! `carence_gate` (porte de carence), `unlock_time` (déblocage) et
//! `net_amount` (net de reconversion), sur des entrées `u64`/`i64`
//! entièrement symboliques. NOTE : `mul_bps` est volontairement **hors
//! Kani** — la multiplication 64×64 symbolique sature CBMC (mesuré > 10 min
//! à 99 % CPU avant arrêt) ; il reste couvert par les tests unitaires et le
//! proptest. Les propriétés de niveau grand livre (collections, chaînes,
//! digests) sont couvertes par proptest dans `tests/proptests_currency.rs`.

use crate::CurrencyError;

/// Dénominateur des points de base : `fee = floor(amount * bps / 10_000)`.
pub const BPS_DENOMINATOR: u64 = 10_000;

/// Décision exacte de la porte de carence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CarenceDecision {
    /// Appliquer : la part débloquée couvre le montant.
    Apply,
    /// Montant nul (l'appelant rejette avec `ZeroAmount`).
    ZeroAmount,
    /// Solde total insuffisant (débloquées + verrouillées).
    InsufficientBalance,
    /// Le montant n'est couvert que par des tranches verrouillées
    /// (carence : reconversion refusée, paiement local autorisé).
    LockedBalance,
}

/// Frais en points de base : `floor(amount * bps / BPS_DENOMINATOR)`,
/// sans overflow silencieux (`checked_mul`).
pub fn mul_bps(amount: u64, bps: u64) -> Result<u64, CurrencyError> {
    if bps > BPS_DENOMINATOR {
        return Err(CurrencyError::InvalidFeeBps(bps));
    }
    let product = amount.checked_mul(bps).ok_or(CurrencyError::Overflow)?;
    Ok(product / BPS_DENOMINATOR)
}

/// Table de décision exacte de la carence :
/// - `ZeroAmount` ssi `amount == 0` ;
/// - `InsufficientBalance` ssi `amount > 0 && unlocked < amount && total < amount` ;
/// - `LockedBalance` ssi `amount > 0 && unlocked < amount && total >= amount` ;
/// - `Apply` ssi `amount > 0 && unlocked >= amount`.
pub fn carence_gate(amount: u64, total_balance: u64, unlocked_balance: u64) -> CarenceDecision {
    if amount == 0 {
        return CarenceDecision::ZeroAmount;
    }
    if unlocked_balance < amount {
        if total_balance < amount {
            CarenceDecision::InsufficientBalance
        } else {
            CarenceDecision::LockedBalance
        }
    } else {
        CarenceDecision::Apply
    }
}

/// Horodatage de déblocage : durée négative refusée
/// (`InvalidLockDuration`), addition vérifiée (`Overflow`).
pub fn unlock_time(created_at_ms: i64, lock_duration_ms: i64) -> Result<i64, CurrencyError> {
    if lock_duration_ms < 0 {
        return Err(CurrencyError::InvalidLockDuration(lock_duration_ms));
    }
    created_at_ms.checked_add(lock_duration_ms).ok_or(CurrencyError::Overflow)
}

/// Net de reconversion : `amount - fee`, soustraction vérifiée —
/// `Err(Overflow)` ssi `fee > amount` (jamais de wrap silencieux).
pub fn net_amount(amount: u64, fee: u64) -> Result<u64, CurrencyError> {
    amount.checked_sub(fee).ok_or(CurrencyError::Overflow)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mul_bps_is_exact_or_floors() {
        // Vecteur P0 : 3 % de 12 500 000 = 375 000.
        assert_eq!(mul_bps(12_500_000, 300).expect("ok"), 375_000);
        assert_eq!(mul_bps(1, 300).expect("ok"), 0, "floor vers 0");
        assert_eq!(mul_bps(0, 300).expect("ok"), 0);
        assert_eq!(mul_bps(5_000_000, 300).expect("ok"), 150_000);
    }

    #[test]
    fn mul_bps_overflow_is_rejected() {
        // u64::MAX * 2 déborde => Err(Overflow) (pas de wrap silencieux).
        assert!(matches!(mul_bps(u64::MAX, 2), Err(CurrencyError::Overflow)));
    }

    #[test]
    fn mul_bps_rejects_bps_above_denominator() {
        assert_eq!(mul_bps(100, 10_001), Err(CurrencyError::InvalidFeeBps(10_001)));
        assert_eq!(mul_bps(100, 10_000).expect("ok"), 100);
    }

    #[test]
    fn carence_gate_covers_the_exact_decision_table() {
        assert_eq!(carence_gate(0, 100, 100), CarenceDecision::ZeroAmount);
        assert_eq!(carence_gate(0, 0, 0), CarenceDecision::ZeroAmount);
        assert_eq!(carence_gate(50, 100, 100), CarenceDecision::Apply);
        assert_eq!(carence_gate(100, 100, 100), CarenceDecision::Apply);
        // verrouillé : total suffit mais pas la part débloquée
        assert_eq!(carence_gate(50, 100, 0), CarenceDecision::LockedBalance);
        assert_eq!(carence_gate(100, 100, 0), CarenceDecision::LockedBalance);
        // insuffisant : même le total ne suffit pas
        assert_eq!(carence_gate(150, 100, 100), CarenceDecision::InsufficientBalance);
        assert_eq!(carence_gate(100, 0, 0), CarenceDecision::InsufficientBalance);
    }

    #[test]
    fn unlock_time_adds_or_rejects() {
        assert_eq!(
            unlock_time(1_700_000_000_000, 2_592_000_000).expect("ok"),
            1_702_592_000_000
        );
        assert_eq!(unlock_time(0, 0).expect("ok"), 0);
        assert_eq!(unlock_time(10, -1), Err(CurrencyError::InvalidLockDuration(-1)));
        assert!(matches!(unlock_time(i64::MAX, 1), Err(CurrencyError::Overflow)));
    }

    #[test]
    fn net_amount_is_exact_or_rejected() {
        // Vecteur P0 : 12 500 000 bruts - 375 000 de frais = 12 125 000.
        assert_eq!(net_amount(12_500_000, 375_000).expect("ok"), 12_125_000);
        assert_eq!(net_amount(5_000_000, 150_000).expect("ok"), 4_850_000);
        assert_eq!(net_amount(0, 0).expect("ok"), 0);
        // fee > amount => Err(Overflow) (pas de wrap silencieux).
        assert_eq!(net_amount(100, 101), Err(CurrencyError::Overflow));
    }
}
