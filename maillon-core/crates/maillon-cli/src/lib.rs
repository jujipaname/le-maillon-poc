//! maillon-cli — bibliothèque.
//!
//! Expose les modules de la CLI pour les tests d'intégration et les
//! réutilisations en tant que crate (binaire `maillon` : `src/main.rs`).

#![forbid(unsafe_code)]

/// Serveur P1 Énergie autonome (commande `serve-dashboard`, chantier 2).
pub mod dashboard;
/// Scénario de rotation de validateur `V7 → V8` (chantier 3), exposé par la
/// sous-commande `validator-rotation` et piloté par le pont
/// `maillon-gemma-bridge`.
pub mod rotation;
