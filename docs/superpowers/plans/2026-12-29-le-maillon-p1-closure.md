# Le Maillon P1 — Clôture (Socle Monnaie Locale + Matériaux/Fiches terrain) — Plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Clore le reste de P1 sur `feat/p1-phase2` : crate `maillon-currency` (monnaie locale mode test, signée ML-DSA-65, tranches datées/carence, Kani + Proptest), CLI `currency-demo`, spec matérielle terrain et 2 fiches terrain, avec gates vertes.

**Architecture:** Nouveau crate `maillon-currency` autonome (dépend de `maillon-crypto` + types `maillon-state`), grand livre déterministe ordonné `CurrencyLedger` avec racine BLAKE3 propre, transactions signées ML-DSA-65 à domaine dédié, tranches datées FIFO avec carence (paiement local libre, reconversion seulement après déblocage), application atomique par staging. Aucune modification de `StateContent` ni des `state_root` énergie. Livrables docs statiques.

**Tech Stack:** Rust 2021 (workspace `maillon-core`), `ml-dsa` via `maillon-crypto`, BLAKE3, postcard, serde, thiserror, proptest, Kani 0.69, clap, serde_json.

**Spec:** `docs/superpowers/specs/2026-12-29-le-maillon-p1-closure-design.md`

## Global Constraints

- Workspace : `~/projets/le-maillon-poc/maillon-core` (V3). Branche `feat/p1-phase2`. Commits **locaux uniquement** : aucun `git push`, `merge` ou `tag`.
- Ne pas modifier le P0 Python (`src/`, `tests/`, `docs/PLAN_P0.md`, `poc_p1_bft_pq/`).
- Aucun flottant dans `crypto`, `state`, `energy`, `currency` : entiers `u32`/`u64`/`i64` + `checked_*`.
- `#![forbid(unsafe_code)]`, `#![deny(trivial_casts, trivial_numeric_casts)]`, lints workspace.
- Encodage canonique : `maillon_crypto::canonical_encode`/`canonical_decode` (postcard) ; domaines explicites via `hash_domain`.
- Signatures : uniquement via `maillon_crypto::{SecretKey, PublicKey, Signature}` (ML-DSA-65, 3309 o).
- Aucune nouvelle dépendance externe : réutiliser les dépendances workspace (`maillon-crypto`, `maillon-state`, `postcard`, `serde`, `thiserror`, `proptest`, `serde_json`, `clap`). Pas de `chrono`, pas de `rand` en production.
- Préfixe PATH sur la V3 : `export PATH="$HOME/.cargo/bin:$PATH"` avant tout `cargo`.
- Gates obligatoires à la fin de chaque tâche : `cargo test --release --workspace` vert, `git diff --check` propre, commit atomique.
- Fichiers non suivis préexistants à ne pas toucher : `.commitmsg-*.txt`, `cargo-x9`, `opencode.jsonc*`, `verif_formelle.sh`.

## Review Focus

- **Rejeu / double dépense** : une même transaction renvoyée (même nonce) doit être rejetée sans mutation (`NonceMismatch`) ; deux transactions au même nonce avec contenus différents ne doivent jamais passer toutes les deux.
- **Carence** : un paiement local (`Transfer`) reste accepté avant `unlock_at_ms` en conservant les métadonnées de tranche ; une `Reconvert` utilisant une part verrouillée doit être refusée même si le solde total est suffisant (`LockedBalance`), et acceptée une fois l'horloge avancée.
- **Atomicité** : toute transaction invalide (signature, nonce, montant, rôle, carence, débordement) laisse l'encodage canonique du grand livre (donc `ledger_root`) strictement identique.
- **Découpe partielle / FIFO** : l'ordre `(unlock_at_ms, minted_at_ms, id)` est respecté ; la partie dépensée garde l'id source, le reliquat devient `"{ancien_id}:rest:{tx_id}"` avec les mêmes métadonnées, le destinataire reçoit `"{tx_id}:out:{index}"`.
- **Conservation** : `minted_total == Σ soldes + burned_total` après chaque tentative ; `fee = floor(amount * fee_bps / 10_000)` sans overflow silencieux.

---

### Task 1: Crate `maillon-currency` — types, encodage canonique, transactions signées

**Files:**
- Modify: `maillon-core/Cargo.toml` (ajouter `"crates/maillon-currency"` à `members`, et `maillon-currency = { path = "crates/maillon-currency" }` sous `[workspace.dependencies]`)
- Create: `maillon-core/crates/maillon-currency/Cargo.toml`
- Create: `maillon-core/crates/maillon-currency/src/lib.rs`
- Create: `maillon-core/crates/maillon-currency/src/types.rs`
- Create: `maillon-core/crates/maillon-currency/src/tx.rs`
- Test: `maillon-core/crates/maillon-currency/tests/tx.rs`

**Interfaces:**
- Consumes: `maillon_crypto::{canonical_encode, canonical_decode, hash_domain, Hash32, PublicKey, SecretKey, Signature}` ; `maillon_state::AccountId`.
- Produces (réutilisés par Tasks 2–4) :
  - `Units(pub u64)`, `UNITS_PER_MDS: u64 = 1_000_000`, `Role { Citizen, Merchant, Association }`, `TrancheId(pub String)`, `TxId(pub String)`, `Tranche { id, amount, minted_at_ms, unlock_at_ms, origin_tx_id }` ;
  - `TX_DOMAIN: &str = "le-maillon/currency-tx/v1"`, `TX_ID_DOMAIN: &str = "le-maillon/currency-tx-id/v1"`, `CurrencyTxKind { Mint { to, amount, lock_duration_ms }, Transfer { to, amount }, Reconvert { amount } }`, `TxBody { from, kind, created_at_ms, nonce }`, `CurrencyTx { body, signature }`, `CurrencyTx::sign(body, &SecretKey) -> CurrencyTx`, `CurrencyTx::tx_id(&self) -> TxId`, `CurrencyTx::verify_signature(&self, &PublicKey) -> bool`, `tx_id_of(&TxBody) -> TxId` ;
  - `CurrencyError` avec variantes : `UnknownAccount(String)`, `InvalidSignature`, `NonceMismatch { expected: u64, got: u64 }`, `ZeroAmount`, `SelfTransfer`, `InsufficientBalance { available: u64, requested: u64 }`, `LockedBalance { eligible: u64, requested: u64 }`, `UnauthorizedMint(String)`, `DuplicateAccount(String)`, `InvalidLockDuration(i64)`, `InvalidFeeBps(u64)`, `Overflow`, `ConservationBroken` (variantes ajoutées si besoin en Task 2, sans renommer celles-ci).

- [ ] **Step 1: Créer le squelette du crate**

`maillon-core/crates/maillon-currency/Cargo.toml` :

```toml
[package]
name = "maillon-currency"
version.workspace = true
edition.workspace = true
license.workspace = true
publish.workspace = true
rust-version.workspace = true
description = "Socle monnaie locale P1 (mode test, sans euros réels) : portefeuille, transactions signées ML-DSA-65, tranches datées et carence"

[dependencies]
maillon-crypto.workspace = true
maillon-state.workspace = true
postcard.workspace = true
serde.workspace = true
thiserror.workspace = true

[dev-dependencies]
proptest.workspace = true

[lints]
workspace = true
```

- [ ] **Step 2: Écrire les tests de transaction (rouges)**

`tests/tx.rs` doit contenir exactement ces tests (noms et assertions) :

```rust
use maillon_crypto::{canonical_decode, canonical_encode, SecretKey};
use maillon_state::AccountId;
use maillon_currency::{tx_id_of, CurrencyTx, CurrencyTxKind, TxBody, Units};

fn key(seed: u8) -> SecretKey { SecretKey::from_seed(&[seed; 32]).expect("clé") }
fn body() -> TxBody {
    TxBody {
        from: AccountId("citoyen-1".into()),
        kind: CurrencyTxKind::Transfer { to: AccountId("commercant-1".into()), amount: Units(6_000_000) },
        created_at_ms: 1_700_000_000_000,
        nonce: 0,
    }
}

#[test]
fn tx_id_is_deterministic_and_binds_body() {
    let b = body();
    assert_eq!(tx_id_of(&b), tx_id_of(&b));
    assert_eq!(tx_id_of(&b).0.len(), 64);
    let mut other = b.clone();
    other.nonce = 1;
    assert_ne!(tx_id_of(&b), tx_id_of(&other));
}

#[test]
fn sign_and_verify_roundtrip_uses_mldsa65() {
    let sk = key(301);
    let tx = CurrencyTx::sign(body(), &sk);
    assert_eq!(tx.signature.as_bytes().len(), 3309);
    assert!(tx.verify_signature(&sk.public_key()));
    assert_eq!(tx.tx_id(), tx_id_of(&tx.body));
    // signature déterministe (variante ML-DSA déterministe de maillon-crypto)
    assert_eq!(tx.signature, CurrencyTx::sign(body(), &sk).signature);
}

#[test]
fn tampered_body_or_wrong_key_is_rejected() {
    let sk = key(301);
    let mut tx = CurrencyTx::sign(body(), &sk);
    assert!(!tx.verify_signature(&key(302).public_key()));
    tx.body.kind = CurrencyTxKind::Transfer { to: AccountId("commercant-2".into()), amount: Units(6_000_000) };
    assert!(!tx.verify_signature(&sk.public_key()));
}

#[test]
fn canonical_roundtrip_of_signed_tx() {
    let sk = key(301);
    let tx = CurrencyTx::sign(body(), &sk);
    let bytes = canonical_encode(&tx).expect("encode");
    let back: CurrencyTx = canonical_decode(&bytes).expect("decode");
    assert_eq!(back, tx);
}
```

- [ ] **Step 3: Vérifier que les tests échouent (crate absent)**

Run: `cd maillon-core && cargo test --release -p maillon-currency --test tx`
Expected: FAIL (le crate `maillon-currency` n'existe pas encore / symboles manquants).

- [ ] **Step 4: Implémenter `types.rs`, `tx.rs`, `lib.rs`**

- `types.rs` : `Units`, `UNITS_PER_MDS`, `Role`, `TrancheId`, `TxId`, `Tranche` — tous `#[derive(Debug, Clone, PartialEq, Eq, ..., Serialize, Deserialize)]` ; `TrancheId`/`TxId` en `#[serde(transparent)]`.
- `tx.rs` : constantes `TX_DOMAIN`, `TX_ID_DOMAIN` ; `CurrencyTxKind`, `TxBody`, `CurrencyTx` ; `tx_id_of(body)` calcule `TxId(hex(hash_domain(TX_ID_DOMAIN, &canonical_encode(body)?).as_bytes()))` (encoder `Hash32` en hex : `hash.0.iter().map(|b| format!("{b:02x}")).collect::<String>()` — pas de dépendance `hex` côté crate si non nécessaire, ou utiliser `hex` seulement s'il est ajouté ; préférer l'encodage manuel) ; `CurrencyTx::sign` signe `key.sign(TX_DOMAIN, &canonical_encode(&body)?)` ; `verify_signature` ⇒ `PublicKey::verify(TX_DOMAIN, &canonical_encode(&self.body)?, pk, &self.signature)`.
- `lib.rs` : `#![forbid(unsafe_code)] #![deny(trivial_casts, trivial_numeric_casts)]`, modules privés `types`, `tx`, exports publics (`pub use ...`), `mod currency_error` ou `CurrencyError` défini dans `lib.rs` avec `thiserror::Error`.
- Ajouter le membre au workspace (`maillon-core/Cargo.toml`) et la dépendance workspace.

- [ ] **Step 5: Vérifier les tests verts et committer**

Run: `cd maillon-core && cargo test --release -p maillon-currency --test tx`
Expected: `4 passed`.
Run: `git diff --check && git status --short`
Expected: diff propre, commits atomiques.

```bash
git add Cargo.toml Cargo.lock crates/maillon-currency
git commit -m "feat(maillon-currency): types, transactions signées ML-DSA-65 et tx_id canonique"
```

---

### Task 2: `CurrencyLedger` — tranches datées, carence, FIFO, application atomique

**Files:**
- Create: `maillon-core/crates/maillon-currency/src/ledger.rs`
- Create: `maillon-core/crates/maillon-currency/src/helpers.rs` (helpers purs : `mul_bps`, `carence_gate`, `unlock_time`, `CarenceDecision`)
- Modify: `maillon-core/crates/maillon-currency/src/lib.rs` (modules + exports)
- Test: `maillon-core/crates/maillon-currency/tests/ledger.rs`
- Test: `maillon-core/crates/maillon-currency/tests/proptests_currency.rs`

**Interfaces:**
- Consumes: tout Task 1 ; `maillon_crypto::{hash_domain, Hash32, PublicKey, SecretKey, canonical_encode}` ; `maillon_state::AccountId`.
- Produces (utilisés par Tasks 3–4) :
  - `pub const BPS_DENOMINATOR: u64 = 10_000;`, `pub const LEDGER_ROOT_DOMAIN: &str = "le-maillon/currency-ledger/v1";`, `pub const DEFAULT_FEE_BPS: u64 = 300;`
  - `pub enum CarenceDecision { Apply, ZeroAmount, InsufficientBalance, LockedBalance }`
  - `pub fn mul_bps(amount: u64, bps: u64) -> Result<u64, CurrencyError>`
  - `pub fn carence_gate(amount: u64, total_balance: u64, unlocked_balance: u64) -> CarenceDecision`
  - `pub fn unlock_time(created_at_ms: i64, lock_duration_ms: i64) -> Result<i64, CurrencyError>`
  - `pub fn net_amount(amount: u64, fee: u64) -> Result<u64, CurrencyError>`
  - `pub struct LedgerAccount { pub role: Role, pub public_key: PublicKey, pub nonce: u64, pub tranches: Vec<Tranche> }`
  - `pub struct LedgerEffect { pub tx_id: TxId, pub spent_tranche_ids: Vec<TrancheId>, pub new_tranche_ids: Vec<TrancheId>, pub fee: Units, pub net: Units, pub burned: Units }`
  - `pub struct CurrencyLedger` avec : `genesis(fee_bps: u64) -> Result<CurrencyLedger, CurrencyError>`, `add_account(&mut self, account: AccountId, role: Role, public_key: PublicKey) -> Result<(), CurrencyError>`, `apply_tx(&mut self, tx: &CurrencyTx, now_ms: i64) -> Result<LedgerEffect, CurrencyError>`, `balance(&self, &AccountId) -> Units`, `unlocked_balance(&self, &AccountId, now_ms: i64) -> Units`, `tranches(&self, &AccountId) -> Option<&[Tranche]>`, `role(&self, &AccountId) -> Option<Role>`, `next_nonce(&self, &AccountId) -> Option<u64>`, `fee_bps(&self) -> u64`, `minted_total(&self) -> u64`, `burned_total(&self) -> u64`, `fees_total(&self) -> u64`, `reconverted_gross_total(&self) -> u64`, `simulated_exit_total(&self) -> u64`, `check_conservation(&self) -> Result<(), CurrencyError>`, `ledger_root(&self) -> Hash32`.

- [ ] **Step 1: Écrire les helpers purs + tests unitaires dans `helpers.rs`**

```rust
pub fn mul_bps(amount: u64, bps: u64) -> Result<u64, CurrencyError> {
    if bps > BPS_DENOMINATOR { return Err(CurrencyError::InvalidFeeBps(bps)); }
    let product = amount.checked_mul(bps).ok_or(CurrencyError::Overflow)?;
    Ok(product / BPS_DENOMINATOR)
}

pub fn carence_gate(amount: u64, total_balance: u64, unlocked_balance: u64) -> CarenceDecision {
    if amount == 0 { return CarenceDecision::ZeroAmount; }
    if unlocked_balance < amount {
        if total_balance < amount { CarenceDecision::InsufficientBalance }
        else { CarenceDecision::LockedBalance }
    } else { CarenceDecision::Apply }
}

pub fn unlock_time(created_at_ms: i64, lock_duration_ms: i64) -> Result<i64, CurrencyError> {
    if lock_duration_ms < 0 { return Err(CurrencyError::InvalidLockDuration(lock_duration_ms)); }
    created_at_ms.checked_add(lock_duration_ms).ok_or(CurrencyError::Overflow)
}

pub fn net_amount(amount: u64, fee: u64) -> Result<u64, CurrencyError> {
    amount.checked_sub(fee).ok_or(CurrencyError::Overflow)
}
```

Tests unitaires (`#[cfg(test)] mod tests` dans `helpers.rs` ou `tests/ledger.rs`) : `mul_bps(12_500_000, 300) == 375_000`, `mul_bps(1, 300) == 0` (floor), `mul_bps(u64::MAX, 2)` → `Ok` si produit tient (u64::MAX*2 overflow ⇒ `Err(Overflow)` réellement), `mul_bps(100, 10_001)` → `InvalidFeeBps`, `carence_gate` sur les 4 branches, `unlock_time(-1)` refusé, `unlock_time(i64::MAX, 1)` → `Overflow`.

- [ ] **Step 2: Écrire les tests du grand livre (rouges)**

`tests/ledger.rs` : initialiser un ledger `genesis(300)`, comptes `assoc` (Association, seed 101), `citoyen-1`..`citoyen-2` (Citizen, seeds 301–302), `commercant-1` (Merchant, seed 401). Tests exacts :

1. `mint_creates_dated_tranche` : mint 20 MDS à `citoyen-1` avec `lock_duration_ms = 30*86_400_000` à `t0 = 1_700_000_000_000` ⇒ `balance == 20_000_000`, une tranche `id == "{tx_id}:0"`, `unlock_at_ms == t0 + 2_592_000_000`, `origin_tx_id == tx.tx_id()`, `minted_total == 20_000_000`.
2. `mint_requires_association_role` : `citoyen-1` tente un `Mint` ⇒ `Err(UnauthorizedMint("citoyen-1"))`, solde inchangé.
3. `transfer_before_unlock_is_accepted_and_keeps_metadata` : après le mint ci-dessus, `citoyen-1` transfère 6 MDS à `commercant-1` à `t0 + 1_000` ⇒ `Ok`, `balance(commercant-1) == 6_000_000`, sa tranche a `unlock_at_ms` et `minted_at_ms` d'origine, `spent_tranche_ids == [id source]`, reliquat chez `citoyen-1` = 14 MDS avec id `"{source}:rest:{tx_id}"`.
4. `reconvert_before_unlock_is_locked` : `citoyen-1` tente `Reconvert { amount: 5 MDS }` à `t0 + 1000` ⇒ `Err(LockedBalance { eligible: 0, requested: 5_000_000 })`.
5. `reconvert_after_unlock_applies_fee` : à `now = t0 + 2_592_000_001`, `commercant-1` (qui a 6 MDS débloqués) reconvertit `5_000_000` ⇒ `Ok`, `fee == 150_000`, `net == 4_850_000`, `burned == 5_000_000`, `fees_total == 150_000`, `simulated_exit_total == 4_850_000`, `burned_total == 5_000_000`, conservation vérifiée. Et le vecteur P0 : sur un compte disposant de 12 500 000 débloqués, `Reconvert { amount: 12_500_000 }` ⇒ `fee == 375_000`, `net == 12_125_000`.
6. `fifo_selection_and_partial_split` : compte avec deux tranches (une débloquée à 10, une à 20) ; dépense 15 ⇒ FIFO consomme d'abord la première en totalité puis 5 de la seconde (partielle : reliquat id `"{second}:rest:{tx_id}"`, même `unlock_at_ms`), `spent_tranche_ids.len() == 2`.
7. `nonce_replay_is_rejected` : rejouer exactement la même `CurrencyTx` ⇒ `Err(NonceMismatch { expected: 1, got: 0 })`, encodage canonique du ledger identique avant/après.
8. `invalid_txs_are_atomic` : pour chaque cas (signature altérée, inconnu destinataire, auto-transfert, montant nul, solde insuffisant, rôle, carence), `ledger_root()` avant == après.
9. `transfer_self_is_rejected` ⇒ `Err(SelfTransfer)`.
10. `unknown_accounts_rejected` ⇒ `Err(UnknownAccount(...))` pour `from` et `to`.
11. `duplicate_account_rejected` : `add_account` deux fois même id ⇒ `Err(DuplicateAccount(...))`.
12. `conservation_and_root_determinism` : deux ledgers construits avec la même séquence produisent le même `ledger_root()` ; tout échec laisse la racine identique.

`tests/proptests_currency.rs` : config proptest identique à `proptests_state.rs` (64 cas, seed 42, `failure_persistence: None`) ; séquence aléatoire de 1 à 40 opérations (mint/transfer/reconvert avec montants 0..50 MDS et temps 0..60 jours) sur 1 association + 2 citoyens + 1 commerçant ; après chaque opération (succès ou erreur) : `check_conservation() == Ok`, `minted_total == Σ balances + burned_total`, aucune panique/overflow, et si `apply_tx` échoue alors `canonical_encode(&ledger)` est identique à avant l'appel.

- [ ] **Step 3: Vérifier que les tests échouent**

Run: `cd maillon-core && cargo test --release -p maillon-currency --test ledger`
Expected: FAIL (types/ledger absents).

- [ ] **Step 4: Implémenter `ledger.rs`**

Contenu interne `CurrencyContent { accounts: BTreeMap<AccountId, LedgerAccount>, minted_total: u64, burned_total: u64, fees_total: u64, reconverted_gross_total: u64, simulated_exit_total: u64, fee_bps: u64 }` (dérivé `Serialize, Deserialize`). `CurrencyLedger { content: CurrencyContent }`.

`ledger_root()` = `hash_domain(LEDGER_ROOT_DOMAIN, &canonical_encode(&self.content).expect("encodage infaillible"))`.

`apply_tx(&mut self, tx: &CurrencyTx, now_ms: i64)` — ordre exact :
1. `let account = self.content.accounts.get(&tx.body.from).ok_or(UnknownAccount)?` ;
2. `if !tx.verify_signature(&account.public_key) return Err(InvalidSignature)` ;
3. `if tx.body.nonce != account.nonce return Err(NonceMismatch { expected: account.nonce, got: tx.body.nonce })` ;
4. branche selon `tx.body.kind` :
   - `Mint { to, amount, lock_duration_ms }` : `amount.0 > 0` sinon `ZeroAmount` ; `account.role == Association` sinon `UnauthorizedMint(from)` ; `to` enregistré sinon `UnknownAccount(to)` ; `let unlock = unlock_time(tx.body.created_at_ms, lock_duration_ms)?` ; `minted_total.checked_add(amount.0)` sinon `Overflow` ; crée tranche `id = format!("{}:0", tx.tx_id().0)` pour `to` avec `amount`, `minted_at_ms = tx.body.created_at_ms`, `unlock_at_ms = unlock`, `origin_tx_id = tx.tx_id()`.
   - `Transfer { to, amount }` : `amount.0 > 0` sinon `ZeroAmount` ; `to != from` sinon `SelfTransfer` ; `to` enregistré ; `carence_gate(amount.0, balance(from), balance(from))` doit être `Apply` (sinon `InsufficientBalance { available, requested }`) ; sélection FIFO sur toutes les tranches du sender triées `(unlock_at_ms, minted_at_ms, id)` ; pour chaque tranche consommée : part entière ou partielle, `spent_tranche_ids.push(id_source)` ; si partielle, le sender garde `Tranche { id: format!("{}:rest:{}", id_source, tx_id), amount: reste, ..mêmes métadonnées }` ; le destinataire reçoit pour chaque part `Tranche { id: format!("{}:out:{index}", tx_id), amount: part, minted_at_ms, unlock_at_ms, origin_tx_id }` (`index` = ordre de sélection 0-based).
   - `Reconvert { amount }` : `amount.0 > 0` sinon `ZeroAmount` ; `let total = balance(from); let unlocked = unlocked_balance(from, now_ms)` ; `carence_gate(amount.0, total, unlocked)` → `InsufficientBalance { available: total, requested }` ou `LockedBalance { eligible: unlocked, requested }` ; sélection FIFO restreinte aux tranches `unlock_at_ms <= now_ms` ; brûle les parts, met à jour `burned_total += amount.0`, `reconverted_gross_total += amount.0`, `fee = mul_bps(amount.0, fee_bps)?`, `net = amount.0 - fee`, `fees_total += fee`, `simulated_exit_total += net` (tous en `checked_add`).
5. `account.nonce += 1` (checked) ; **commit** : tout est calculé sur un clone `let mut staged = self.clone(); …` puis `*self = staged` seulement à la fin ; retourne `LedgerEffect`.
6. Après toute mutation, re-trier `account.tranches` par `(unlock_at_ms, minted_at_ms, id)` ; rejet `Overflow` sur tout `checked_add`.

`balance(account)` = somme `checked` des tranches (helper `checked_sum` interne, u64) ; `unlocked_balance(account, now_ms)` = somme des tranches avec `unlock_at_ms <= now_ms`. `check_conservation` vérifie `minted_total.checked_sub(burned_total) == Some(Σ balances)` (ou forme équivalente `minted_total == Σ balances + burned_total` avec checked_add).

- [ ] **Step 5: Tests verts + Proptest + commit**

Run: `cd maillon-core && cargo test --release -p maillon-currency`
Expected: tous les tests `ledger` + proptest verts.
Run: `git diff --check`

```bash
git add crates/maillon-currency Cargo.lock
git commit -m "feat(maillon-currency): grand livre monnaie locale — tranches datées, carence, FIFO et application atomique"
```

---

### Task 3: Preuves Kani des helpers purs (`maillon-currency`)

**Files:**
- Create: `maillon-core/crates/maillon-currency/src/proofs.rs`
- Modify: `maillon-core/crates/maillon-currency/src/lib.rs` (ajouter `#[cfg(kani)] mod proofs;`)
- Modify: `maillon-core/KANI_RESULTS.md` (section maillon-currency avec les sorties réelles)
- Modify: `maillon-core/README.md` (section Vérification formelle : mentionner les 3 harnais)

**Interfaces:**
- Consumes: `carence_gate`, `unlock_time`, `net_amount`, `CarenceDecision`, `CurrencyError`.
- Produces: harnesses Kani `carence_gate_exact_decision_table`, `unlock_time_exact_or_rejected_never_panics`, `net_amount_exact_or_rejected_never_panics`. NOTE : PAS de harnais Kani sur `mul_bps` — la multiplication 64×64 symbolique sature CBMC (mesuré > 10 min à 99 % CPU sur la V3 avant arrêt) ; `mul_bps` reste couvert par les tests unitaires et le proptest.

- [ ] **Step 1: Écrire `proofs.rs` (modèle : `crates/maillon-state/src/proofs.rs`)**

Trois `#[kani::proof]` dans `#[cfg(kani)] mod kani_proofs` :

1. `carence_gate_exact_decision_table` — `amount, total, unlocked: u64 = kani::any()` ; assertions exactes des 4 variantes : `ZeroAmount` ssi `amount == 0` ; `InsufficientBalance` ssi `amount > 0 && unlocked < amount && total < amount` ; `LockedBalance` ssi `amount > 0 && unlocked < amount && total >= amount` ; `Apply` ssi `amount > 0 && unlocked >= amount`.
2. `unlock_time_exact_or_rejected_never_panics` — `created_at_ms: i64 = kani::any(); lock: i64 = kani::any();` ; `Ok(v)` ⇒ `lock >= 0 && v == created_at_ms.checked_add(lock).expect("ok => pas d'overflow")` ; `Err(InvalidLockDuration(d))` ⇒ `lock < 0 && d == lock` ; `Err(Overflow)` ⇒ `lock >= 0 && created_at_ms.checked_add(lock).is_none()` ; autre ⇒ panic.
3. `net_amount_exact_or_rejected_never_panics` — `amount: u64 = kani::any(); fee: u64 = kani::any();` ; `Ok(v)` ⇒ `fee <= amount && v == amount - fee` ; `Err(Overflow)` ⇒ `fee > amount` ; autre ⇒ panic.

- [ ] **Step 2: Lancer chaque harnais individuellement**

Run (un par un, ne jamais lancer Kani sans `--harness`) :
```sh
export PATH="$HOME/.cargo/bin:$PATH"
cd maillon-core
cargo kani -p maillon-currency --harness carence_gate_exact_decision_table
cargo kani -p maillon-currency --harness unlock_time_exact_or_rejected_never_panics
cargo kani -p maillon-currency --harness net_amount_exact_or_rejected_never_panics
```
Expected: `VERIFICATION: SUCCESSFUL` pour chacun (quelques secondes à ~1 min chacun ; ne JAMAIS lancer de harnais sur `CurrencyLedger`/`BTreeMap` ni sur une multiplication 64×64 symbolique : Kani/CBMC sature).

- [ ] **Step 3: Consigner les preuves + commit**

Ajouter dans `KANI_RESULTS.md` une section `## maillon-currency (3 harnais)` avec pour chaque harnais la commande exacte et la ligne de sortie réelle `VERIFICATION: SUCCESSFUL` (copier-coller réel, pas de sortie inventée). Mettre à jour la liste des harnais dans le README.

```bash
git add crates/maillon-currency KANI_RESULTS.md README.md
git commit -m "test(maillon-currency): harnais Kani sur les helpers frais/carence/déblocage"
```

---

### Task 4: Scénario `currency_ong` + CLI `currency-demo` + métriques versionnées

**Files:**
- Create: `maillon-core/crates/maillon-currency/src/scenario.rs`
- Modify: `maillon-core/crates/maillon-currency/src/lib.rs` (exports scénario)
- Modify: `maillon-core/crates/maillon-cli/Cargo.toml` (dépendance `maillon-currency.workspace = true`)
- Modify: `maillon-core/Cargo.toml` (déjà ajouté en Task 1 : `maillon-currency` dans `[workspace.dependencies]`)
- Modify: `maillon-core/crates/maillon-cli/src/main.rs` (sous-commande `CurrencyDemo`)
- Create: `maillon-core/crates/maillon-cli/tests/currency_cli.rs`
- Create: `maillon-core/metrics/currency-ong.json` (généré par un run réel, pas à la main)

**Interfaces:**
- Consumes: `CurrencyLedger`, `CurrencyTx`, `CurrencyTxKind`, `TxBody`, `Units`, `Role`, `CurrencyMetrics`, `run_currency_ong() -> CurrencyMetrics`.
- Produces: `pub struct CurrencyMetrics { pub scenario: String, pub mode: String, pub accounts: u64, pub mints: u64, pub transfers: u64, pub reconversions_refused_locked: u64, pub reconversions_accepted: u64, pub minted_total: u64, pub burned_total: u64, pub fees_total: u64, pub simulated_exit_total: u64, pub balances_total: u64, pub conservation_ok: bool, pub ledger_root: String }` (`Debug, Clone, PartialEq, Eq, Serialize, Deserialize`) ; sous-commande `maillon currency-demo [--out FILE]`.

- [ ] **Step 1: Écrire le test CLI (rouge)**

`crates/maillon-cli/tests/currency_cli.rs` :
- `currency_demo_prints_valid_metrics_json` : exécute le binaire (`env!("CARGO_BIN_EXE_maillon")`) avec `currency-demo --out <tmp>/currency.json`, vérifie succès, JSON stdout = fichier écrit, champs : `scenario == "currency_ong"`, `mode == "test_sans_euros"`, `accounts == 8`, `mints == 5`, `transfers == 5`, `reconversions_refused_locked == 1`, `reconversions_accepted == 1`, `minted_total == 100_000_000`, `burned_total == 12_500_000`, `fees_total == 375_000`, `simulated_exit_total == 12_125_000`, `balances_total == 87_500_000`, `conservation_ok == true`, `ledger_root` longueur 64 hex.
- `currency_demo_is_deterministic` : deux exécutions ⇒ même `ledger_root` et même JSON complet.

- [ ] **Step 2: Vérifier l'échec**

Run: `cd maillon-core && cargo test --release -p maillon-cli --test currency_cli`
Expected: FAIL (commande inconnue).

- [ ] **Step 3: Implémenter `scenario.rs` et la commande**

Graines : association `101`, citoyens `301..=305`, commerçants `401..=402` via `SecretKey::from_seed(&[seed; 32])`. Comptes : `assoc/ong` (Association), `citoyen-1`..`citoyen-5` (Citizen), `commercant-1`, `commercant-2` (Merchant) — 8 comptes. `t0 = 1_700_000_000_000`, `LOCK_MS = 30 * 86_400_000 = 2_592_000_000`.

Déroulé : `CurrencyLedger::genesis(300)` ; émissions : l'association émet 20 MDS (`20_000_000`) à chaque citoyen avec `lock_duration_ms = LOCK_MS` (nonces de l'association 0..=4) ; paiements avant déblocage : chaque citoyen paie 6 MDS au commerçant `1` si index impair et `2` sinon (citoyens 1,3,5 → commerçant 1 ; 2,4 → commerçant 2), nonce 0 pour chacun ; `citoyen-1` tente `Reconvert { amount: Units(5_000_000) }` à `t0 + 1_000` ⇒ attendu `Err(LockedBalance)` (compter `reconversions_refused_locked`) ; `now = t0 + LOCK_MS + 1` ; `commercant-1` reconvertit `Units(12_500_000)` (nonce du commerçant : 0 après son mint reçu ? — le nonce est par compte émetteur de transactions : les commerçants n'ont encore émis aucune tx, donc nonce 0) ⇒ `Ok`, `fee == 375_000`, `net == 12_125_000` ; vérifier `check_conservation()`. Remplir `CurrencyMetrics` depuis l'état réel (soldes sommant via le ledger) et `ledger_root` en hex 64 caractères.

Dans `main.rs` : ajouter la variante clap `CurrencyDemo { #[arg(long)] out: Option<PathBuf> }`, l'exécuter, imprimer le JSON `serde_json::to_string_pretty`, écrire `--out` avec `create_dir_all` du parent (même motif que `EnergyIsolated`).

Générer le fichier versionné par un run réel :
```sh
cd maillon-core && cargo run --release -q -p maillon-cli -- currency-demo --out metrics/currency-ong.json
```

- [ ] **Step 4: Tests verts + commit**

Run: `cd maillon-core && cargo test --release -p maillon-cli --test currency_cli && cargo test --release -p maillon-currency`
Expected: PASS.
Run: `git diff --check`

```bash
git add crates/maillon-currency crates/maillon-cli Cargo.lock metrics/currency-ong.json
git commit -m "feat(maillon-cli): scénario currency-ong (mode test) et métriques JSON versionnées"
```

---

### Task 5: Livrables terrain — spécification matérielle + 2 fiches terrain

**Files:**
- Create: `docs/P1_MATERIAUX_TERRAIN.md`
- Create: `docs/terrain/fiche-micro-reseau-energie.md`
- Create: `docs/terrain/fiche-monnaie-locale-ong.md`

**Interfaces:**
- Consumes: rien (documents autonomes ; cohérents avec `docs/PLAN_P1_CORE_ENERGY.md` et le design P1).
- Produces: 3 fichiers Markdown.

- [ ] **Step 1: Rédiger `docs/P1_MATERIAUX_TERRAIN.md`**

Sections obligatoires, contenu concret et chiffré :
1. **Exigences terrain** : site isolé / village BFT 4–7 nœuds, alimentation discontinue, Wi-Fi Mesh 2,4 GHz, étanchéité, anti-falsification des relevés, clé post-quantique ML-DSA-65 (signature 3 309 o, clé publique 1 952 o, clé secrète étendue 4 032 o / graine 32 o).
2. **Choix du compteur** : tableau comparatif (impulsion/reed, Modbus RTU/TCP, TIC téléinfo, capteur ouvert I2C/SPI) avec coût, précision, disponibilité, intégration, risques ; recommandation : compteur à impulsion opto-isolée (LED pulse) en standard, TIC lorsque disponible, extension RS-485 Modbus pour compteurs industriels ; précision d'horodatage et anti-rejeu (`meter_seq`).
3. **Boîtier et stockage de la clé ML-DSA-65** : comparatif (ESP32-S3 Secure Boot v2 + flash encryption AES-XTS + graine dérivée eFuse ; MCU + TPM 2.0 ; Linux SBC CM4 + dm-crypt + TPM ; secure element classique ATECC608B — incompatible ML-DSA-65 à écarter explicitement) ; recommandation : ESP32-S3 + graine scellée en eFuse/flash chiffrée, jamais de clé privée en clair, procédure de provisioning usine et de remplacement (rotation de clé de compteur), journal d'audit local.
4. **Antenne et réseau** : maillage Wi-Fi 2,4 GHz, omnidirectionnelle 8–9 dBi sur mât / directionnelle 12–15 dBi pour lien long, budget de liaison indicatif (puissance 20 dBm, sensibilité −90 dBm, affaiblissement en espace libre à 1 km ≈ 100 dB), alimentation solaire + batterie dimensionnées, IP54/IP65.
5. **BOM indicative** (composants, quantités 1 et 5 nœuds, ordre de grandeur prix en € HT, sans engagement fournisseur).
6. **Points ouverts / à valider avec Flo** : entretiens terrain, cadrage juridique, choix fournisseur.

- [ ] **Step 2: Rédiger les 2 fiches terrain (1 page chacune, ~40–70 lignes)**

`docs/terrain/fiche-micro-reseau-energie.md` : titre, public cible (« gestionnaire de micro-réseau, association d'électrification rurale, ONG énergie »), ce que Le Maillon apporte en 5 lignes, comment ça marche en 5 lignes sans jargon, prérequis matériels (compteur, passerelle, antenne), ce que le porteur doit fournir (nb compteurs, producteurs/consommateurs, coupures fréquentes ?), 6–8 questions d'entretien numérotées, critères de stop (signaux négatifs clairs), prochaine étape et contact.

`docs/terrain/fiche-monnaie-locale-ong.md` : titre, public cible (« association de monnaie locale, ONG, trésorerie associative »), ce que Le Maillon apporte en 5 lignes (mode test sans euros réels, portefeuille, tranches datées, carence, paiements locaux, reconversion simulée), comment ça marche en 5 lignes sans jargon, ce que l'association doit fournir (rôles émetteur/commerçants/citoyens, durée de carence souhaitée, frais de reconversion), 6–8 questions d'entretien numérotées, critères de stop, prochaine étape et contact. Mentionner explicitement « aucun euro réel en mode test — cadrage juridique requis avant toute mise en circulation réelle ».

- [ ] **Step 3: Vérifier structure et longueur + commit**

Run:
```sh
wc -l docs/P1_MATERIAUX_TERRAIN.md docs/terrain/fiche-micro-reseau-energie.md docs/terrain/fiche-monnaie-locale-ong.md
```
Expected: chaque fiche ≤ 80 lignes, la spec matérielle ≥ 80 lignes, sections présentes (vérifier par `grep -n '^#'`).

```bash
git add docs/P1_MATERIAUX_TERRAIN.md docs/terrain
git commit -m "docs(p1): spécification matérielle terrain et fiches entretien micro-réseau / monnaie locale"
```

---

### Task 6: README, documentation d'état et gate de validation finale

**Files:**
- Modify: `maillon-core/README.md` (table des crates : ligne `maillon-currency` ; section socle monnaie locale ; compteur de tests mis à jour ; liste des harnais Kani)
- Modify: `docs/PLAN_P1_CORE_ENERGY.md` (ajouter une section « Clôture P1 (2026-12-29) » : socle monnaie locale, spec matérielle, fiches terrain, rappel des chantiers phase 2 et limites assumées)
- Modify: éventuellement `maillon-core/KANI_RESULTS.md` si non fait en Task 3

**Interfaces:**
- Consumes: tous les livrables Tasks 1–5.

- [ ] **Step 1: Mettre à jour le README**

Ajouter dans le tableau des crates : `maillon-currency` | socle monnaie locale P1 (mode test, sans euros réels) : portefeuille, transactions signées ML-DSA-65, tranches datées, carence, FIFO, conservation ; CLI `maillon currency-demo`. Documenter la commande, les métriques `metrics/currency-ong.json`, les 3 harnais Kani et le fait que la monnaie n'est pas encore branchée sur le BFT (`PayloadApplier`) en P1 — limite assumée, mode test.

- [ ] **Step 2: Lancer la gate complète**

```sh
export PATH="$HOME/.cargo/bin:$PATH"
cd ~/projets/le-maillon-poc/maillon-core
cargo test --release --workspace
cargo kani -p maillon-currency --harness carence_gate_exact_decision_table
cargo kani -p maillon-currency --harness unlock_time_exact_or_rejected_never_panics
cargo kani -p maillon-currency --harness net_amount_exact_or_rejected_never_panics
git diff --check
git status --short
```
Expected: tous les tests workspace verts (nouveau total ≥ 160 + nouveaux tests, 4 ignorés documents inchangés), les 3 harnais `VERIFICATION: SUCCESSFUL`, diff propre. Ne pas lancer les tests `#[ignore]` lourds (E2E réseau) dans cette gate sauf validation explicite ; les mentionner comme déjà validés dans les commits de phase 2.

- [ ] **Step 3: Commit final**

```bash
git add maillon-core/README.md maillon-core/KANI_RESULTS.md docs/PLAN_P1_CORE_ENERGY.md
git commit -m "docs(p1): clôture P1 — socle monnaie locale, matériaux terrain et fiches"
```

**Rappel des gates externes non franchies sans Flo** : revue indépendante du diff complet `main..feat/p1-phase2`, merge sur `main`, push, tag, et le run Gemma réel (serveur :8080 requis). Flo seul décide de ces franchissements.