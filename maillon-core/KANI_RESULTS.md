# Résultats de vérification formelle (Kani 0.69.0 / CBMC 6.11.0)

Vérifications exécutées sur `feat/p1-formal-verification`, chaque harnais
**individuellement** (`cargo kani -p <crate> --harness <nom>`), puis les
crates entiers. Les harnais lourd historiques sur `State`/`BTreeMap`/`String`
et `EnergyBatch` (signature ML-DSA de 3309 octets) ont été supprimés : l'un
d'eux tournait > 1 h pour 6,3 Go de RAM sans terminer.

Les cibles de Kani sont les **helpers purs de production** (entrées
`u64`/`bool` symboliques uniquement) :

- `maillon_state::{checked_credit, checked_debit, record_reading_arithmetic,
  dedup_gate, rotation_gate, quorum_threshold_for}` (utilisés par
  `State::credit`, `State::debit`, `State::record_reading`,
  `State::apply_rotation` — Chantier 1, P1 phase 2) ;
- `maillon_energy::checked_totals_step` (utilisé par
  `EnergyBatch::recompute_totals`, `EnergyBatch::check_structure` et
  `Gateway::seal_batch`);
- `maillon_currency::{carence_gate, unlock_time, net_amount}` (utilisés par
  `CurrencyLedger::apply_tx` — clôture P1, feat/p1-phase2 ; `mul_bps`
  volontairement **hors** Kani : multiplication 64×64 symbolique saturant
  CBMC, couvert par tests unitaires + proptest).

## maillon-state (6 harnais, tous vérifiés)

Mise à jour Chantier 1 (feat/p1-phase2) : `cargo kani -p maillon-state`
exécuté après l'ajout de la gouvernance — **6 harnais vérifiés, 0 échec**
(sortie réelle : `Complete - 6 successfully verified harnesses, 0 failures,
6 total.`).

| Harnais | Invariant | Temps de vérification | VCC |
|---|---|---|---|
| `checked_credit_exact_or_overflow_never_panics` | jamais de panic ; `Ok` ssi `current + wh` tient dans `u64` (résultat exact), sinon `Err(Overflow)` | 1,23 s | 253 |
| `checked_debit_exact_or_insufficient_never_panics` | jamais de panic ; `Ok` ssi `wh <= current` (résultat exact), sinon `Err(Insufficient { available, requested })` exacts | 0,05 s | 9 |
| `record_reading_arithmetic_exact_and_conserves_never_panics` | jamais de panic/overflow ; entrées satisfaisant la conservation : `Ok` => totaux/stock exacts et `new_in == new_out + new_stored` ; `Err(Overflow)`/`Err(ConservationBroken)` caractérisés exactement | 10,47 s | 272 |
| `dedup_gate_exact_decision_table` | table de décision exacte Ignored / Conflicting / SequenceNotIncreasing / Apply pour toutes entrées symboliques | 0,03 s | 5 |
| `rotation_gate_exact_decision_table_never_panics` *(Chantier 1)* | table de décision exacte de la porte de rotation multisig (Apply / BadTargetEpoch / NoChange / UnknownRemoval / DuplicateAddition / InsufficientSignatures) pour toutes entrées `u64`/`bool` symboliques — aucun `BTreeMap`/`String`/hachage | 0,04 s | 13 |
| `quorum_threshold_never_zero_or_panics` *(Chantier 1)* | jamais de panic ; seuil `floor(2n/3)+1` exact et jamais nul pour tout `usize` symbolique (débordements `u64` exclus) | 0,29 s | 14 |

Sortie type (extraits réels) :

```text
SUMMARY:
 ** 0 of 253 failed (4 unreachable)

VERIFICATION:- SUCCESSFUL
Verification Time: 1.2305368s

Manual Harness Summary:
Complete - 1 successfully verified harnesses, 0 failures, 1 total.
```

Crates entiers (tous les harnais d'un coup) :

```text
$ cargo kani -p maillon-state
Complete - 6 successfully verified harnesses, 0 failures, 6 total.
$ cargo kani -p maillon-energy
Complete - 1 successfully verified harnesses, 0 failures, 1 total.
```

Mise à jour Chantier 1 (gouvernance/rotation par epoch, feat/p1-phase2) :
les 4 harnais historiques restent verts **sans modification**, les 2
nouveaux harnais (`rotation_gate_exact_decision_table_never_panics`,
`quorum_threshold_never_zero_or_panics`) ont chacun été vérifiés
individuellement puis avec le crate entier (commandes ci-dessous).

Note d'honnêteté : une première version du harnais
`record_reading_arithmetic` a été **rejetée par Kani** (contre-exemple réel :
`wh_out_total + stored` débordait `u64` dans l'hypothèse d'invariant) ; le
harnais a été corrigé (`wrapping_add` + `assume(in_total >= out_total)`,
hypothèse exactement équivalente à l'invariant d'un état réel) avant la
vérification réussie ci-dessus.

## maillon-energy (1 harnais, vérifié)

| Harnais | Invariant | Temps de vérification | VCC |
|---|---|---|---|
| `checked_totals_step_exact_or_overflow_never_panics` | jamais de panic ; `Ok` ssi **les deux** additions tiennent dans `u64` (résultats exacts), sinon `Err(Overflow)` | 1,34 s | 126 |

Problèmes CBMC typiques (petits) : p. ex. 68 494 variables / 152 625 clauses
pour le harnais énergie, 1 859 variables / 5 728 clauses pour `checked_debit`
— loin des limites ~30 s / ~1 Go du brief.

## maillon-currency (3 harnais, tous vérifiés)

Ajout clôture P1 (feat/p1-phase2, 2026-12-29). Les cibles sont les helpers
purs de la monnaie locale réellement utilisés par `CurrencyLedger::apply_tx`
(entrées `u64`/`i64` symboliques uniquement) : `carence_gate`,
`unlock_time` et `net_amount`.

**Note d'honnêteté : PAS de harnais Kani sur `mul_bps`.** Une première
version du harnais (`mul_bps_exact_or_overflow_never_panics`) a été **abandonnée**
avant vérification : la multiplication `u64 × u64` symbolique sature CBMC
(mesuré **> 10 min à 99 % CPU** sur la V3, job tué). `mul_bps` reste couvert
par les tests unitaires (`src/helpers.rs`) et le proptest
(`tests/proptests_currency.rs`). De même, aucun harnais n'est lancé sur
`CurrencyLedger` (`BTreeMap`/`String`/BLAKE3 symboliques — interdit).

Chaque harnais a été vérifié **individuellement** (`--harness`), sorties
réelles copiées ci-dessous :

| Harnais | Invariant | Temps de vérification | VCC |
|---|---|---|---|
| `carence_gate_exact_decision_table` | table de décision exacte des 4 variantes (ZeroAmount / InsufficientBalance / LockedBalance / Apply) pour toutes entrées `u64` symboliques | 0,04 s | 9 |
| `unlock_time_exact_or_rejected_never_panics` | jamais de panic ; `Ok` ssi `lock >= 0` et `created_at_ms + lock` tient dans `i64` (résultat exact), `Err(InvalidLockDuration)` ssi `lock < 0`, `Err(Overflow)` sinon | 0,38 s | 282 |
| `net_amount_exact_or_rejected_never_panics` | jamais de panic ; `Ok(v)` ssi `fee <= amount` avec `v == amount - fee` exact, `Err(Overflow)` ssi `fee > amount` | 0,35 s | 273 |

Sorties réelles (extraits, Kani 0.69.0 / CBMC 6.11.0) :

```text
$ cargo kani -p maillon-currency --harness carence_gate_exact_decision_table
RESULTS:
Check 1: ...carence_gate_exact_decision_table.unreachable.1  - Status: SUCCESS
Check 2: ...carence_gate_exact_decision_table.assertion.1    - Status: SUCCESS
         - Description: "LockedBalance ssi amount > 0 && unlocked < amount && total >= amount"
Check 3: ...carence_gate_exact_decision_table.assertion.2    - Status: SUCCESS
         - Description: "InsufficientBalance ssi amount > 0 && unlocked < amount && total < amount"
Check 4: ...carence_gate_exact_decision_table.assertion.3    - Status: SUCCESS
         - Description: "ZeroAmount ssi amount == 0"
Check 5: ...carence_gate_exact_decision_table.assertion.4    - Status: SUCCESS
         - Description: "Apply ssi amount > 0 && unlocked >= amount"
SUMMARY:
 ** 0 of 5 failed
VERIFICATION:- SUCCESSFUL
Verification Time: 0.0447107s
Complete - 1 successfully verified harnesses, 0 failures, 1 total.

$ cargo kani -p maillon-currency --harness unlock_time_exact_or_rejected_never_panics
SUMMARY:
 ** 0 of 101 failed (2 unreachable)
VERIFICATION:- SUCCESSFUL
Verification Time: 0.37576935s
Complete - 1 successfully verified harnesses, 0 failures, 1 total.

$ cargo kani -p maillon-currency --harness net_amount_exact_or_rejected_never_panics
SUMMARY:
 ** 0 of 93 failed (2 unreachable)
VERIFICATION:- SUCCESSFUL
Verification Time: 0.34817672s
Complete - 1 successfully verified harnesses, 0 failures, 1 total.
```

Les assertions exactes des harnais `unlock_time` et `net_amount` (Ok ssi
durée non négative / ssi `fee <= amount`, erreurs caractérisées exactement)
figurent toutes à `Status: SUCCESS` dans les sorties complètes.

## Commandes de reproduction

```sh
cd maillon-core
cargo kani -p maillon-state --harness checked_credit_exact_or_overflow_never_panics
cargo kani -p maillon-state --harness checked_debit_exact_or_insufficient_never_panics
cargo kani -p maillon-state --harness record_reading_arithmetic_exact_and_conserves_never_panics
cargo kani -p maillon-state --harness dedup_gate_exact_decision_table
cargo kani -p maillon-state --harness rotation_gate_exact_decision_table_never_panics
cargo kani -p maillon-state --harness quorum_threshold_never_zero_or_panics
cargo kani -p maillon-energy --harness checked_totals_step_exact_or_overflow_never_panics
cargo kani -p maillon-currency --harness carence_gate_exact_decision_table
cargo kani -p maillon-currency --harness unlock_time_exact_or_rejected_never_panics
cargo kani -p maillon-currency --harness net_amount_exact_or_rejected_never_panics
# crates entiers
cargo kani -p maillon-state
cargo kani -p maillon-energy
```

## Ce que Kani ne prouve PAS (couvert par proptest)

Les `BTreeMap`, `String` et digests BLAKE3 de l'état concret ne sont pas
model-checkés (voir README § Vérification formelle) ; les propriétés de
niveau état — conservation sur séquences aléatoires, idempotence, rejets
strictement atomiques, **atomicité de `apply_deltas_atomically` /
`apply_verified`** (aucune mutation partielle) — sont couvertes par proptest
dans `crates/maillon-state/tests/proptests_state.rs` et
`crates/maillon-energy/tests/proptests_energy.rs`, exécutés par
`cargo test --release --workspace`.
