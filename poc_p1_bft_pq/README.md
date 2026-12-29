# Mini-PoC P1 — BFT (Malachite) × ML-DSA-65 (FIPS 204)

PoC isolé de la mission P1 : brancher le moteur BFT éprouvé **Malachite** sur les
signatures post-quantiques **ML-DSA-65** (FIPS 204) pour les votes et les
en-têtes de blocs.

## Ce qui est réellement intégré (et ce qui ne l'est pas)

| Élément | Statut |
|---|---|
| Trait Malachite **`SigningScheme`** (`informalsystems-malachitebft-core-types` **0.5.0**, crates.io) | ✅ implémenté par `src/scheme.rs::MlDsa65Scheme`, vérifié au compile-time par `assert_signing_scheme::<MlDsa65Scheme>()` |
| Signatures ML-DSA-65 de **3309 octets**, clés publiques de **1952 octets**, graine 32 octets | ✅ mesurés et testés (crate `ml-dsa` 0.1.x RustCrypto, FIPS 204 final) |
| Erreur de décodage `Display` | ✅ `MlDsaDecodingError` (longueur stricte 3309 + erreur crypto) |
| Votes `Prevote`/`Precommit` + en-têtes signés par le proposeur, quorum 3/4 et 5/7, ≥ 20 blocs finalisés | ✅ harnais local (`src/harness.rs`) |
| **Runtime Malachite complet** (machine d'états, gossiped, `Context`, `SigningProvider`) | ❌ **NON exécuté** — voir la section « Honnêteté » ci-dessous |

### Honnêteté sur le périmètre

Le harnais n'est **pas** le runtime Malachite complet. Il utilise uniquement le
point d'extension réel de Malachite — le trait `SigningScheme` — pour signer et
vérifier les messages de consensus. Les étapes de consensus (proposition →
`Prevote` → `Precommit` → quorum → finalisation) sont mimétiques et nommées
explicitement dans `src/harness.rs`. L'intégration du `SigningProvider<Ctx>`
Malachite exige d'implémenter le trait `Context` complet (votes, propositions,
parties de proposition, extensions), hors périmètre d'un mini-PoC ; cela est
documenté comme suite plutôt que présenté comme fait.

## Structure

```
poc_p1_bft_pq/
├── Cargo.toml             # malachitebft-core-types 0.5.0 + ml-dsa 0.1.x + blake3
├── Cargo.lock             # verrouillé (reproductibilité)
├── src/
│   ├── scheme.rs          # MlDsa65Scheme : implémentation du trait Malachite SigningScheme
│   ├── harness.rs         # harnais 4/7 validateurs, votes/en-têtes, quorums 3/4 et 5/7
│   ├── bin/bench.rs       # benchmark (20 blocs × 2 réseaux) + metrics.json + RAM/CPU
│   └── lib.rs             # assertion compile-time du trait + tests unitaires
├── tests/negative.rs      # tests négatifs (vote forgé, signature invalide, etc.)
├── metrics.json           # mesures réelles (générées par une exécution réelle)
└── BENCHMARK_BFT_MLDSA.md # rapport de benchmark + verdict GO/NO-GO
```

## Commandes reproductibles exactes

`cargo` est installé dans `$HOME/.cargo/bin` (pas dans le PATH par défaut) :

```bash
cd poc_p1_bft_pq

# Build
$HOME/.cargo/bin/cargo build --release

# Tests (15 tests : unitaires + harnais + négatifs)
$HOME/.cargo/bin/cargo test --release

# Benchmark 4 validateurs (quorum 3/4) et 7 validateurs (quorum 5/7),
# 20 blocs consécutifs chacun, mesures + metrics.json
$HOME/.cargo/bin/cargo run --release --bin bench -- --out metrics.json --blocks 20
```

## Garanties du schéma

- Signature = **3309 octets** (contrôlé au runtime et par test), clé publique = **1952 octets**,
  graine privée = **32 octets** (FIPS 204, ML-DSA-65).
- `decode_signature` rejette toute longueur ≠ 3309 avec une erreur `Display`
  explicite ; une signature de bonne longueur mais falsifiée décode mais échoue
  à la vérification.
- Signatures **déterministes** (variante ML-DSA déterministe, contexte vide) :
  les benchmarks sont reproductibles (graines dérivées de BLAKE3 par validateur).

## Ce que mesure le benchmark

- Temps moyen et p95 de **signature** et **vérification** ML-DSA-65 ;
- **finalité par bloc** (cycle proposition → prevote → precommit → quorum) pour
  4 validateurs (quorum 3/4) et 7 validateurs (quorum 5/7) ;
- tailles filaires : signature, clé publique, vote signé complet, en-tête signé ;
- RAM (`VmRSS`/`VmHWM` depuis `/proc/self/status`) et CPU (`/proc/self/stat`,
  équivalent `getrusage`) ;
- 4 tests négatifs exécutés par le binaire (vote forgé, signature modifiée,
  mauvaise longueur, en-tête altéré) — preuves écrites dans `metrics.json`.

Les résultats complets et le verdict **GO/NO-GO** sont dans
[BENCHMARK_BFT_MLDSA.md](BENCHMARK_BFT_MLDSA.md).

## Limites connues

- Pas de réseau réel (aucun socket) : pas d'envoi de paquets, latence de
  propagation non modélisée ; la finalité mesurée ne contient que le coût CPU
  local (signatures + vérifications + quorum).
- Le p95 de signature inclut un échauffement (première signature ≈ 1,3 ms,
  typique de l'initialisation lazy des tables ml-dsa) ; les suivantes sont
  stables autour de la moyenne.
- `ml-dsa` n'a pas encore d'audit indépendant (indiqué par la crate elle-même).
