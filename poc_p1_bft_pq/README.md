# Mini-PoC P1 — BFT (Malachite 0.5.0, runtime réel) × ML-DSA-65 (FIPS 204)

PoC isolé de la mission P1 : brancher le moteur BFT éprouvé **Malachite 0.5.0**
(moteur de consensus réel + réseau libp2p) sur les signatures post-quantiques
**ML-DSA-65** (FIPS 204) pour les votes, propositions, parties de proposition
et extensions de vote.

## Ce qui est réellement intégré

| Élément | Statut |
|---|---|
| Trait Malachite **`SigningScheme`** (`informalsystems-malachitebft-core-types` **0.5.0**, crates.io) | ✅ implémenté par `vendor/malachite-signing-mldsa` (ré-exporté dans `src/scheme.rs`), vérifié au compile-time par `assert_signing_scheme::<MlDsa65Scheme>()` |
| Signatures ML-DSA-65 de **3309 octets**, clés publiques de **1952 octets**, graine 32 octets | ✅ mesurés et testés (crate `ml-dsa` 0.1.3 RustCrypto, FIPS 204 final) |
| `TestContext::SigningScheme` + **`SigningProvider`** (votes / propositions / parties / extensions) passés de Ed25519 à **ML-DSA-65** | ✅ `vendor/malachite-test/src/{context.rs,signing.rs,codec/}` — le codec Protobuf réseau encode des signatures de 3309 octets |
| **Runtime Malachite complet** : moteur `informalsystems-malachitebft-engine` 0.5.0 + gossip libp2p (TCP+Noise+gossipsub), **4 et 7 nœuds = 4 et 7 processus séparés** sur `127.0.0.1` | ✅ `runtime/` + `runtime/tests/network_p1.rs` — **≥ 20 blocs consécutifs finalisés par chaque nœud**, mesures dans `metrics_runtime.json` |
| Résilience : 1 validateur coupé (3/4) → finalisation continue ; 2 coupés (2/4) → finalisation stoppée, **aucune sûreté violée** ; relance → resynchronisation (ValueSync) et reprise | ✅ phases B/C/D du test réseau |
| Vote forgé / signature ML-DSA-65 invalide | ✅ rejetés (codec réseau réel + `SigningProvider` réel) — phases E |
| Harnais local (benchmark isolé du schéma) | ✅ conservé (`src/harness.rs`, `cargo run --release --bin bench`) |

### Honnêteté sur le périmètre

- Le **moteur de consensus n'est pas modifié** : seule la couche de signature
  (schéma + provider + codec des signatures) est adaptée. C'est le point
  d'extension prévu par Malachite.
- L'identité réseau **libp2p** reste en Ed25519 (imposée par libp2p) ; elle est
  dérivée de manière déterministe de la graine ML-DSA-65 du validateur et ne
  signe **aucun** message de consensus.
- L'injection d'un vote forgé *sur le socket* libp2p exigerait de fabriquer une
  session noise + identité valides : le rejet est prouvé sur le chemin réel
  consommé par le moteur (décodage du codec réseau + vérification du
  `SigningProvider`), pas par injection TCP brute.
- Les tests d'intégration legacy de `vendor/malachite-test` (`tests/it`,
  `tests/unit`, qui codent en dur des signatures Ed25519 de 64 octets) sont
  désactivés (`test = false`) mais les crates vendorisées **compilent** ;
  les tests réseau équivalents sont fournis par `runtime/tests/network_p1.rs`.
- La sous-structure `runtime/src/state.rs` a été adaptée : l'app fournit à
  chaque hauteur l'ensemble de validateurs **complet** du genesis (au lieu de
  la rotation par sous-ensemble de l'exemple upstream), pour que les
  scénarios de résilience respectent la sémantique BFT standard (quorum 3/4).

## Structure

```
poc_p1_bft_pq/
├── Cargo.toml                        # workspace : crate racine + runtime + crates vendorisées
├── Cargo.lock                        # verrouillé (reproductibilité)
├── src/
│   ├── scheme.rs                     # ré-export du schéma ML-DSA-65 (crate vendorisée)
│   ├── harness.rs                    # harnais local 4/7 validateurs (benchmark isolé)
│   ├── bin/bench.rs                  # benchmark harnais local + metrics.json
│   └── lib.rs                        # assertion compile-time du trait + tests unitaires
├── tests/negative.rs                 # tests négatifs (vote forgé, signature invalide…)
├── runtime/                          # app "channel" Malachite 0.5.0 adaptée ML-DSA-65
│   ├── src/{main,node,state,app,…}.rs # binaire start/init/testnet (4 ou 7 nœuds)
│   └── tests/network_p1.rs           # TEST RÉSEAU RÉEL : 4+7 nœuds, 20 blocs, résilience
├── vendor/
│   ├── malachite-signing-mldsa/      # NOUVEAU crate : schéma ML-DSA-65 (API calquée sur signing-ed25519)
│   ├── malachite-test/               # TestContext/SigningProvider/codecs adaptés ML-DSA-65
│   └── malachite-test-cli/           # CLI testnet/start (inchangé, remanifesté)
├── metrics.json                      # mesures du harnais local (cargo run --bin bench)
├── metrics_runtime.json              # mesures du RUN RÉSEAU RÉEL (généré par le test)
├── var/runtime/<horodatage>/         # preuves brutes : logs des nœuds, homes, testnet
└── BENCHMARK_BFT_MLDSA.md            # rapport + verdict GO/NO-GO
```

## Commandes reproductibles exactes

`cargo` est installé dans `$HOME/.cargo/bin` (pas dans le PATH par défaut) :

```bash
cd poc_p1_bft_pq

# Build complet du workspace
$HOME/.cargo/bin/cargo build --release

# Tous les tests du workspace (34 tests : schéma, harnais, négatifs, vendor,
# CLI, codecs ML-DSA-65) — 100 % verts attendus
$HOME/.cargo/bin/cargo test --release --workspace

# Benchmark du harnais local (4/7 validateurs, 20 blocs) + metrics.json
$HOME/.cargo/bin/cargo run --release --bin bench -- --out metrics.json --blocks 20

# RUN RÉSEAU RÉEL (~90 s) : 4 nœuds (20 blocs + résilience A/B/C/D),
# puis 7 nœuds (20 blocs), preuves de rejet de votes forgés.
# Écrit metrics_runtime.json + logs dans var/runtime/<horodatage>/
$HOME/.cargo/bin/cargo test --release -p informalsystems-malachitebft-example-channel --test network_p1 -- --nocapture
```

Le test réseau génère le testnet avec le vrai CLI Malachite
(`testnet --nodes N --deterministic`), lance N **processus séparés** (`start`),
puis scrute les métriques Prometheus du moteur (`127.0.0.1:<port>/metrics`).

## Garanties du schéma

- Signature = **3309 octets** (contrôlé au runtime et par test), clé publique =
  **1952 octets**, graine privée = **32 octets** (FIPS 204, ML-DSA-65).
- Le codec Protobuf réseau encode une signature dans un message `Signature`
  de longueur variable : un **vote signé complet pèse 3355 octets sur le fil**
  (contre ~97 octets en Ed25519) — mesuré dans `metrics_runtime.json`.
- `decode_signature` rejette toute longueur ≠ 3309 ; une signature de bonne
  longueur mais falsifiée se décode mais **échoue à la vérification**
  (sémantique identique à la crate Ed25519 upstream).
- Signatures **déterministes** (variante ML-DSA déterministe, contexte vide) :
  clés `--deterministic` du testnet, exécutions reproductibles.

## Ce que mesure le run réseau réel (`metrics_runtime.json`)

- **20 blocs consécutifs finalisés par chacun des 4 nœuds** (et des 7 nœuds),
  comptés par la métrique du moteur `malachitebft_core_consensus_time_per_block_count` ;
- **latence de finalité par bloc** (moyenne/p95) : ≈ 530 ms (4 nœuds) et ≈ 550 ms
  (7 nœuds) — dont 500 ms de temporisation volontaire de l'application d'exemple ;
- **temps de signature et de vérification ML-DSA-65 mesurés PAR LE MOTEUR
  Malachite lui-même** (`signature_signing_time` / `signature_verification_time`) :
  ≈ 0,7 ms/signature, ≈ 0,16 ms/vérification ;
- **RAM/CPU par processus validateur** (`/proc/<pid>/status` et `/proc/<pid>/stat`) :
  ≈ 27–30 MB RSS, ≈ 0,5–0,8 s CPU pour 20 blocs ;
- **tailles filaires** du vote/de la proposition signés encodés par le codec réseau ;
- **résilience** : phases A/B/C/D + rejets de votes forgés.

## Limites connues

- Application d'exemple (mempool simulé, temporisation de 500 ms par bloc) :
  la latence mesurée inclut cette pause, pas seulement le coût du consensus.
- Un seul hôte : la latence réseau réelle (WAN) n'est pas modélisée ; les
  votes de 3355 octets coûtent ≈ 35× la bande passante d'Ed25519 en gossip.
- `ml-dsa` (RustCrypto) n'a pas encore d'audit indépendant (signalé par la crate) ;
  la crate `malachite-signing-mldsa` du PoC n'est pas auditée non plus.
- Coupures de validateurs simulées par SIGKILL du processus (pas de partitions
  réseau partielles).
