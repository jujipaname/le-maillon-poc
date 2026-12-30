# maillon-core — noyau P1 (vagues A + B)

Noyau d'état déterministe, module énergie et modes d'exécution du projet
**Le Maillon** (plan : `../docs/PLAN_P1_CORE_ENERGY.md`, briefs :
`../.superpowers/sdd/PLAN_P0/p1-core-*-brief.md`).

## Crates

| Crate | Rôle |
|---|---|
| `maillon-crypto` | ML-DSA-65 (FIPS 204) + BLAKE3 + Merkle + encodage canonique (postcard) |
| `maillon-state` | noyau d'état déterministe (BTreeMap, conservation stricte, journal, `PayloadApplier`) |
| `maillon-energy` | relevés signés, passerelles, `EnergyBatch` (racine Merkle), `EnergyApplier` |
| `maillon-isolated` | mode **Site Isolé** : scénario `energy_microgrid` en un seul processus |
| `maillon-bft` | mode **Village BFT** : le même noyau branché sur le **vrai runtime Malachite 0.5.0** (moteur consensus + libp2p, ML-DSA-65 via les crates vendorisés du PoC `../poc_p1_bft_pq/vendor/`), binaire `maillon-bft-node` |
| `maillon-cli` | commandes de reproduction et métriques JSON, serveur web P1 Énergie (`serve-dashboard`), rotation de validateur (`validator-rotation`, chantier 3), scénario monnaie locale (`currency-demo`, clôture P1) |
| `maillon-currency` | socle monnaie locale P1 (mode test, sans euros réels) : portefeuille, transactions signées ML-DSA-65, tranches datées, carence, FIFO, conservation ; CLI `maillon currency-demo` |
| `maillon-gemma-bridge` | pont comportemental Gemma 4 → **binaire réel `maillon-cli`** (chantier 3) : scénarios progressifs, mock LLM déterministe (`--dry-run`), planner OpenAI-compatible, rapport JSON — crate isolé (aucune dépendance projet) |

Règles : aucun flottant dans crypto/state/energy (u64/i64, `checked_*`) ;
encodage canonique binaire + BLAKE3 ; `#![forbid(unsafe_code)]`.

## Scénario `energy_microgrid` (commun aux deux modes)

12 compteurs (6 producteurs / 6 consommateurs), 2 passerelles, 24 pas de
15 min simulées → **48 lots** on-chain (2 × 24), signatures ML-DSA-65 réelles
des compteurs et des passerelles, racines de Merkle BLAKE3 des relevés signés.
288 relevés → 48 transactions batchées (**réduction 833 ‰ = 83,3 %**).

Totaux (identiques dans les deux modes, prouvés par tests) :
`wh_in_total = 152 640`, `wh_out_total = 105 120`, `stored_wh = 47 520`,
conservation stricte.

## Mode Site Isolé (vague A)

```sh
cd maillon-core
cargo run --release -p maillon-cli -- energy-isolated --out metrics/energy-isolated.json
cargo run --release -p maillon-cli -- verify-state --data-dir var/energy-isolated
```

## Mode Village BFT (vague B)

Le mode BFT exécute **4 vrais nœuds Malachite 0.5.0** (processus séparés sur
`127.0.0.1`, ports de base 27100/29100 + décalage unique par run) avec le
moteur de consensus réel, le transport libp2p réel et les signatures
ML-DSA-65 réelles. Chaque hauteur BFT transporte un lot réel du scénario
(dans les parties de proposition signées ML-DSA-65) ; au `Decided`, le
payload est décodé, vérifié via `maillon-energy` (structure + signature de
passerelle de confiance) puis appliqué au noyau `maillon-state` — un payload
invalide n'est **jamais** appliqué.

Déroulé du scénario E2E :

- **A** : 4 nœuds, 20 blocs finalisés par chacun ;
- **B** : coupure d'1 validateur (SIGKILL) → finalisation continue (3/4, quorum 3) ;
- **C** : coupure d'un 2e validateur (2/4 < quorum) → finalisation gelée,
  processus vivants, aucune violation de sûreté ;
- **D** : relance des 2 nœuds → reprise (ValueSync), rejeu du noyau d'état
  depuis le store, finalisation des 48 lots par tous les nœuds ;
- **E** : preuves de rejet sur les chemins réels (vote forgé via le codec
  Protobuf + provider ML-DSA-65 du moteur ; payload/signature de passerelle
  invalide via le chemin d'application exact du nœud, état inchangé).

```sh
cd maillon-core
cargo build --release
cargo run --release -q -p maillon-cli -- energy-bft --out metrics/energy-bft.json
```

Sortie JSON (`metrics/energy-bft.json`) : `mode`, `scenario`, `nodes`,
`quorum`, `meters`, `gateways`, `steps`, `onchain_tx_before/after`,
`reduction_permille`, `wh_in_total/wh_out_total/stored_wh`,
`conservation_ok`, `duration_ms`, `avg_batch_bytes`, `avg_block_bytes`,
`duplicates_ignored`, `merkle_proofs_verified`, `finality_mean_ms`,
`finality_p95_ms`, `state_root`, plus `phases`, `per_node` (états publiés de
chaque nœud) et `forged_payload_rejection`. Les preuves brutes de chaque run
(logs nœuds, états publiés, résumé) sont conservées dans
`var/energy-bft/<horodatage>/` et un résumé durci est versionné dans
`metrics/energy-bft-run-<horodatage>.txt`.

Détails de mesure :

- `finality_mean_ms` / `finality_p95_ms` : écarts entre horodatages de
  décision du nœud de référence, écarts > 2 s (coupures volontaires B/C)
  exclus ; les moyennes par bloc mesurées par le moteur (histogramme
  `malachitebft_core_consensus_time_per_block`) sont dans `per_node` ;
- `avg_block_bytes` : taille de la valeur BFT proposée (u64 + octets du lot) ;
- au-delà de la hauteur 48, le cycle des 48 lots se répète : les lots
  réémis sont dédupliqués de manière idempotente par le noyau
  (`duplicates_ignored`), l'état ne change plus (`state_root` stable) —
  preuve continue d'idempotence pendant la résilience ;
- la pause artificielle de l'app exemple est réduite (500 ms → 5 ms par
  défaut, variable `MAILLON_BFT_PAUSE_MS`) sans toucher au moteur de
  consensus (brief vague B §2).

## Rapport comparatif des deux modes

```sh
cd maillon-core
cargo run --release -q -p maillon-cli -- energy-compare
# lit metrics/energy-isolated.json + metrics/energy-bft.json
# écrit metrics/energy-both-modes.json
```

## Serveur web P1 Énergie (`serve-dashboard`, chantier 2)

Interface web dédiée **P1 Énergie**, totalement indépendante du dashboard
P0 (`:8091`) : port **8092** par défaut, processus séparé, page autonome
(`web/index.html`, aucune ressource CDN).

```sh
cd maillon-core
cargo run --release -p maillon-cli -- serve-dashboard
# → http://127.0.0.1:8092 (indépendant du dashboard P0 :8091)
```

Options : `--bind` (`127.0.0.1`), `--port` (`8092`, `0` = port éphémère pour
les tests), `--web-dir` (défaut `maillon-core/web`), `--metrics-dir` (défaut
`maillon-core/metrics`), `--data-dir` (défaut `maillon-core/var`),
`--gemma-report-dir` (défaut `maillon-core/var/gemma-bridge`) et
`--gemma-report <FILE>` (rapport précis, sinon le plus récent). L'URL
réelle est affichée sur stdout au démarrage, y compris avec `--port 0`.

Endpoints :

- `GET /` — page P1 Énergie (12 compteurs, 2 passerelles, 48 lots, 24 pas,
  réduction 288 → 48 = 83,3 %, badge conservation, comparatif Site Isolé vs
  Village BFT, scène animée, boutons « Rejouer Site Isolé / Village BFT »,
  section **« Run Gemma 4 — dernier scénario »** `#gemma-run` qui affiche le
  dernier rapport publié sur la V3 (fichier, mode, modèle, statut global,
  durée, étapes avec décision du planner, argv réel, code retour, durée,
  checks et erreurs ; rafraîchissement toutes les ~5 s + bouton
  « Rafraîchir », fallback clair si aucun rapport) ;
- `GET /web/<fichier>` — fichiers statiques (traversée de chemin refusée) ;
- `GET /api/metrics` — bundle JSON des deux modes (`energy-both-modes.json`
  s'il existe, sinon recalculé à la volée depuis
  `energy-isolated.json` + `energy-bft.json` via `both_modes_report`) ;
- `GET /metrics/<fichier>.json` — fichier de métriques brut ;
- `GET /api/status` — drapeaux « en cours » + dernier run de chaque mode ;
- `GET /api/gemma/latest` — dernier rapport JSON du pont Gemma 4
  (`maillon-gemma-bridge` → binaire réel `maillon-cli`) : fichier
  `rapport*.json` le plus récent du répertoire `--gemma-report-dir` (ou le
  fichier `--gemma-report`, ou `?file=<nom>.json` pour cibler un rapport du
  répertoire — traversée de chemin refusée). Réponse
  `{"available": true, "file": …, "report": …}`, ou
  `{"available": false, "reason": …}` en HTTP 200 si aucun rapport
  disponible ou illisible (jamais de 500, aucun secret exposé) ;
- `POST /api/run/isolated` — exécute réellement le scénario Site Isolé
  (quelques centaines de ms, synchrone) puis met à jour
  `metrics/energy-isolated.json` et `metrics/energy-both-modes.json`
  (écriture atomique tmp + rename ; en cas d'échec, aucun fichier touché) ;
- `POST /api/run/bft` — exécute réellement l'E2E Village BFT (4 nœuds
  Malachite réels, ~1 min) dans un thread de fond ; la réponse est
  immédiate (`started: true`) et la page interroge `/api/status` jusqu'à la
  fin. Un seul run à la fois (les requêtes concurrentes reçoivent HTTP 409,
  jamais d'interblocage).

Dépendance serveur minimale : `tiny_http 0.12` (sans `log`, sans TLS),
ajoutée au workspace pour ce chantier. Les tests correspondants sont dans
`crates/maillon-cli/tests/dashboard.rs` (le vrai run BFT via l'endpoint est
marqué `#[ignore]`, cf. `cargo test --release -p maillon-cli --test
dashboard -- --ignored --nocapture`).

## Pont Gemma 4 → `maillon-cli` (`maillon-gemma-bridge`, chantier 3)

Nouveau crate **volontairement isolé** (aucune dépendance projet :
clap/serde/serde_json/thiserror) : le banc comportemental Gemma 4 pilote le
**vrai binaire `maillon`** par sous-processus, avec des scénarios progressifs
réalistes et un mock LLM déterministe pour la CI.

```sh
cd maillon-core
cargo build --release
# CI / développement : mock LLM déterministe, aucun appel réseau,
# scénarios rapides (montée en charge, coupure/resync, rotation) :
cargo run --release -p maillon-gemma-bridge -- --dry-run --scenario all \
    --report var/gemma-bridge/rapport.json
# Scénario BFT lourd (~1 min, 4 vrais nœuds Malachite) :
cargo run --release -p maillon-gemma-bridge -- --dry-run \
    --scenario bft-node-failover --report var/gemma-bridge/rapport-bft.json
# Mode réel : planner OpenAI-compatible vers Gemma 4 local (aucune clé en
# clair : lue depuis la variable d'environnement --llm-api-key-env) :
cargo run --release -p maillon-gemma-bridge -- \
    --llm-base-url http://127.0.0.1:8080/v1 --llm-model gemma-4-27b \
    --report var/gemma-bridge/rapport-reel.json
```

Architecture : trait `Planner` (`MockPlanner` scripté déterministe /
`OpenAiCompatPlanner` pour Gemma 4) + trait `LlmBackend` (transport découplé,
testable sans réseau) + `MaillonCliRunner` (exécution du vrai binaire,
stdout/stderr capturés, code retour **jamais masqué**, timeout + kill) + 4
scénarios avec vérifications réelles des métriques JSON :

| Scénario | Commande réelle pilotée | Vérifications du pont |
|---|---|---|
| `load-ramp` | `energy-isolated` | conservation stricte, réduction on-chain ≥ 80 % (833 ‰), 288 → 48 |
| `gateway-outage-resync` | `energy-isolated` (coupure pas 10-11 + resync) | `outage_steps_missed = 2`, `resync_packets ≥ 2`, `duplicates_ignored ≥ 1` |
| `bft-node-failover` | `energy-bft --nodes 4 --target-blocks N` | phases 3/4 puis gel 2/4 puis reprise ValueSync, convergence des 4 nœuds (même `state_root`), conservation |
| `validator-rotation` | `validator-rotation` (nouvelle sous-commande, chantier 3) | `epoch_after = epoch_before + 1`, bloc/vote de `V_old` rejetés, bloc/vote de `V_new` acceptés, continuité parent/enfant, soldes intacts |

Le rapport JSON (`--report`, sinon stdout) journalise chaque décision du
planner, la ligne de commande réelle, le code retour, les sorties tronquées,
les durées, les métriques (`metrics_source` : `stdout` ou `out-file` — la
CLI imprime des lignes de progression avant le JSON pour `energy-bft`), les
checks et les erreurs avec leur `error_kind`. Le code de sortie de la CLI
est 1 dès qu'une étape échoue.

Garde-fous de la boucle planner (un scénario se termine au plus tôt, jamais
en boucle) : **arrêt immédiat après un succès** — dès qu'une étape a réussi
tous ses checks, le scénario se termine sans réinterroger le planner (Gemma
rejouait `run` malgré le succès et retombait sur le même `data-dir` déjà
initialisé : l'arrêt est journalisé dans `stop_reasons` sans masquer le
succès) ; premier échec arrête aussi le scénario (jamais masqué) ; et
`MAX_STEPS_PER_SCENARIO = 8` reste le filet anti-boucle ultime.

Sous-commande ajoutée à `maillon` (chantier 3) : `validator-rotation` —
rotation multisig ML-DSA-65 **réelle** `V7 → V8` (7 validateurs, seuil
`floor(2·7/3)+1 = 5 signatures`) via le noyau `maillon-state`, bloc de
rotation appliqué par `RotationApplier`, porte d'admission d'epoch
`maillon-bft` ; JSON métriques déterministe.

## Socle monnaie locale P1 (`maillon-currency`, clôture P1)

Socle **mode test, sans euros réels** (aucun euro en circulation ; cadrage
juridique requis avant toute mise en circulation réelle) : crate autonome
dépendant de `maillon-crypto` + `AccountId` de `maillon-state`. Grand livre
déterministe `CurrencyLedger` (`BTreeMap` ordonné) avec sa propre racine
`BLAKE3("le-maillon/currency-ledger/v1" || encodage canonique du contenu)` :
rôles `Association`/`Citizen`/`Merchant`, transactions signées ML-DSA-65
(domaine `le-maillon/currency-tx/v1`), tranches datées FIFO avec découpe
partielle, **carence** (paiement local autorisé avant déblocage,
reconversion seulement après `unlock_at_ms`), frais de reconversion en
points de base (300 bps = 3 %, vecteur P0) et conservation stricte
`minted_total == Σ soldes + burned_total`. Application **atomique** :
tout rejet (signature, nonce, montant, rôle, carence, débordement) laisse
`ledger_root` strictement inchangé.

```sh
cd maillon-core
cargo run --release -q -p maillon-cli -- currency-demo --out metrics/currency-ong.json
```

Scénario `currency_ong` (déterministe, graines fixes) : 8 comptes
(1 association, 5 citoyens, 2 commerçants), 5 émissions de 20 MDS avec
carence 30 jours, 5 paiements locaux avant déblocage (acceptés),
1 reconversion anticipée refusée (`LockedBalance`), horloge simulée
avancée de 30 jours + 1 ms, 1 reconversion de 12,5 MDS à 3 % acceptée
(`fee = 375 000`, `net = 12 125 000` — vecteur P0). Métriques JSON
déterministes versionnées : [`metrics/currency-ong.json`](metrics/currency-ong.json)
(`scenario`, `mode = "test_sans_euros"`, comptes, mints, transfers,
reconversions refusées/acceptées, totaux émis/brûlé/frais/net/soldes,
`conservation_ok`, `ledger_root` hex 64).

**Limite assumée** : la monnaie n'est **pas encore branchée sur le BFT**
(`PayloadApplier`) en P1 — c'est un socle autonome Site Isolé/ONG ;
le branchement au noyau `maillon-state` (et le passage des transactions
dans les blocs BFT) est un chantier phase 2. Livrables terrain associés :
`../docs/P1_MATERIAUX_TERRAIN.md` (spécification matérielle) et
`../docs/terrain/` (2 fiches d'entretien).

## Tests

```sh
cd maillon-core
cargo test --release --workspace          # 199 tests verts (4 ignorés documentés)
cargo kani -p maillon-state               # 6 harnais vérifiés
cargo kani -p maillon-energy              # 1 harnais vérifié
cargo kani -p maillon-currency            # 3 harnais vérifiés (carence/déblocage/net)
```

Tests `#[ignore]` (4, tous documentés ; cf. `metrics/energy-bft-run-*.txt`
et [`crates/maillon-gemma-bridge/PREUVES.md`](crates/maillon-gemma-bridge/PREUVES.md)) :

```sh
cargo test --release -p maillon-bft --test e2e_network -- --ignored --nocapture
                                          # E2E réseau réel 4 nœuds (~1 min)
cargo test --release -p maillon-cli --test dashboard -- post_run_bft_runs_the_real_e2e --ignored --nocapture
                                          # vrai run BFT via le serveur P1
cargo test --release -p maillon-gemma-bridge --test bridge -- --ignored bft_node_failover --nocapture
                                          # BFT réel via le pont (~1 min)
cargo test --release -p maillon-gemma-bridge --test bridge -- --ignored --nocapture
                                          # + Gemma réel si serveur :8080 présent
```

Les tests du pont avec binaire réel (dry-run `load-ramp`,
`gateway-outage-resync`, `validator-rotation`) s'exécutent dans
`cargo test --release --workspace` (quelques centaines de ms) ; les cas
limites (binaire absent, exit non nul, métriques invalides, timeout, action
incohérente/inconnue, rapport non inscriptible, réponse LLM invalide) sont
figés par des tests déterministes avec bouchons `sh` — aucun panic, erreur
propre + rapport JSON. Isolément (`cargo test -p maillon-gemma-bridge`), les
tests avec binaire réel s'ignorent avec note honnête si le binaire `maillon`
n'est pas construit (le crate n'a aucune dépendance projet).

L'E2E réseau réel est marqué `#[ignore]` (trop lourd pour le test par
défaut) ; il utilise exactement le même code d'orchestration que la CLI
`energy-bft` et a été exécuté réellement (voir
`metrics/energy-bft-run-*.txt`). Le vrai run BFT déclenché via
`POST /api/run/bft` du serveur P1 Énergie est lui aussi marqué `#[ignore]`
(dépend du port 8092 local et de 4 nœuds réels).

## Vérification formelle

Deux niveaux complémentaires, avec des périmètres **honnêtes** :

**Kani 0.69 / CBMC 6.11 — preuve symbolique sur les helpers purs de
production.** CBMC ne peut pas raisonner sur un `BTreeMap`, un `String` ou
un hachage BLAKE3 symboliques ; les harnais lourds historiques sur
`State`/`EnergyBatch` (signature ML-DSA de 3309 octets) ne terminaient pas
(> 1 h, > 6 Go de RAM) et ont été **supprimés**. Kani prouve aujourd'hui,
sur des entrées `u64`/`bool` entièrement symboliques, les helpers réellement
utilisés par les méthodes de production :

- `maillon-state` : `checked_credit` (jamais de panic, `Ok` ssi
  `current + wh` tient dans `u64`, résultat exact, sinon `Err(Overflow)`),
  `checked_debit` (`Ok` ssi `wh <= current`, jamais de solde négatif, erreur
  exacte), `record_reading_arithmetic` (jamais de panic/overflow ;
  conservation `new_in == new_out + new_stored` et exactitude lorsque
  l'invariant d'entrée tient ; erreurs caractérisées) et `dedup_gate`
  (table de décision exacte : Ignored / Conflicting /
  SequenceNotIncreasing / Apply) ;
- `maillon-energy` : `checked_totals_step` (utilisé par
  `recompute_totals`, `check_structure` et `Gateway::seal_batch` ; `Ok` ssi
  les deux additions tiennent, résultats exacts, sinon `Err(Overflow)`);
- `maillon-currency` (3 harnais) : `carence_gate` (table de décision exacte
  des 4 variantes ZeroAmount / InsufficientBalance / LockedBalance / Apply),
  `unlock_time` (jamais de panic ; `Ok` ssi durée non négative et addition
  exacte, erreurs caractérisées) et `net_amount` (jamais de panic ; `Ok` ssi
  `fee <= amount`, net exact, sinon `Err(Overflow)`) — tous utilisés par
  `CurrencyLedger::apply_tx`. **`mul_bps` est volontairement hors Kani** :
  la multiplication `u64 × u64` symbolique sature CBMC (mesuré > 10 min à
  99 % CPU) ; il reste couvert par les tests unitaires et le proptest.

Chaque harnais est vérifié individuellement (< 11 s, mémoire très faible —
voir les sorties `VERIFICATION: SUCCESSFUL` capturées dans
[`KANI_RESULTS.md`](KANI_RESULTS.md)) :

```sh
cd maillon-core
cargo kani -p maillon-state --harness checked_credit_exact_or_overflow_never_panics
cargo kani -p maillon-state --harness checked_debit_exact_or_insufficient_never_panics
cargo kani -p maillon-state --harness record_reading_arithmetic_exact_and_conserves_never_panics
cargo kani -p maillon-state --harness dedup_gate_exact_decision_table
cargo kani -p maillon-energy --harness checked_totals_step_exact_or_overflow_never_panics
cargo kani -p maillon-currency --harness carence_gate_exact_decision_table
cargo kani -p maillon-currency --harness unlock_time_exact_or_rejected_never_panics
cargo kani -p maillon-currency --harness net_amount_exact_or_rejected_never_panics
```

**Proptest — état concret et atomicité.** Ce que Kani ne couvre pas
(collections, chaînes, digests réels) est vérifié par propriétés aléatoires
(64 cas, seed fixe, exécutés par `cargo test --release --workspace`) :

- `crates/maillon-state/tests/proptests_state.rs` : conservation
  `wh_in_total == wh_out_total + stored_wh` après chaque opération, jamais
  de panic/overflow, idempotence des réémissions (aucune mutation, pas de
  double crédit), rejets strictement atomiques (doublon conflictuel,
  séquence non croissante, conservation, débordement — l'encodage canonique
  de l'état avant/après est identique), cohérence de `dedup_gate` avec les
  décisions réelles ;
- `crates/maillon-energy/tests/proptests_energy.rs` : **atomicité de
  `apply_verified`/`apply_deltas_atomically`** — un lot refusé (doublon
  conflictuel au milieu du lot, structure invalide) laisse l'état
  strictement inchangé, y compris quand un delta a déjà réussi avant
  l'échec (cas qui produisait une mutation partielle avant le correctif) ;
  conservation, idempotence de rejeu complet, totaux vérifiés des lots.

En résumé : Kani prouve l'**arithmétique vérifiée et les décisions de porte**
sur toutes les entrées symboliques ; proptest couvre l'**état concret**
(`BTreeMap`, `String`, digests BLAKE3) et l'**atomicité** de bout en bout.

## Bon à savoir

- les crates Malachite vendorisés (`../poc_p1_bft_pq/vendor/`) sont utilisés
  **par chemin, sans modification** (cf. brief vague B §1) ;
- `Cargo.lock` du workspace est versionné ; le PoC garde son propre
  workspace et sa propre lock, jamais touchés ;
- `var/` (runs E2E et registres locaux) n'est pas versionné.
