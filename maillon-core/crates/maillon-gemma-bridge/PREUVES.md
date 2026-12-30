# PREUVES — maillon-gemma-bridge (chantier 3)

Preuves d'exécution **réelles** (binaire `maillon` réel en sous-processus,
aucune simulation), exécutées sur `feat/p1-phase2` avec
`cargo 1.100.0`, Kani 0.69.0 / CBMC 6.11.0. Les rapports JSON bruts sont dans
`maillon-core/var/gemma-bridge/` (non versionné, comme les runs E2E).

## 1. Dry-run `all` (3 scénarios rapides, binaire réel)

```sh
cd maillon-core
cargo run --release -q -p maillon-gemma-bridge -- --dry-run --scenario all \
    --report var/gemma-bridge/rapport-dry-run-all.json
```

Sortie réelle (résumé) :

```text
Rapport : var/gemma-bridge/rapport-dry-run-all.json
Statut : ok (3 étapes, 0 erreurs, mode dry-run-mock)
  [ok] load-ramp étape 0 : …/target/release/maillon energy-isolated …
  [ok] gateway-outage-resync étape 0 : …/target/release/maillon energy-isolated …
  [ok] validator-rotation étape 0 : …/target/release/maillon validator-rotation …
```

Chaque étape exécute **le vrai binaire** `target/release/maillon` et vérifie :

- `load-ramp` : `conservation_ok = true`, `reduction_permille = 833`
  (≥ 800 = 80 %), 288 transactions → 48 lots ;
- `gateway-outage-resync` : `outage_steps_missed = 2`, `resync_packets ≥ 2`,
  `duplicates_ignored ≥ 1` (réémission idempotente), conservation stricte ;
- `validator-rotation` : `epoch_before = 0`, `epoch_after = 1`,
  `removed_validator = v-07`, `added_validator = v-08`, bloc/vote de `V_old`
  rejetés, bloc/vote de `V_new` acceptés, continuité parent/enfant OK,
  `rotation_signatures = quorum_threshold = 5`.

## 2. Scénario BFT réel (4 vrais nœuds Malachite, ~1 min)

```sh
cd maillon-core
cargo run --release -q -p maillon-gemma-bridge -- --dry-run \
    --scenario bft-node-failover --report var/gemma-bridge/rapport-bft-reel.json
```

Le pont a exécuté réellement :

```text
target/release/maillon energy-bft --data-dir …/bft-run --nodes 4 \
    --target-blocks 24 --out …/bft-node-failover-metrics.json
```

Résultats (rapport JSON réel, `status: ok`, durée 51 216 ms) :

- `nodes = 4`, `quorum = 3` ;
- phases vérifiées par les checks du pont : `B_one_killed` (finalisation
  continue 3/4), `C_two_killed` (gel 2/4, processus vivants),
  `D_restarted` contenant `ValueSync` (reprise) ;
- `convergence_4_noeuds` : les 4 nœuds partagent le même `state_root`
  `4042da40f55ec82427ae471b61947c8ec2c27ce59622ead5a20e1c02dc394f75`,
  `conservation_ok = true` sur chacun ;
- `metrics_source = "out-file"` : la CLI imprime des lignes de progression
  avant le JSON sur stdout ; le pont utilise alors le fichier `--out`
  (journalisé honnêtement dans le rapport).

Le test `#[ignore] bft_node_failover_with_real_binary_is_ok` (même chemin
via la bibliothèque) a aussi été exécuté réellement :

```text
cargo test --release -p maillon-gemma-bridge --test bridge -- --ignored bft_node_failover
test bft_node_failover_with_real_binary_is_ok ... ok (50.87 s)
```

## 3. Gates du chantier

- `cargo test --release --workspace` : **vert** (159 tests passés,
  4 ignorés documentés : E2E réseau réel `maillon-bft`, vrai run BFT du
  dashboard, BFT réel du pont, Gemma réel du pont) ;
- `cargo kani -p maillon-state` : `Complete - 6 successfully verified
  harnesses, 0 failures, 6 total` (3+3 vérifiés en deux invocations
  `--harness`, y compris `rotation_gate_exact_decision_table_never_panics`
  et `quorum_threshold_never_zero_or_panics`) ;
- `cargo kani -p maillon-energy` : `Complete - 1 successfully verified
  harnesses, 0 failures, 1 total` ;
- `git diff --check` : propre ; aucune modification hors `maillon-core/`.

## 4. Limites honnêtes

- **`--dry-run` ≠ Gemma 4 réel** : en mode mock, les décisions sont
  scriptées (aucun LLM). Le mode réel (`OpenAiCompatPlanner`) exige un
  serveur OpenAI-compatible sur `127.0.0.1:8080` — aucun serveur n'était
  présent ici ; le test `real_gemma_planner_decides_when_server_present`
  (ignoré) s'exécute avec note honnête si le serveur est absent.
- **HTTP client minimal** : HTTP/1.1 en clair via `TcpStream` std (pas de
  TLS) ; suffisant pour un serveur Gemma local, pas pour un serveur distant
  authentifié. Le corps de réponse `Transfer-Encoding: chunked`
  (llama-server réel) est décodé par [`openai.rs`] (fonction pure
  `parse_http_response`, insensible à la casse, testée unitairement) ; la
  requête contraint le modèle local (`stream: false`,
  `reasoning_effort: "none"`, `max_tokens: 256`, `cache_prompt: false`).
- **Rotation de validateur** : la sous-commande `validator-rotation` exécute
  la rotation **multisig au niveau du noyau** (maillon-state) et la porte
  d'admission d'epoch (maillon-bft) ; le remplacement dynamique du validator
  set du **moteur Malachite** en pleine hauteur reste la limite documentée
  du chantier 1 (cf. `maillon-bft/src/epoch.rs`) — le pont ne prétend pas
  au contraire.
- **Garde-fou d'arrêt sur succès** : dès qu'une étape a réussi tous ses
  checks, le scénario se termine immédiatement sans réinterroger le
  planner (observé en réel : Gemma rejouait `run` malgré le succès,
  transformant un succès en échec sur le même `data-dir` déjà initialisé).
  L'arrêt est journalisé dans `stop_reasons` sans masquer le succès. Testé
  de façon déterministe :
  `planner_that_always_runs_stops_after_one_successful_step` (un planner
  qui renvoie `run` indéfiniment n'exécute qu'une seule étape) et
  `planner_finishing_at_first_turn_runs_no_command` (un planner qui
  renvoie `finish` au premier tour n'exécute rien).
- **Timeout et processus fils** : le timeout tue le processus fils (les
  nœuds BFT écrivent dans des fichiers de logs, aucun descendant ne garde
  les tubes) ; après le kill, les sorties partielles sont récupérées avec
  500 ms de grâce.
- **`cargo test -p maillon-gemma-bridge` seul** : le crate n'a aucune
  dépendance projet ; les tests avec binaire réel s'ignorent (avec note)
  si le binaire `maillon` n'est pas construit (les cas limites passent par
  des bouchons `sh` et fonctionnent toujours).
- Les tests mettent à jour `metrics/energy-isolated.json` via la suite
  `maillon-cli` préexistante (ordre de clés sérialisé) : régenéré par
  exécution réelle, aucune valeur modifiée.
