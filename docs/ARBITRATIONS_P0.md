# Registre des arbitrages P0

- **Date de consolidation :** 2026-12-28
- **Autorité :** Flo
- **Source machine :** [`docs/arbitrations-p0.json`](arbitrations-p0.json)
- **Brief gouvernant :** `.superpowers/sdd/PLAN_P0/p0-governance-brief.md`

Ce registre consolide les décisions et leurs preuves. Il ne transforme pas une implémentation en validation indépendante et ne contient aucun secret.

## État à la livraison

| Tâche | État détecté | Décision et preuve principale |
|---|---|---|
| Task 13 | **open**, revue bloquée | Commit `c915febaefa5c289727a8fa8a9fea10dd991c3bc`. Revue indépendante **non aboutie sur `ExceededBudget`** : la tâche n’est pas validée. La fin de P0 devra la résoudre ou documenter un arbitrage explicite de Flo. |
| Task 14 | **green**, closed | **Option A** et revue finale SPEC OK / QUALITY OK / Ready Yes. Commits `125ed0dbd8c95655b687acd9d62a81cfed32381c`, `4890e5d93eb55d70ebd3f968aaf7b82522cb5714`, `b657e95fc3caed40e672e06b6f4e4f06b8224811`. |
| Task 15 | **green**, closed | Noms publics exacts et attaques refusées sans mutation des données valides. Commit `01386ebe974574bc67939d55f2ee2581362dd0db`. |
| Task 16 | **green**, closed | Partition 2+2, quorum et archive validés ; restriction au run frais documentée comme réserve non bloquante. Commit `d04f1e1e51840c2905e11409eaaaa4a5846a4e21`. |
| Task 17 | **green**, closed | Cinq KO historiques puis revue de clôture **SPEC OK / QUALITY OK / Ready Yes** ; Task 17 Done dans Plane. Le OK final réinitialise les compteurs consécutifs, pas le total historique de cinq KO. |
| Task 18 | **green**, closed | Revue de clôture **SPEC OK / QUALITY OK / Ready Yes**, trois KO historiques conservés et compteurs consécutifs réinitialisés par le OK final. Commit `2bd1818cde742f9571014878e72b2ebe291c57a2` ; Task 18 Done dans Plane. |
| Task 19 | **green**, closed | Réévaluation indépendante OK, live 7 scénarios et 5 resets, 5 KO historiques conservés. Cycle OK close `2026-12-25T22:01:20Z`, commit `992b53aa7cf33b459b323512f13c1cc9ff676982` ; Task 19 Done dans Plane. |
| Task 20 | **green**, closed | Réévaluation du correctif **SPEC OK / QUALITY OK / Ready Yes**, deux Important résolus, 1 KO historique conservé. Minor Bash accepté non bloquant avec suivi **LEMAILLON-41 A valider**. Cycle OK close `2026-12-26T05:13:21Z`, commits `8b08818` et `9874d58`. |

## Règles durables

- Les tailles **ML-DSA-65 réelles** sont **1952 / 4032 / 3309 octets** pour la clé publique, la clé secrète et la signature, y compris dans les contrats de fallback. Un fallback simulé reste explicitement étiqueté.
- Aucun secret ne doit être présent dans le dépôt public, les rapports, les résultats ou les journaux.
- TDD et Superpowers restent obligatoires : tests avant production, RED observé, puis preuves GREEN réelles.
- Aucun push ou merge sans gate séparé.
- **Gemma 4 est exclu**, reste arrêté et n’est jamais relancé ni géré par Hermes.

## Nouvelle autorité de Flo

Jusqu’à la **fin de P0**, Flo autorise Hermes à choisir lui-même l’option recommandée après un KO, sans attendre une nouvelle validation à chaque cycle. Cette autorité ne supprime aucun garde-fou :

1. consigner la décision et ses preuves **avant** d’exécuter ;
2. s’arrêter sur installation, nouvelle décision métier, changement de règle économique/consensus, action destructive, secret exposé, push/merge sans gate séparé, ordre explicite de Flo ou boucle détectée ;
3. utiliser DeepSeek free si le preflight est OK, Mistral 5 Flash uniquement en repli sur quota, et **jamais Gemma 4** ;
4. laisser Gemma arrêté, sans le relancer ni gérer ses processus ;
5. ne faire aucun push ou merge sans gate séparé.

Cette autorité gouverne les prochains cycles. Elle ne modifie pas rétroactivement un verdict de revue et ne clôt pas Task 18 à la place du reviewer.

## Décisions et preuves par tâche

### Task 13 — ouverture explicite

L’implémentation et les validations locales sont consignées dans `.superpowers/sdd/PLAN_P0/task-13-report.md`, au commit `c915febaefa5c289727a8fa8a9fea10dd991c3bc`. La revue indépendante n’a pas abouti sur `ExceededBudget`. Le blocage est donc **une revue inaboutie**, pas un KO métier et pas une erreur provider comptée par le détecteur.

### Task 14 — option A

L’option A n’introduit **ni rollback global ni prévalidation économique** créant un nouveau contrat. Les effets partiels de genèse et d’horloge sont documentés et testés. Le registre conserve également :

- l’alias `load_ramp` → canonique `load_test` sur succès, erreur et annulation ;
- la comparaison des en-têtes purgés à l’archive ;
- les bornes, rafales, annulation et reset ;
- le message dynamique des hauteurs.

Preuves : `.superpowers/sdd/PLAN_P0/task-14-report.md` et `.superpowers/sdd/PLAN_P0/task-14-final-review-report.md`.

### Task 15 — noms exacts et absence de mutation

Les seuls noms publics sont `attack_corrupt_node`, `attack_sybil_flood` et `byzantine_attack`, sans alias implicite. Les attaques refusées ne modifient ni archive, ni ledgers, ni preuves, ni transactions ou votes valides.

Preuves : `.superpowers/sdd/PLAN_P0/task-15-report.md` et `.superpowers/sdd/PLAN_P0/task-15-review-report.md`, commit `01386ebe974574bc67939d55f2ee2581362dd0db`.

### Task 16 — partition et réserve

La partition 2+2, la perte puis le rétablissement du quorum et l’archive idempotente sont validés au commit `d04f1e1e51840c2905e11409eaaaa4a5846a4e21`. La restriction au **run frais** demeure une réserve documentée non bloquante.

Preuves : `.superpowers/sdd/PLAN_P0/task-16-report.md` et `.superpowers/sdd/PLAN_P0/task-16-review-report.md`.

### Task 17 — cycles et clôture

Commit initial : `11eb252d965de12c83172da96142fcbd42f9c72e`.

| Cycle | Verdict | Décision consignée | Commit(s) de suite |
|---|---|---|---|
| Revue initiale | KO | **A complète** : TPS au commit, lectures async, Starlette accept/close, compteurs réels, bornes 60/61 s et latence désordonnée. | `3b9c666d4e43a43992f9b191e09924bb2d9b6b61` |
| Contre-revue A | KO | **A2 complète** : retry `emit_event`, concurrence simulateur/archive, latence pré-start, fraude invalide, mutation après close et workers en vol. | `fb6372c07aad64fd9564b0e7fc3eb1a50d18d32d` |
| Revue A2 | KO | **A3** sur la version `context.telemetry` et l’annulation externe ; acceptation documentée des limites ABA et at-most-once. | `3112eafe106f6321f27d6f5e85331c647f0dc68a` |
| Revue A3 | KO | **A4** sur `prune=False` à la vérification, `total` clients ciblés et exception shieldée consommée. | `6f96058a280943b192916b4e70ed4907e3b53508` |
| Revue A4 | KO, Minor runtime | **Acceptation et versionnage** du double log Python 3.14, sans corruption ni fuite démontrée. | `4032e6b14bd92aee0aa6ac82a7938c4494083e1c`, `6bbf54bcf103866d2eb6adb9d0af580972898c22` |
| Revue de clôture | **OK** | **SPEC OK / QUALITY OK / Ready Yes**, Task 17 Done dans Plane ; `--close` équivalent consigné dans le JSON. | `6bbf54bcf103866d2eb6adb9d0af580972898c22` |

Les rapports de chaque cycle sont référencés dans le JSON. Les limites acceptées sont dans `docs/TELEMETRY_LIMITS.md` ; la clôture est prouvée par `.superpowers/sdd/PLAN_P0/task-17-closure-review-report.md`.

### Task 18 — clôturée après trois KO et revue OK

Commit initial : `31deb92bc08fa2669ba66e6b71eaebbfdb381b9e`.

| Cycle | Verdict | Décision consignée | Commit(s) de suite |
|---|---|---|---|
| Revue initiale | KO, **7 Important + 4 Minor** | **A complète avec fault injection**. | `f2fe9362dd94cff58a5be5ceb775c567a4d92deb`, `ad466ff6e7e4df58f5210d132aa01be9171df3f6` |
| Contre-revue A/B | KO, seulement **A1 restant** | **A1 ciblé** sur `_archived_heights`, `ready` à la création, atomicité et `wait_for_flush`, avec test du vrai chemin sans appel archive manuel tardif. | `5a8f245e696e618ce80c9d191ef85428432a88d8` |
| Contre-revue A1 | KO, **2 Important** | **PAUSE historique**, puis levée scopée autorisée par Flo pour le troisième chantier A : deadlock de shutdown pendant un retry et annulation propagée aux tâches single-flight. | Levée scopée puis correctif local du cycle de vie, sans push |
| Revue lifecycle | **OK** | **SPEC OK / QUALITY OK / Ready Yes**, aucun finding. Commentaire Plane `2e7ca00e-5d14-499a-9c85-572cdadcbcd4` relu avant Done ; levée expirée par le cycle OK. | `bff2afbfe7a0e4d32cd6c6998502e215c12a4efd`, `1387d2945132eb56f8cf67395688f77ebe0ca47e`, `2bd1818cde742f9571014878e72b2ebe291c57a2` |

La cause racine du second cycle reçoit l’ID `task-18-delayed-finalization-events-lost-or-after-completion`. Elle est distincte de `task-18-finalization-transient-measurement-lost` du premier cycle : réutiliser le même ID pour ces défauts différents créerait un faux doublon et une pause indue. Le troisième cycle utilise les IDs précis `task-18-shutdown-deadlock-active-finalization-retry` et `task-18-waiter-cancellation-propagates-to-shared-singleflight`. Avant le cycle OK, le pending affiché dérivait de ces deux IDs du dernier KO ; l’ancien pending A1 n’était plus utilisé. Après OK, aucun pending n’est affiché.

**État actuel : green, Task 18 clôturée.** La revue indépendante Mistral `#max` du 2026-12-25T18:48:14Z retourne **SPEC OK / QUALITY OK / Ready Yes**, sans finding. Le contrôleur a vérifié **37 tests du détecteur**, **6 tests lifecycle** et **1290 passed, 8 skipped in 54.06s**. Le commentaire Plane `2e7ca00e-5d14-499a-9c85-572cdadcbcd4` a été relu avec son auteur avant Done. Le cycle OK enregistré à `2026-12-25T18:48:47Z` expire la levée (`active=false`, `expiry_reason="new_cycle_recorded"`), réinitialise les KO consécutifs et ne laisse aucun `review_pending`, tout en conservant les trois KO historiques et le total cumulé. La réserve du reviewer est non bloquante : revue statique, contrôles dynamiques rejoués séparément par le contrôleur. Preuves : `.superpowers/sdd/PLAN_P0/task-18-lifecycle-review-report.md`, `.superpowers/sdd/PLAN_P0/task-18-review-report.md`, `.superpowers/sdd/PLAN_P0/task-18-fix-a-review-report.md`, `.superpowers/sdd/PLAN_P0/task-18-fix-a1-review-report.md` et `.superpowers/sdd/PLAN_P0/task-18-report.md`.

### Task 19 — Copie HTML et validation du contrat réel

**État actuel : closed / green après réévaluation indépendante OK ; cycle OK enregistré à `2026-12-25T22:01:20Z`.** Le nouvel original validé par Flo reste `/Users/floriancarro/Downloads/Le maillon (5).html`, **206591 octets**, SHA-256 `2e948c9c9cfb0845ddbabc29ce2d9633e43a27748337a687374400f6f5781f89`, avec les sept scénarios dans les boutons et le dispatch et exactement un beacon. Le miroir interne `.superpowers/sdd/PLAN_P0/Le maillon v2.html` a le même SHA. La copie `Le maillon.html` a pour SHA `19cb2205ac64444e64717281aad2809a22833ce63cabcd91d355aadafc4e1987` : ce hash correspond aux **361 octets du beacon et de son LF retirés**, et non à un autre original. L’ancien original `a494075f…d975` et les exports incomplets restent conservés pour l’historique.

La levée HTML `task-19-html-contract-option1-v2`, enregistrée à `2026-12-25T20:29:54Z`, a retiré uniquement `immediate_pause:task-19-html-missing-three-p0-scenarios` et expirait à tout nouveau cycle. Les commits `3dc982bf0eeb25a4646823158c77847ac031b1d6`, `779b530cbcc9e3c5a051f5161ce5bf9e69cb2dd5` et `539d2b45875da918d3b70b12a98f645cdd7dc45d` contiennent la levée, la copie/le contrat statique et la sonde stdlib. Le contrôleur a vérifié **47 tests p0_loops**, **13 tests contrat/sonde** et **1313 passed, 8 skipped in 46.72s**.

Le cycle **BLOCKED** enregistré à `2026-12-25T20:50:52Z` portait `immediate_pause:task-19-websocket-server-dependency-missing` : OpenAPI et CORS répondaient **200**, mais le handshake WebSocket renvoyait **404** car uvicorn n’avait ni `websockets` ni `wsproto`. Aucun scénario n’avait été exécuté et le PID **224191** avait été arrêté proprement.

Flo a ensuite explicitement autorisé `cd "$HOME/projets/le-maillon-poc" && .venv/bin/pip install websockets==17.4`. Résultat réel : `Successfully installed websockets-17.4`, puis import vérifié avec Python **3.14.4**, `websockets` **17.4** et uvicorn **0.58.0**. Aucune autre installation n’a été faite.

Le contrôleur a ensuite trouvé que `main()` retournait 0 même si `results["ok"]` était false. Le KO `task-19-live-probe-exit-status-ignores-ok` a été enregistré avec pause à `2026-12-25T21:20:15Z`. Le commit `56e22d793987936c6c2268a9b30d4172859f130b` corrige uniquement le retour final et ajoute trois tests `main()`. Preuves contrôleur : **10 tests sonde**, **16 contrat**, **47 détecteur**, **1316 passed, 8 skipped in 46.30s**.

La levée `task-19-live-probe-exit-fixed`, enregistrée à `2026-12-25T21:24:34Z`, retirait uniquement `immediate_pause:task-19-live-probe-exit-status-ignores-ok` et expirait à la prochaine revue. À cette étape, le check retournait **in_progress, code 0**.

Le live contrôlé du `2026-12-25T21:25:11Z` au `21:25:14Z` a produit `ok:false` avec **6 failures**. Réussites réelles : WebSocket accepté, `/tx` 409 et 422 sans mutation, `first_payment` complet et oracle vert, `/tx` manuel **201** avec hauteur **2 → 3**, trois attaques `SCENARIO_COMPLETED` avec métriques de fraude/archive/ledger conformes, reset final hauteur 0 sans rejeu pendant 1,5 s. Échecs : `load_test` et `load_ramp` sur `transactions du bloc existant différentes`, `network_partition` sur hauteur 0 exigée, et trois faux négatifs de la sonde dont les oracles attendaient en dur hauteur 2/archive 3 au lieu de mesurer la hauteur 3/archive 4 après le paiement manuel.

Le code confirme les préconditions : `load_test.py` lignes 246–250 finalise une genèse vide hauteur 0 ; `partition.py` lignes 198–207 exige hauteur 0, stockages vides et archive vide ; `ensure_demo_funds` réutilise son cache pour les attaques. Le KO `task-19-live-scenario-preconditions-and-oracles` a été enregistré avec pause immédiate à `2026-12-25T21:27:11Z` : **3 KO cumulés, 2 consécutifs**. Le PID **229535** est arrêté et le port 8000 libre.

Flo a approuvé l’**option 1 — correction sonde uniquement**. La levée `task-19-live-preconditions-probe-only`, enregistrée à `2026-12-25T21:36:27Z`, retirait uniquement `immediate_pause:task-19-live-scenario-preconditions-and-oracles` et expirait à tout nouveau cycle. Séquence autorisée : run initial `first_payment` + `/tx` manuel + trois attaques avec hauteur/archive lues avant/après et assertion d’absence de variation ; `POST /reset` explicite et journalisé avant `load_test`, `load_ramp` et `network_partition` ; reset final sans rejeu. Aucun changement backend, économie ou consensus.

DeepSeek a ensuite atteint son quota avant toute édition ; le cycle PROVIDER_ERROR du `2026-12-25T21:37:56Z` est préservé et le repli Mistral `#max` a produit le commit `841b88e5d9f586eb035db0913c74cafe615c5a04`. Ce commit limite les changements à la sonde et à ses tests : ordre approuvé, oracles dynamiques et cinq `reset_events`. Preuves contrôleur : **22 tests sonde**, **28 contrat**, **47 détecteur**, **1328 passed, 8 skipped in 48.74s**.

La revue contrôleur a ensuite trouvé que l’oracle checkpoint attendait `[0,5,10,15,20,25,30]` alors que `load_test.py` lignes 369–373 et 570 retourne `[5,10,15,20,25,30]`. Le KO `task-19-load-test-checkpoint-oracle-includes-genesis` a été enregistré avec pause à `2026-12-25T21:44:48Z` : **4 KO cumulés, 1 consécutif**. Le commit `a32334d25455ed0744edb12800ba25aa0d115f9a` corrige uniquement cette constante et ajoute deux tests paramétrés ; la partition a été vérifiée conforme. Preuves contrôleur : **24 tests sonde**, **30 contrat**, **47 détecteur**, **1330 passed, 8 skipped in 46.46s**.

La levée `task-19-load-checkpoint-oracle-fixed`, enregistrée à `2026-12-25T21:47:16Z`, retirait uniquement `immediate_pause:task-19-load-test-checkpoint-oracle-includes-genesis` et expirait à la prochaine revue. À ce commit, le check retournait **in_progress, code 0**, avec `pause_lift:task-19-load-checkpoint-oracle-fixed` et le pending du finding, sans la raison immédiate.

Le live option 1 du `2026-12-25T21:47:53Z` au `21:48:12Z` est ensuite passé avec **`ok:true`, `failures:[]`, sept scénarios et codes `LIVE_PROBE_RETURN=0` / `PROBE_EXIT=0`**. Preuves : `/tx` 409 et 422 sans mutation, `first_payment` completed, `/tx` manuel **201** hauteur **2 → 3**, trois attaques completed avec hauteur/archive dynamiques inchangées, `load_test` et `load_ramp` completed après resets explicites avec 12 oracles chacun et checkpoints `[5,10,15,20,25,30]`, `network_partition` completed avec 7 oracles. Les **cinq `reset_events`** sont tous 200 à hauteur/archive 0 avec raisons et chaîne de `run_id` ; le reset final ne rejoue aucun événement pendant 1,5 s. Le PID **234133** est arrêté et le port 8000 libre. Les warnings `ConcurrentSnapshotError` / ticks ignorés pendant les deux load tests sont explicitement portés à la revue indépendante car ils ne sont pas nominativement couverts par `docs/TELEMETRY_LIMITS.md`. La revue indépendante `ses_d50d09606ffezYcoAzzEFuMI3R` a rendu **SPEC OK / QUALITY KO / Ready No**. Le KO du `2026-12-25T21:57:54Z` conserve trois findings : Important `task-19-telemetry-periodic-recovery-unproven`, Minor `task-19-current-status-stale-after-provider-cycle` et Minor `task-19-cleanup-claims-lack-raw-evidence`. État : **5 KO cumulés, 1 consécutif**, pause immédiate sur le finding Important, code 2. Le présent statut actualise le finding Minor de statut sans réécrire l’historique.

Les sorties post-arrêt fraîches sont conservées dans `.superpowers/sdd/PLAN_P0/task-19-post-stop-evidence.md` : `ss` sans listener/code 0, deux sessions tmux absentes/code 1 et PID 234133 absent/code 1, ce qui documente le finding Minor cleanup. Deux tests existants ont ensuite été exécutés avec **2 passed in 0.19s** : `test_hub_periodic_ignores_reset_frame_then_retries_next_tick` prouve un nouvel essai au tick périodique suivant, et `test_concurrent_snapshot_pruning_rejects_stale_frame_then_retries` prouve le rejet d’un vrai `ConcurrentSnapshotError` puis une publication complète. Preuves dans `.superpowers/sdd/PLAN_P0/task-19-telemetry-recovery-tests.log` et `task-19-telemetry-recovery-evidence.md`. Le même relecteur a ensuite rendu l’addendum **REEVALUATION SPEC OK / QUALITY OK / Ready Yes** : les trois findings sont résolus. `ConcurrentSnapshotError` hérite de `RuntimeError` et `_periodic_loop` intercepte génériquement `Exception` ; le test hub prouve le retry au tick suivant et le test collector prouve le rejet avant broadcast puis `hub.publish()==1` avec métriques/audit complets. Les Minor de statut et de cleanup sont résolus par le présent statut et les sorties post-arrêt. La limite historique du JSON sans trames périodiques reste explicitement conservée.

Le cycle **OK close** est enregistré à `2026-12-25T22:01:20Z` avec le commit `24f68bffc755f8723e55b8fda11279921e6b1dca` et les rapports de revue, recovery, post-arrêt et live. État détecteur : **green**, `reasons=[]`, aucun pending, **5 KO historiques conservés**, zéro KO consécutif et zéro erreur provider consécutive. Vérifications fraîches avant clôture : **2 tests recovery passed in 0.18s**, **47 tests p0_loops**, **1330 passed, 8 skipped in 46.50s**, original Mac toujours au SHA `2e948c9c…f89`. Gemma reste arrêté et aucun push n’a été effectué.

### Task 20 — Guide utilisateur, scripts et préparation P1

**État actuel : closed / green après réévaluation du correctif OK ; cycle OK enregistré à `2026-12-26T05:13:21Z`.** Task 20 est autorisée dans le cadre Tasks 7–21 après la clôture green de Task 19 dans `992b53aa7cf33b459b323512f13c1cc9ff676982`. Plane : commentaire de clôture `2d3c2766-dd0b-4dfa-afae-b4b6c723e9c0` publié et relu avant Done ; commentaire de démarrage `aa0ca3a3-2e69-431e-89c3-fa1f3e6375c9` ; pointeur Task 19 clos avec commentaire `22131d8a-48e8-4136-b09b-cac8094ecb14` ; nouveau pointeur `next-step-task-20` créé et relu `be929c51-721e-41f1-8ca7-7915b057af36`.

Périmètre du plan lignes 848–879 : créer `scripts/dev.sh`, `scripts/verify.sh` et `docs/P1_PORTING.md` avec leurs tests ; modifier `README.md`, `docs/API_P0.md` et `VERSION`. Tester `push-all.sh` uniquement avec un faux exécutable `git` dans un `PATH` temporaire qui journalise les arguments, jamais contre les vrais remotes, en conservant l’ordre origin puis gitea et l’arrêt si le premier push échoue. `dev.sh` utilise le venv V3 et le port 8000 ; `verify.sh` exécute les tests sans installation ni modification réseau. Le README doit documenter prérequis, avertissement « réseau local de confiance, sans authentification », installation validée, tmux, URLs HTTP/WebSocket, ouverture MacBook, scénarios, limites, fallback simulé, mesures hôte, conservation des runs et dépannage sans modification firewall. `P1_PORTING.md` documente formats canoniques, entiers, domaines, vecteurs BLAKE3/Merkle/ML-DSA, machines prepare/commit/checkpoint, hash sans cercle, archive et interfaces Rust/Rattle, sans implémenter P1. Exécution réelle de `scripts/verify.sh` requise avant revue et clôture.

Routage : DeepSeek free après preflight, Mistral 5 Flash `#max` Mammouth en repli, Haiku Mammouth `#max` seulement si Mistral échoue, jamais Gemma 4. Aucun push, merge, installation implicite ou changement réseau/firewall. Task 13 reste ouverte pour sa revue indépendante. Gemma reste arrêté.

### Arbitrages de conception Task 20 consignés avant implémentation

- `scripts/push-all.sh` existe déjà avec `set -euo pipefail` et `git push origin main && git push gitea main` : il est conservé sans modification sauf défaut prouvé par les tests avec faux git. `VERSION` contient déjà `V0.1.0`, version également imposée par Task 21, et reste `V0.1.0` sans bump de parité artificiel pour ce fichier application.
- Interfaces de test approuvées : `dev.sh` expose `HOST=127.0.0.1`, `PORT=8000` et `UVICORN_BIN` par défaut dans le venv ; `verify.sh` expose `PYTHON_BIN` et `LE_MAILLON_ORIGINAL_HTML`, avec échec explicite si absents. Ces surcharges permettent les faux exécutables sans installation ni changement métier. `HOST=0.0.0.0` seulement sur LAN de confiance autorisée, jamais de modification firewall.
- DeepSeek est en quota au preflight `ses_d50c33712ffeobRQgqtoLWj5Ab` (`retryAfterMs=3988000`) sans édition. L’implémentation est autorisée sur `mammouth/mistral-5-flash#max` avec `--thinking` dans la nouvelle session `ses_d50c2fed5ffeYUOERdoQRSDQ5K`, preflight OK avec raisonnement à coût 0.000129785. Plan d’implémentation SHA-256 `cf7205572434e1828e42fe8c013e841de1491301ddebd9d969b999b5c1004acc`, stocké dans `.superpowers/sdd/PLAN_P0/task-20-implementation-plan.md`. La revue indépendante utilisera une autre session.

### Implémentation et preuve d’exécution Task 20

- Commits agent : `23181982b651b7f10203b22087bbd2b38bc54527` (scripts et faux exécutables) puis `162bc8ae494604f47875c70667630a602eeda81c` (README, API, P1 et tests de documentation). RED/GREEN agent conservé : scripts 6 failed/3 passed puis 9 passed ; documentation 3 failed/1 passed puis 4 passed ; ciblé 60 passed. L’agent a documenté ses refus de policy sans prétendre à un PASS réel.
- Contrôleur avant autorisation : `bash -n` code 0 et suite complète **1343 passed, 8 skipped in 46.43s**. Les scripts étaient en mode Git `100644` ; la demande d’autorisation a expiré sans réponse et aucun chmod/verify n’avait alors été effectué.
- Flo a ensuite répondu **« J'autorise »**. Le contrôleur a exécuté uniquement `chmod +x scripts/dev.sh scripts/verify.sh` : modes Git `100755`, diff `0/0`, aucun contenu modifié. Commit de mode `ef0af665617527302d21d65c07ece2304e0dd870`.
- `scripts/verify.sh` depuis la racine : **1343 passed, 8 skipped in 46.63s**, `PASS — suite P0 vérifiée`, code 0, log `task-20-verify-root.log`. Depuis `docs/` : **1343 passed, 8 skipped in 46.93s**, même PASS, code 0, log `task-20-verify-docs.log`. Gates après commit : **60 targeted passed in 1.83s**, diff check 0, modes `100755` confirmés, seul `opencode.jsonc` non suivi.

### Démarrage de la revue indépendante Task 20

Nouvelle session `ses_d4f47c101ffec1U2GFBuvtR02Y`, distincte de l’implémentation `ses_d50c2fed5ffeYUOERdoQRSDQ5K`, preflight Mistral `#max` avec raisonnement OK à coût 0.000509565. Range : `041f83aeed1dd640e2698cb72284fd8ebb25b918..HEAD`, avec les rapports d’implémentation, contrôleur et les deux logs verify. Revue seule : aucun code ou registre modifiable par le reviewer.

Le détecteur n’accepte pas de verdict `review_pending` ; la tentative argparse a été refusée **sans écriture**. Le démarrage est donc conservé dans `tasks.task-20.review` et dans cette documentation. Le dernier cycle `PROVIDER_ERROR` reste visible dans le check jusqu’au verdict réel `OK`, `KO` ou `BLOCKED` ; il ne doit pas être présenté comme un nouveau KO. Aucune clôture n’est enregistrée avant le rapport de revue.

### KO de revue Task 20 et correction recommandée

La revue indépendante `ses_d4f47c101ffec1U2GFBuvtR02Y` a rendu **SPEC KO / QUALITY KO / Ready No** dans `.superpowers/sdd/PLAN_P0/task-20-final-review-report.md`, sans modifier le code ou les documents suivis. Deux findings Important :

1. `task-20-p1-commit-persistence-contract-mismatch` : `docs/P1_PORTING.md:100` affirme sans restriction la persistance atomique bloc+LedgerState avant la finalité. Le code réel distingue `consensus.py:943-976` : aucune écriture sans stockage, `append_block(block)` seul sans provider, `append_block_with_state` avec provider ; `active_node.py:302-324` peut laisser la transaction stagée sans COMMIT tandis que `consensus.py:899-903` fixe ensuite la finalité. Le contrôleur a relu ces lignes et confirme le finding.
2. `task-20-documentation-tests-substring-only` : `tests/scripts/test_documentation.py:13-16,19-127` ne recherche que des sous-chaînes et ne valide ni structure, ni relations, ni vecteurs contre les primitives. Le finding 1 passe donc malgré la suite verte.

Cycle KO enregistré à `2026-12-26T05:02:45Z` avec le rapport et les preuves verify : **1 KO consécutif, 1 cumulé, zéro provider consécutif**, état `in_progress`, reasons `review_pending` sur les deux findings, aucune pause automatique ; **47 tests p0_loops passed in 1.61s**.

Option recommandée consignée avant exécution : correction limitée à `docs/P1_PORTING.md` et `tests/scripts/test_documentation.py`. Documenter séparément stockage absent, `append_block` sans provider, `append_block_with_state` avec provider, transaction non stagée et staging avant COMMIT/ROLLBACK, sans modifier `src/`, l’économie ou le consensus. Compléter les tests par tables Markdown structurées, vecteurs dorés comparés aux primitives, relations de commandes et cas négatifs, dont une régression du finding commit. RED doit être observé avant la correction puis GREEN, avec logs conservés. Contrôleur et nouvelle revue indépendante restent obligatoires avant toute levée ou clôture.

### Correctif TDD et réévaluation Task 20

- Commit `8b08818c33b02a7640ed605accd400ae6c4be0f9`, limité à `docs/P1_PORTING.md` et `tests/scripts/test_documentation.py` : 501 insertions, 2 suppressions, aucun `src/` ou registre. RED préservé **1 failed, 12 passed in 0.05s** sur l’ancienne formulation, puis GREEN **13 passed in 0.02s** avec les mêmes tests. Le test négatif réinjecte l’ancien extrait et exige `AssertionError`.
- La nouvelle section `Garanties réelles du commit P0` distingue stockage absent, `append_block` sans provider, provider avec `append_block_with_state`, COMMIT non stagé et staging avant COMMIT/ROLLBACK. L’interface `ConsensusEngine` renvoie à ces conditions au lieu d’affirmer une atomicité universelle.
- Relecture contrôleur des tests : parseur Markdown avec cas malformés/doublons, 19 domaines et encodages exacts, BLAKE3 recalculé avec la bibliothèque, tailles ML-DSA structurées, garde temporel à cinq cas et test négatif, relations checkpoint/pruning/archive et blocs Bash README/API.
- Gates contrôleur : **69 targeted passed in 1.74s**. `verify.sh` racine : **1352 passed, 8 skipped in 46.34s**, PASS/code 0 (`task-20-fix-verify-root.log`). Depuis `docs/` : **1352 passed, 8 skipped in 46.56s**, PASS/code 0 (`task-20-fix-verify-docs.log`). Diff check 0, correctif limité aux deux fichiers, seul `opencode.jsonc` non suivi.

Nouvelle réévaluation indépendante `ses_d4f3f85d1ffe0rORL4QPzRBPBf`, preflight Mistral `#max` OK à coût 0.000083325, distincte de la première revue `ses_d4f47c101ffec1U2GFBuvtR02Y` et du correctif `ses_d4f4426d6ffeEvZ1pF4qtL6KjX`. Elle doit statuer explicitement sur chacun des deux anciens finding IDs, réutiliser un ancien ID seulement s’il est non résolu et créer un nouvel ID pour tout nouveau problème. Revue seule, aucun cycle OK ou clôture avant son verdict.

### Clôture Task 20 et suivi Minor

La réévaluation a rendu **REEVALUATION SPEC OK / QUALITY OK / Ready Yes**. Les deux anciens Important sont **résolus** : les cinq chemins de persistance du `commit` correspondent au code relu, et les tests structurés comparent tables, domaines, digests BLAKE3 recalculés, relations temporelles et cas négatifs sans reposer sur les seules sous-chaînes.

Un nouveau **Minor non bloquant** est conservé : `task-20-bash-block-whitespace-normalization`. La normalisation `split/join` des commandes Bash peut masquer un double espace sémantique à l’intérieur du chemin entre guillemets `Le maillon v2.html`. Le document actuel est correct après relecture manuelle. Le Minor est **accepté explicitement** comme durcissement futur, sans masquage : il figure dans les findings du cycle OK et dans `review.accepted_minor`. Son suivi Plane **LEMAILLON-41** (`a8740806-fb90-4603-a793-1a6015d0a973`) est en Todo avec l’étiquette **A valider** `8db5f0d8-6ec4-41d7-bdb8-30d793906e4b` et le commentaire de détail `25e622ca-0558-4827-a14d-49e6669ae61d`. **Aucun correctif Bash ne sera exécuté sans validation de Flo.**

Cycle **OK close** enregistré à `2026-12-26T05:13:21Z` avec les commits `8b08818c33b02a7640ed605accd400ae6c4be0f9` et `9874d583693c1f0999bf88a256fbf2a493233e92` : détecteur **green**, `reasons=[]`, **1 KO historique conservé**, zéro KO/provider consécutif. Preuves fraîches : RED **1 failed, 12 passed**, GREEN **13 passed**, ciblé **69 passed**, `verify.sh` racine **1352 passed, 8 skipped in 46.34s** et `docs/` **1352 passed, 8 skipped in 46.56s**, PASS/codes 0. Le commentaire Plane de clôture `2d3c2766-dd0b-4dfa-afae-b4b6c723e9c0` a été publié et relu avant Done. Aucun push ou merge ; Gemma reste arrêté ; Task 13 reste ouverte pour sa revue indépendante.

### Task 21 — Revue, validation complète et double publication

**État actuel : in_progress, revue technique OK / Ready Yes ; test LAN actif et publication V0.1.0 autorisée par Flo ; retour fonctionnel MacBook encore attendu pour clôturer Task 21.** Ouverte dans le cadre de l’autorité Tasks 7–21 après la clôture **Done** de Task 20 (commit `3b38310ff71720f778e8ad2d450e511e0782b5e8`, gates **69 ciblés** et **1352 passed, 8 skipped**). Plane : Task 21 **In Progress**, commentaire de démarrage `3c6ead10-f634-439c-ae50-4172c024caba` ; pointeur Task 20 remplacé avec commentaire `0f258090-1ec9-4744-85f2-3bad88d80740` ; nouveau pointeur `next-step-task-21` `c918c08f-c605-4bfb-95db-96559beacd88`, `LEMAILLON-42`.

Périmètre du plan lignes 881–908 : exécuter la suite dans les modes disponibles avec backend réel/simulé et `scripts/verify.sh` ; faire relire tout le diff P0 par un reviewer indépendant frais (sécurité/secrets, consensus, comptes, tailles crypto, pruning, contrat HTML, cycle de vie) ; relever les sorties réelles des sept scénarios, compteurs archive/active et tailles crypto ; faire valider par Flo depuis `Le maillon.html` sur le MacBook ; préparer ensuite la branche de release `p0/g5-release`, `VERSION`/README `V0.1.0`, tag et double publication. **Aucun push, merge, tag, installation implicite ou changement firewall sans validation explicite séparée de Flo.** DeepSeek free après preflight, Mistral 5 Flash `#max` Mammouth en repli, Haiku Mammouth seulement si Mistral échoue, jamais Gemma 4. Task 13 reste ouverte et le Minor **LEMAILLON-41** reste `A valider`, non exécuté.

### Preflight Task 21, modes et démarrage de la revue finale

- Preflight Mistral `#max` `ses_d43fc381dffeyRdFc7ABGGo22K` et Haiku 5.5 `#max` `ses_d43fc0db7ffeRg8swXGm2lhMC6` bloqués avant lecture/édition par HTTP 422 `ExceededBudget`, dépense 23.00350668180004 pour budget 23.0. Cycle `PROVIDER_ERROR` enregistré avec rapport `.superpowers/sdd/PLAN_P0/task-21-provider-budget.md` : zéro KO, une erreur provider, le cycle reste visible jusqu’au verdict réel.
- Repli DeepSeek free : preflight réel `ses_d43fbea5fffeLpdJ4E8IqhGAF5`, réponse `OK`, coût 0.
- Tests fallback `tests/crypto/test_fallback.py` : **20 passed in 0.02s**. Tests ML-DSA réels `tests/crypto/test_mldsa.py` : **19 passed, 8 skipped in 0.03s** (liboqs absent). Sonde réelle : mode simulé 1952/4032/3309 et `True`, mode `pqcrypto` 1952/4032/3309 et `True`, mode `auto` sélectionne `pqcrypto` réel et vérifie `True`, avertissement simulé forgeable présent.
- `scripts/verify.sh` réel : **1352 passed, 8 skipped in 46.69s**, `PASS — suite P0 vérifiée`, code 0. Logs : `task-21-fallback.log`, `task-21-real.log`, `task-21-modes-probe.log`, `task-21-verify.log`.

Revue finale indépendante démarrée dans la nouvelle session DeepSeek free `ses_d43fbea5fffeLpdJ4E8IqhGAF5`, range `main..HEAD`, sur la sécurité/secrets, consensus, comptes, crypto, pruning/archive, contrat HTML, cycle de vie/télémétrie et Task 13/20. Revue seule ; la validation fonctionnelle MacBook de Flo et tout push/merge/tag restent des gates séparés non franchis.

### KO final Task 21 et correction de la resynchronisation sans checkpoint

La revue finale DeepSeek free a rendu **FINAL SPEC KO / FINAL QUALITY KO / FINAL Ready No** dans `.superpowers/sdd/PLAN_P0/task-21-final-review-report.md` : tous les domaines sont conformes sauf un finding Important confirmé par le contrôleur, `task-21-resync-archive-without-checkpoint`. Sur une archive valide sans aucun checkpoint (notamment `first_payment`, hauteurs 0–2 à intervalle 5), `_replay_archive_into` levait une erreur avant toute purge alors qu’aucune purge n’est nécessaire ; `ResyncResult.checkpoint_height` était un entier non optionnel.

Cycle KO enregistré à `2026-12-28T09:54:20Z` : **1 KO consécutif et 1 cumulé, zéro provider consécutif, aucune pause automatique**, 47 tests p0_loops passés. Option recommandée consignée avant correction : `checkpoint_height: int | None` dans `ResyncResult` et `_ReplayedArchive`, `None` explicite et `purged_through_height=-1` sans appel ni événement de purge quand aucun checkpoint n’existe, fenêtre active complète `0..H`, validations existantes et rejet d’un checkpoint requis absent conservés. Fichiers limités à `src/le_maillon/domain/models.py`, `src/le_maillon/network/simulator.py` et `tests/storage/test_pruning.py` ; aucun changement consensus/économie/crypto. Correction TDD démarrée dans la nouvelle session DeepSeek free `ses_d43ed3374ffe8u5P6UWWk5JKsA` (preflight OK coût 0), avec régressions `first_payment` et genèse seule, RED/GREEN conservés, contrôleur puis nouvelle revue indépendante requis avant toute clôture.

### Correctif resynchronisation sans checkpoint et réévaluation Task 21

- Commits `87562e0f20697c8c9c06bee01cde69a51cfd9551` (tests) et `a0b548fda0bb2ffbeceeae822da2483bf268d06b` (fix), limités à `domain/models.py`, `network/simulator.py`, `tests/storage/test_pruning.py`. RED **2 failed, 33 passed in 2.79s** sur `ValueError: archive sans checkpoint utilisable pour la purge`, puis GREEN **35 passed in 2.80s**. Les tests réels couvrent l’archive `first_payment` 0–2 et la genèse seule, avec `checkpoint_height is None`, `purged_through_height=-1`, fenêtre complète, aucune purge/événement, archive inchangée et aucun temporaire.
- Le rejet d’un checkpoint requis absent et le comportement du checkpoint additionnel restent couverts et verts. Aucun changement consensus/économie/crypto.
- Gates contrôleur : ciblé **35 passed in 2.81s**. `verify.sh` racine **1354 passed, 8 skipped in 47.13s**, PASS/code 0 (`task-21-fix-verify-root.log`) ; depuis `docs/` **1354 passed, 8 skipped in 47.28s**, PASS/code 0 (`task-21-fix-verify-docs.log`). Diff limité aux trois fichiers, `git diff --check main..HEAD` propre, seul `opencode.jsonc` non suivi.

Nouvelle réévaluation indépendante `ses_d43e7cf17ffeQv7T7VN9FxW6y3` (DeepSeek free, preflight OK coût 0), distincte de la revue initiale et du correctif. Elle doit statuer explicitement sur `task-21-resync-archive-without-checkpoint` et signaler tout nouveau problème avec un nouvel ID. Revue seule ; aucun OK, clôture, validation MacBook ou push avant son verdict.

### Revue technique Task 21 OK — validation MacBook et release en attente

La réévaluation indépendante a rendu **REEVALUATION SPEC OK / QUALITY OK / Ready Yes** : `task-21-resync-archive-without-checkpoint` est **résolu**, `Findings: aucun`. Le reviewer a relu le code, les tests et les logs, puis rejoué seul le test ciblé **35 passed in 2.87s**. Le cycle **OK non-close** est enregistré à `2026-12-28T10:03:09Z` avec les commits `a0b548f` et `e902fe0` : `reasons=[]`, **1 KO historique conservé**, zéro KO/provider consécutif, Task 21 toujours `in_progress`. Référence : `.superpowers/sdd/PLAN_P0/task-21-fix-review-report.md`.

Tous les domaines de la revue finale sont désormais conformes : sécurité/secrets, consensus, comptes/économie, crypto, pruning/archive, contrat HTML, cycle de vie/télémétrie et Task 13/20. Gates frais : **35 pruning**, `verify.sh` racine **1354 passed, 8 skipped in 47.13s** et `docs/` **1354 passed, 8 skipped in 47.28s**, PASS/codes 0. Aucun changement consensus/économie/crypto dans le correctif ; seul `opencode.jsonc` reste non suivi.

**En attente obligatoire avant clôture/release :** validation fonctionnelle par Flo depuis `Le maillon.html` sur le MacBook, puis autorisation explicite séparée pour release `V0.1.0`, merge, tag et double publication GitHub/Gitea. Aucun push, merge ou tag n’a été effectué ; Gemma reste arrêté ; Task 13 reste ouverte ; le Minor **LEMAILLON-41 A valider** reste non exécuté.

### Autorisation Flo du 2026-12-28 : test LAN et publication V0.1.0

Flo a explicitement répondu : **« Ok j’autorise le test LAN et l’autorisation de publier V 0.1.0 »**.

- **Test LAN de confiance** : `scripts/dev.sh` lancé avec `HOST=0.0.0.0 PORT=8000` sur la V3 dans tmux `le-maillon-lan`, PID uvicorn `310102`, sans modification firewall. `GET /openapi.json` répond **HTTP 200** en local et via `http://192.168.1.169:8000/openapi.json`. La validation fonctionnelle des sept scénarios depuis `Le maillon.html` sur le MacBook reste attendue avant de clôturer Task 21.
- **Publication V0.1.0 autorisée** : branche `p0/g5-release`, README et `VERSION` `V0.1.0`, commit de release, merge `--no-ff` dans `main`, tag `V0.1.0`, `scripts/push-all.sh` vers `origin` puis `gitea`, puis push du tag vers les deux remotes. Les SHA de `main` et du tag seront relus sur les deux remotes avant compte-rendu.

Task 21 reste **In Progress** jusqu’au retour fonctionnel réel de Flo ; Task 13 et le suivi Minor **LEMAILLON-41 A valider** restent inchangés. Gemma reste arrêté.

## Politique de détection de boucles

Les seuils sont dans `loop_policy` et ne sont modifiables que par une nouvelle décision consignée.

| Seuil | Valeur | Effet |
|---|---:|---|
| `warn_consecutive_kos` | 2 | État **watch**, alerte visible ; le travail recommandé reste autorisé. |
| `pause_consecutive_kos` | 3 | État **paused**, arrêt et arbitrage explicite de Flo. |
| `pause_total_cycles` | 6 | Six verdicts KO cumulés sur la tâche => **paused**, même si un OK a réinitialisé la série consécutive. |
| `pause_same_finding_after_fix` | 2 | Deux occurrences du même `finding_id` de KO après décision/correctif => **paused**. |
| `pause_consecutive_provider_failures` | 3 | Trois `BLOCKED`/`PROVIDER_ERROR` consécutifs, dont les Quota => **paused**. Ils ne comptent pas comme KO métier. |

Toute nouvelle décision métier, installation, action destructive, secret exposé ou push/merge non autorisé impose une **pause immédiate**, indépendante des compteurs. Le drapeau explicite `immediate_pause_reasons` du dernier cycle porte cette pause ; le script ne devine pas ces événements à partir du texte.

Un verdict **OK** réinitialise les KO consécutifs et les échecs provider consécutifs. Il ne réinitialise ni le total cumulé ni l’historique des findings récurrents. Un verdict non KO interrompt une série de KO ; un KO interrompt une série provider. Les IDs de findings identifient la **cause racine précise** et ne sont jamais réutilisés pour un défaut différent.

### Vues `review_blocked` et `review_pending` dérivées du dernier cycle

`review_blocked` et `review_pending` sont des **vues dérivées**, pas un historique figé dans `task.review`. Lorsqu’une tâche a des cycles, seul le dernier cycle détermine ces vues :

- un dernier verdict **BLOCKED** ou **PROVIDER_ERROR** produit `review_blocked:<decision>` avec la décision de ce cycle ;
- un dernier verdict **KO** sur une tâche non closed produit un `review_pending:<finding_id>` pour **tous les findings de ce cycle, dans leur ordre**, et conserve le `review.blocked` manuel éventuel ;
- un dernier verdict **OK**, avec ou sans `--close`, ne produit ni blocked ni pending, même si d’anciens champs manuels `review.blocked` ou `review.pending` sont encore présents.

L’affichage après OK efface donc les vues résiduelles sans réécrire les cycles historiques ni les métadonnées manuelles. Sans cycle, `review.blocked` et `review.pending` manuels restent visibles, notamment le blocage `ExceededBudget` de Task 13. Task 18 reste green sans pending après son dernier OK. Cette dérivation ne change ni les verdicts, ni les findings historiques, ni les seuils, ni l’expiration de `pause_lift` lors d’un nouveau `record_cycle`.

## Mode d’emploi

### Vérifier sans écrire

```bash
.venv/bin/python scripts/p0_loops.py check --register docs/arbitrations-p0.json
.venv/bin/python scripts/p0_loops.py check --register docs/arbitrations-p0.json --task task-18
```

`check` affiche **un objet JSON par ligne et par tâche**, avec `task`, `state`, `reasons`, `consecutive_kos`, `total_kos`, `consecutive_provider_failures` et `recurring_findings`.

- code **0** : aucune tâche paused ; watch reste visible sans échec ;
- code **2** : au moins une tâche paused ;
- code **1** : commande ou JSON invalide, avec erreur JSON sur stderr.

### Enregistrer une décision avant exécution

```bash
.venv/bin/python scripts/p0_loops.py record \
  --register docs/arbitrations-p0.json \
  --task task-18 \
  --verdict KO \
  --finding cause-racine-precise \
  --decision "Option recommandée et preuves, consignées avant exécution" \
  --commit 5a8f245e696e618ce80c9d191ef85428432a88d8 \
  --report .superpowers/sdd/PLAN_P0/task-18-report.md
```

Les options `--finding`, `--commit` et `--report` sont répétables. Un KO exige au moins un `--finding`. `--close` est accepté **uniquement avec OK explicite** ; un OK sans `--close` ne fait pas passer une tâche en_progress à closed, et un KO la laisse ou la remet en_progress.

`record` ajoute un cycle horodaté UTC, préserve les autres tâches et affiche le résultat JSON. Il retourne **2 si le nouvel état est paused**, sinon 0. `--immediate-pause RAISON` est répétable pour consigner un arrêt immédiat qui ne doit pas être déduit des compteurs. Tout `record` expire aussi une levée active de la tâche concernée : `active=false`, `expired_at` UTC et `expiry_reason="new_cycle_recorded"`.

### Lever explicitement une pause scopée

```bash
.venv/bin/python scripts/p0_loops.py lift-pause \
  --register docs/arbitrations-p0.json \
  --task task-19 \
  --scope task-19-html-contract-option1-v2 \
  --decision "Option 1 et nouvel original validés par Flo, SHA 2e948c9c…f89" \
  --model mammouth/mistral-5-flash#max \
  --preflight-session ses_d511db1f3ffei8mnFS4wIi1NQB \
  --lift-reason immediate_pause:task-19-html-missing-three-p0-scenarios
```

`lift-pause` valide le registre et les arguments, puis écrit atomiquement `tasks.<id>.pause_lift` avec `recorded_at` UTC, `scope`, `decision`, `active=true` et les métadonnées facultatives `model`/`preflight_session`. L’option répétable `--lift-reason` alimente la liste facultative `lift_reasons` de chaînes non vides et uniques. Il ne modifie ni les cycles ni les autres tâches et retourne l’évaluation réelle. Une levée active retire `pause_consecutive_kos` et uniquement les raisons exactes listées dans `lift_reasons` ; toute autre pause immédiate, totale, récurrente ou provider reste active. La raison informative `pause_lift:<scope>` rend la portée visible. Tout `record_cycle` expire la levée. Une commande ou un JSON invalide est refusé sans écriture.

L’écriture est précédée de la validation complète du JSON. Elle utilise un fichier temporaire dans le même répertoire, `flush`/`fsync`, puis `os.replace`. Un JSON malformé ou structurellement invalide est refusé **sans écraser le fichier** ; un échec de remplacement conserve l’original et nettoie le temporaire.

Le registre racine exige `schema_version`, `updated_at`, `authority`, `loop_policy`, `tasks` et `standing_decisions`. Les tâches et cycles sont validés avant chaque `check` et avant chaque écriture.
