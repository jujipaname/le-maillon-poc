# Le Maillon — Proof of Concept P0

**Version du prototype : V0.1.0**

PoC Python/FastAPI d’une monnaie territoriale locale de test, la Monnaie de singe (MDS), avec nœuds virtuels, consensus BFT simplifié, preuves post-quantiques, State Pruning et archive intégrale.

## Release V0.1.0 — 2026-12-28

Version P0 `V0.1.0` publiée sur GitHub et Gitea après revue technique indépendante **SPEC OK / QUALITY OK / Ready Yes**, correction du finding de resynchronisation d’archive sans checkpoint, **1354 tests passés et 8 ignorés** avec backend réel `pqcrypto-ml-dsa-65`. Le test LAN de confiance est actif sur `http://192.168.1.169:8000` ; le retour fonctionnel MacBook de Flo reste attendu pour clôturer Task 21. Aucun secret n’est inclus et P1 reste hors implémentation.

## État

Initialisation du dépôt après validation du plan par Flo le 2026-12-23. Le code métier et la suite de tests sont implémentés tâche par tâche selon le plan ; le guide de lancement et les vecteurs de portage P1 sont documentés ci-dessous.

### Task 19 — contrat de l’interface HTML

- [Artefact `Le maillon.html`](Le%20maillon.html) et [contrat HTTP/WebSocket](docs/API_P0.md) documentés.
- Original validé : SHA-256 `2e948c9c9cfb0845ddbabc29ce2d9633e43a27748337a687374400f6f5781f89` (206591 octets). Copie : `19cb2205ac64444e64717281aad2809a22833ce63cabcd91d355aadafc4e1987` (206230 octets). Seule la ligne du beacon Cloudflare et son newline, soit 361 octets, ont été retirées.
- Les tests statiques, les **24 tests unitaires de la sonde**, les **30 tests sonde + contrat**, les **47 tests du détecteur** et la suite complète passent avec `LE_MAILLON_ORIGINAL_HTML` prescrit : **1330 passed, 8 skipped in 46.50s**. Les huit skips concernent uniquement le backend liboqs absent ; le backend réel `pqcrypto-ml-dsa-65` est sélectionné et testé.
- **Task 19 closed / green après réévaluation indépendante OK** : `ok:true`, sept scénarios completed, cinq `reset_events` tous 200 à hauteur/archive 0, `/tx` 409/422 sans mutation puis 201 avec hauteur 2 → 3, reset final sans rejeu pendant 1,5 s, `LIVE_PROBE_RETURN=0` et `PROBE_EXIT=0`. La séquence approuvée par Flo utilise des resets explicites journalisés avant `load_test`, `load_ramp` et `network_partition`. `websockets==17.4` a été installé avec son autorisation. Le PID **234133** est arrêté et le port 8000 est libre.
- Les warnings de snapshots transitoires ont été analysés en revue : les **2 tests de recovery passent**, le rejet avant publication et le retry sont démontrés, et les trois findings sont résolus. Cycle OK close enregistré à `2026-12-25T22:01:20Z`, sans pending et avec les 5 KO historiques conservés.

### Task 20 — exploitation et portage P1

- `scripts/dev.sh` et `scripts/verify.sh` sont exécutables (`100755`), sans installation implicite ni modification réseau/firewall. `push-all.sh` conserve l’ordre `origin` puis `gitea` et n’est démontré qu’avec un faux `git` dans les tests, jamais contre les vrais remotes.
- Les vecteurs et interfaces du futur portage sont dans [docs/P1_PORTING.md](docs/P1_PORTING.md) ; **P1 hors implémentation**. La section `Garanties réelles du commit P0` distingue stockage absent, `append_block` sans provider, provider avec `append_block_with_state` et écriture stagée avant COMMIT/ROLLBACK.
- **Task 20 closed / green** après réévaluation indépendante OK : deux findings Important résolus, 1 KO historique conservé. Les gates contrôleur réels passent **1352 tests, 8 ignorés** depuis la racine et depuis `docs/` avec `PASS — suite P0 vérifiée` et code 0.
- Le Minor Bash non bloquant reste suivi dans Plane **LEMAILLON-41** avec l’étiquette **A valider** : aucun durcissement du parseur documentaire n’est exécuté sans validation de Flo.
- **Task 21 : revue technique OK / Ready Yes**, finding resynchronisation corrigé et revu sans nouveau finding. **Test LAN actif** sur `http://192.168.1.169:8000` et **publication V0.1.0 autorisée par Flo** ; le retour fonctionnel réel sur le MacBook reste nécessaire pour clôturer Task 21.

## Prérequis et sécurité

- Python **>=3.11** (la preuve P0 utilise Python 3.14.4) et le **.venv existant** du dépôt. Les scripts n’effectuent **aucune installation implicite**, aucun accès réseau d’installation et aucune modification du firewall.
- **Avertissement : réseau local de confiance, sans authentification.** Ne jamais exposer ce PoC sur Internet ou sur un réseau non maîtrisé. `HOST=0.0.0.0` est réservé à un LAN de confiance explicitement autorisé par Flo.
- La commande historique ci-dessous est documentaire. Ne l’exécutez qu’après **validation explicite de Flo**, commande par commande ; ni `dev.sh` ni `verify.sh` ne l’appellent :

```bash
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
```

## Démarrage et vérification

Depuis la racine du dépôt, avec le venv déjà provisionné :

```bash
tmux new -s le-maillon-p0
scripts/dev.sh
```

`scripts/dev.sh` utilise par défaut `127.0.0.1:8000` et `.venv/bin/uvicorn`. Dans la session tmux, pour une exposition LAN autorisée uniquement :

```bash
HOST=0.0.0.0 PORT=8000 scripts/dev.sh
```

Dans un second terminal, `scripts/verify.sh` vérifie la syntaxe Bash, exporte l’original HTML puis exécute toute la suite pytest. Il affiche `PASS — suite P0 vérifiée` seulement après un code 0 réel. L’original par défaut est `.superpowers/sdd/PLAN_P0/Le maillon v2.html` ; `PYTHON_BIN` et `LE_MAILLON_ORIGINAL_HTML` permettent de signaler explicitement d’autres chemins, sans installation ni skip.

Ouvrez `Le maillon.html` sur le MacBook dans un navigateur. Dans `p0BaseUrl`, saisissez `http://<IP-LAN-V3>:8000` en remplaçant le placeholder par l’adresse LAN réelle de la V3 ; le HTML dérive alors `ws://<IP-LAN-V3>:8000/ws/telemetry`. Pour un essai local sur la V3, utilisez `http://127.0.0.1:8000`.

## Parcours live approuvé

L’ordre initial est **reset → first_payment → transaction manuelle** :

1. Effectuer le `POST /reset` initial et journaliser sa raison, son statut, les anciens/nouveaux `run_id`, la hauteur et l’archive.
2. Exécuter `first_payment`, puis la transaction manuelle `POST /tx` ; avant `first_payment`, le paiement démo doit être refusé en 409 sans mutation.
3. Exécuter `attack_corrupt_node`, `attack_sybil_flood` et `byzantine_attack` sur ce run, en relevant hauteur et archive avant/après.
4. Précéder respectivement `load_test`, `load_ramp` et `network_partition` par des **resets explicites et journalisés**. Terminer par un reset final et observer l’absence de rejeu pendant 1,5 s.

La séquence produit **cinq `reset_events`** : initial, trois intermédiaires et final. Aucun reset ne doit être caché pour faire passer un scénario. Le contrat détaillé et les résultats live sont dans [docs/API_P0.md](docs/API_P0.md).

## Limites et exploitation

- Le **fallback simulé visible** dans la télémétrie est étiqueté `simulated` : il est forgeable, ne fournit aucune sécurité post-quantique et ne doit jamais être présenté comme le backend réel, même si ses longueurs binaires sont normalisées.
- Les CPU/RAM sont des **mesures hôte, non par nœud** : les nœuds sont virtuels et ne possèdent pas chacun un OS mesurable. Les octets crypto, le conteneur et les fichiers disque sont distingués.
- Les limites de télémétrie acceptées (empreintes optimistes, livraison at-most-once et double log possible) restent dans [docs/TELEMETRY_LIMITS.md](docs/TELEMETRY_LIMITS.md).
- Les **anciens runs conservés** sous `var/runs/` ne sont pas supprimés par un reset ; `var/current` pointe seulement le run actif. Tout **nettoyage seulement sur validation** séparée de Flo, jamais automatiquement par les scripts.
- Les vecteurs et interfaces du futur portage sont décrits dans [docs/P1_PORTING.md](docs/P1_PORTING.md) ; **P1 hors implémentation**.

## Dépannage

Vérifier d’abord le venv, la présence de l’original HTML, `GET /openapi.json`, l’URL `p0BaseUrl`, la dérivation WebSocket, les logs de la session tmux et le seul PID créé. Un 409/422 métier doit être comparé au contrat API, pas masqué par un reset. **Ne modifiez jamais le firewall**, n’ajoutez pas de règle et ne désactivez aucune protection pour « réparer » un accès : consignez le blocage et demandez une décision à Flo.

## Documents de référence

- [Plan d’implémentation P0](docs/PLAN_P0.md)
- [Design validé](docs/superpowers/specs/2026-12-23-le-maillon-p0-design.md)

## Environnement cible

- Minisforum V3, WSL2, Python 3.11 ou supérieur.
- Serveur FastAPI sur `127.0.0.1:8000` par défaut ; `0.0.0.0:8000` seulement sur un réseau local de confiance autorisé.
- Interface de référence : [`Le maillon.html`](Le%20maillon.html), copie préservée de l’original validé par Flo.

## Licence

MIT — voir [LICENSE](LICENSE).
