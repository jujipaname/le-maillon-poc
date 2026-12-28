# Contrat HTTP + WebSocket P0

## Artefact et provenance

L’interface de référence est [`Le maillon.html`](../Le%20maillon.html). Elle est copiée octet par octet depuis le nouvel original validé par Flo, `Downloads/Le maillon (5).html`, ou depuis son miroir interne `.superpowers/sdd/PLAN_P0/Le maillon v2.html` :

- original : **206591 octets**, SHA-256 `2e948c9c9cfb0845ddbabc29ce2d9633e43a27748337a687374400f6f5781f89` ;
- copie : **206230 octets**, SHA-256 `19cb2205ac64444e64717281aad2809a22833ce63cabcd91d355aadafc4e1987` ;
- seule différence : une ligne complète `<script type="module" src="https://static.cloudflareinsights.com/…"></script>` et son newline, soit **361 octets**.

Le SHA de la copie est une conséquence du retrait du beacon ; `19cb2205…1987` n’est **pas utilisé comme original ni comme source**. Aucun autre octet, identifiant, route ou scénario n’est normalisé. L’original et ses permissions restent inchangés.

## Configuration exacte du HTML

`p0Config()` envoie les valeurs courantes des curseurs. Aux valeurs initiales de l’artefact, le corps minimal est :

```json
{
  "economy": {
    "monthly_injection_eurc": 20000,
    "exit_fee_pct": 3,
    "monthly_reconversion_quota_pct": 100,
    "lock_duration_days": 0,
    "b2b_bonus_pct": 0,
    "local_density_pct": 35,
    "simulation_months": 24
  },
  "network": {
    "users": 15000,
    "merchant_rpi": 80,
    "citizen_rpi": 250,
    "availability_pct": 85,
    "malicious_pct": 12,
    "sybil_bond_pct": 70,
    "committee_size": 70
  },
  "node_count": 4
}
```

`ConfigRequest` accepte aussi les champs backend facultatifs `pruning`, `seed`, `crypto_backend` et `run_id`. Le HTML ne les ajoute pas silencieusement. Les champs inconnus sont refusés.

## Routes REST

| Route | Corps exact | Succès | Effet |
|---|---|---:|---|
| `POST /config` | `p0Config()` | 200 | Crée toujours un nouveau `run_id` et retourne `{telemetry:…}`. |
| `POST /reset` | `{node_count:4,config:<même config>}` | 200 | Le `node_count` racine est autoritaire ; nouveau run, hauteur 0 et `{telemetry:…}`. |
| `POST /scenario/{name}` | `{scenario:name,config:<même config>}` | 202 | Retourne le vrai `scenario_id`, `name`, `status:"running"`, `telemetry_capture:"pre_start"` et le snapshot pré-start. |
| `POST /tx` | `{amount_eurc,from,to,memo}` | 201 | Finalise un paiement signé et retourne `tx_id`, `status:"accepted"` et `{telemetry:…}`. |

Le corps `/tx` du HTML est précisément :

```json
{
  "amount_eurc": 12.5,
  "from": "citizen-demo",
  "to": "merchant-demo",
  "memo": "Monnaie locale de test — paiement de test"
}
```

`amount_eurc` est un **nombre JSON**, jamais une chaîne ou un booléen. Il doit être fini, strictement positif, dans la plage int64 des unités de base et avoir au maximum six décimales. La conversion exacte est **1 EURC = 1 000 000 unités de base** ; ainsi 12,5 EURC vaut 12 500 000 unités. Avant `first_payment`, le solde du compte démo est insuffisant : le refus métier réel est **409**, sans mutation. Après `first_payment`, le même paiement est accepté en **201**. Une précision supérieure à six décimales est refusée en **422**, sans mutation.

### Erreurs

- **400** : valeur métier invalide, compte démo inconnu, combinaison de rôles invalide ou `scenario` du corps différent de `{name}` ;
- **404** : scénario public inconnu ;
- **409** : solde insuffisant, run en transition, `run_id` obsolète, ledgers divergents ou autre conflit métier/documenté ;
- **422** : schéma JSON invalide, champ inconnu, type invalide ou montant hors contrat ;
- **500** : erreur interne inattendue, avec `{"detail":"erreur interne inattendue"}` et traceback côté serveur à inspecter.

## Scénarios publics

Les sept boutons `data-scenario` et le dispatch `/scenario/{name}` utilisent les mêmes noms que le backend :

| Ordre du parcours live approuvé | `scenario` demandé | Nom canonique du résultat |
|---:|---|---|
| 1 | `first_payment` | `first_payment` |
| 2 | `attack_corrupt_node` | `attack_corrupt_node` |
| 3 | `attack_sybil_flood` | `attack_sybil_flood` |
| 4 | `byzantine_attack` | `byzantine_attack` |
| 5 | `load_test` | `load_test` |
| 6 | `load_ramp` | `load_test` (alias explicite backend, sans renommage de la requête) |
| 7 | `network_partition` | `network_partition` |

Le parcours approuvé par Flo conserve le run initial pour `first_payment`, le `/tx` manuel et les trois attaques, avec hauteur et archive lues avant/après et assertion d’absence de variation. Des **`POST /reset` explicites et journalisés** précèdent `load_test`, `load_ramp` et `network_partition`, dont les préconditions exigent une genèse ou une archive vide. Un reset final vérifie l’absence de rejeu. Les cinq resets — initial, trois intermédiaires et final — sont consignés dans `reset_events` avec raison, statut, anciens/nouveaux `run_id`, hauteur et archive. Le contrat de preuve attend **cinq `reset_events`** : initial, trois intermédiaires et final. Aucun reset n’est caché et aucun changement backend, économique ou de consensus n’accompagne cette séquence.

## Télémétrie et WebSocket

`p0Base()` retire le slash final de l’URL saisie. `p0Urls()` convertit `http:` en `ws:` et `https:` en `wss:`, puis dérive **`/ws/telemetry`**. La sonde utilise par défaut `http://127.0.0.1:8000`, surchargeable par `LE_MAILLON_BASE_URL`.

La première frame d’une nouvelle connexion est un snapshot réel :

```json
{
  "telemetry": {
    "run_id": "uuid4-hex",
    "metrics": {
      "block_height": 0,
      "tps": 0.0,
      "block_latency_ms": 0.0,
      "pqc_signing_ms": 0.0,
      "cpu_pct": 0.0,
      "ram_mb": 0.0,
      "fraud_alerts": 0
    },
    "economy": {
      "multiplier": 0.0,
      "vault_eurc": 0.0,
      "burn_eurc": 0.0,
      "treasury_eurc": 0.0
    },
    "nodes": [
      {"id": "rpi-01", "role": "merchant", "status": "healthy", "fragments_served": 0}
    ]
  }
}
```

Le snapshot contient aussi `economy_model`, `storage`, `consensus`, `crypto`, `scenario`, `host` et `audit`. `p0Update()` accepte des alias de compatibilité (`blockHeight`, `real_tps`, `signature_latency_ms`, `fraud_count`, `node_id`, `fragments`) mais les champs canoniques ci-dessus sont ceux produits par FastAPI ; aucun identifiant n’est réécrit dans le HTML.

Une frame d’événement contient `{telemetry:…,event:{…}}` ; le même événement est aussi porté par `telemetry.event`. Il possède `event_id`, `run_id`, `type` et `message`. Les fins de scénario sont `SCENARIO_COMPLETED` ou `SCENARIO_FAILED`, avec le même `scenario_id` dans `event_id` et `message` ; l’ID de succès est `{run_id}:{scenario_id}:completed`. `load_ramp` conserve son nom demandé et produit le résultat canonique `load_test`.

Après le `POST /reset` final, une nouvelle connexion reçoit le snapshot du **nouveau** `run_id`, à hauteur 0, sans rejouer les anciens événements de completion pendant une fenêtre d’observation. Les événements d’un ancien run ne sont pas acceptés dans le nouveau.

## CORS

Les origines par défaut incluent `null`, `http://localhost:3000` et `http://127.0.0.1:3000`, ainsi que les variantes localhost/127.0.0.1 des ports 8080 et 5173. Les méthodes autorisées sont `GET`, `POST`, `OPTIONS` ; l’en-tête `content-type` est autorisé et les credentials sont désactivés. La sonde réelle effectue des preflights avec **`Origin: null`** et **`Origin: http://localhost:3000`**.

## Résultats live réels — 2026-12-25

Dernière exécution : **2026-12-25T21:47:53Z → 21:48:12Z**, contre le vrai uvicorn `le_maillon.api.app:app`, session `le-maillon-task19-uvicorn-checkpoint-fixed`, PID **234133**. `websockets==17.4` a été installé avec l’autorisation explicite de Flo et vérifié avec Python 3.14.4 / uvicorn 0.58.0. Résultat machine : **`ok:true`, `failures:[]`, sept scénarios, `LIVE_PROBE_RETURN=0` et `PROBE_EXIT=0`**.

| Étape | Résultat réel |
|---|---|
| OpenAPI et preflights `Origin: null` / `http://localhost:3000` | **200** |
| WebSocket `/ws/telemetry` | **Accepté**, snapshots réels reçus |
| `/tx` avant `first_payment` et montant à sept décimales | **409 / 422**, aucune mutation, hauteur 0 → 0 |
| `first_payment` | **202**, `SCENARIO_COMPLETED`, 4 oracles verts |
| `/tx` manuel après `first_payment` | **201**, `accepted`, vrai `tx_id`, hauteur **2 → 3** |
| `attack_corrupt_node` | **202**, completed, 12 oracles verts, hauteur/archive inchangées |
| `attack_sybil_flood` | **202**, completed, 14 oracles verts, hauteur/archive inchangées |
| `byzantine_attack` | **202**, completed, 13 oracles verts, hauteur/archive inchangées |
| `load_test` après reset explicite | **202**, completed en 7,099 s, 12 oracles verts, hauteur finale 30 et checkpoints `[5,10,15,20,25,30]` |
| `load_ramp` après reset explicite | **202**, completed en 7,079 s, 12 oracles verts, résultat canonique `load_test` |
| `network_partition` après reset explicite | **202**, completed, 7 oracles verts |
| `reset_events` | **5 resets**, tous **200**, hauteur 0/archive 0, raisons et chaîne de `run_id` vérifiées |
| Reset final | **200**, hauteur 0, nouveau run, **aucun événement pendant 1,5 s** |
| Crypto | **`pqcrypto-ml-dsa-65` réel**, tailles 1952/4032/3309 octets |
| Arrêt | PID **234133** terminé proprement, session absente et port 8000 libre |

### Gates contrôleur associés

- Tests de la sonde : **24 passed**.
- Tests sonde + contrat HTML : **30 passed**.
- `tests/test_p0_loops.py` : **47 passed**.
- Suite complète avec `LE_MAILLON_ORIGINAL_HTML` prescrit : **1330 passed, 8 skipped in 46.50s**, code 0. Les huit skips sont ceux de liboqs absent ; le backend réel `pqcrypto-ml-dsa-65` est sélectionné et testé.

### Warnings télémétrie analysés en revue

Pendant `load_test` et `load_ramp`, le log uvicorn contient des messages `snapshot télémétrie shieldé terminé en erreur: contexte simulateur modifié pendant le snapshot` et `tick télémétrie ignoré: contexte simulateur modifié pendant le snapshot`. Le collecteur lève `ConcurrentSnapshotError` lorsque le contexte change pendant une lecture ; le hub journalise puis ignore le tick transitoire. **Aucune traceback n’apparaît**, et les snapshots/oracles finaux sont verts.

Ces warnings ne sont pas nominativement couverts par `docs/TELEMETRY_LIMITS.md`. La revue initiale les a donc classés Important, puis la réévaluation indépendante les a résolus après **2 tests de recovery passed** : rejet d’un vrai `ConcurrentSnapshotError` avant broadcast (`queue.empty()`), publication complète par `hub.publish()==1`, et nouvel essai automatique au tick périodique suivant. `ConcurrentSnapshotError` hérite de `RuntimeError` et la boucle intercepte génériquement `Exception`, sans branche spécifique. La limite historique du JSON sans trames périodiques reste documentée. **Task 19 est closed / green depuis le cycle OK du `2026-12-25T22:01:20Z`, sans pending et avec les 5 KO historiques conservés.**

Preuves machine : `.superpowers/sdd/PLAN_P0/task-19-live-results.json`, `~/le-maillon-task19-live-checkpoint-fixed-runner.log` et `~/le-maillon-task19-live-checkpoint-fixed-uvicorn.log`. Les résultats précédents sont conservés dans `.superpowers/sdd/PLAN_P0/task-19-live-results-before-checkpoint-fix.json`.

## Reproduction

Le serveur se lance avec `scripts/dev.sh` (défaut `127.0.0.1:8000`, venv existant), puis la sonde se lance dans un second terminal après `GET /openapi.json = 200`. Arrêter ensuite exactement le seul PID créé :

```bash
scripts/dev.sh
# Dans un second terminal :
LE_MAILLON_BASE_URL=http://127.0.0.1:8000 \
  .venv/bin/python tests/contract/live_probe.py
```

`scripts/verify.sh` vérifie la syntaxe des trois scripts Bash, exporte `LE_MAILLON_ORIGINAL_HTML` puis exécute `.venv/bin/python -m pytest -q` depuis la racine, y compris depuis un autre cwd. Il échoue explicitement si Python ou l’original manque, sans installation ni skip, et n’affiche `PASS — suite P0 vérifiée` qu’après un succès réel :

```bash
scripts/verify.sh
```

Pour un test statique ciblé avec source originale explicite :

```bash
LE_MAILLON_ORIGINAL_HTML="$PWD/.superpowers/sdd/PLAN_P0/Le maillon v2.html" \
  .venv/bin/python -m pytest tests/contract/test_html_contract.py -v
```

La sonde WebSocket utilise uniquement la bibliothèque standard côté client : handshake et validation `Sec-WebSocket-Accept`, frames client masquées, longueurs 7/16/64 bits, fragmentation, ping/pong et close. Côté serveur, `websockets==17.4` est installé dans le `.venv` avec l’autorisation explicite de Flo. Pour la sonde live, les **codes de sortie `0/1`** signifient succès complet / tout écart consigné ; dans la preuve du 2026-12-25 elle a retourné **0** avec sept scénarios. Tout écart futur doit retourner **1**, jamais être masqué par un reset non journalisé. `verify.sh` retourne quant à lui le code non nul de pytest en échec et n’affiche jamais `PASS` dans ce cas.

### Vérification Task 20

La réévaluation indépendante du correctif rend **SPEC OK / QUALITY OK / Ready Yes** : les deux findings Important sont résolus et **1 KO historique** est conservé. Cycle OK close `2026-12-26T05:13:21Z`. Les gates contrôleur réels comprennent **69 tests ciblés**, puis `scripts/verify.sh` depuis la racine (**1352 passed, 8 skipped in 46.34s**, `PASS — suite P0 vérifiée`, code 0) et depuis `docs/` (**1352 passed, 8 skipped in 46.56s**, même PASS, code 0). Le Minor non bloquant `task-20-bash-block-whitespace-normalization` reste suivi dans Plane **LEMAILLON-41** avec **A valider** ; aucun correctif n’est exécuté sans validation de Flo. Aucun push ou merge n’a été effectué.
