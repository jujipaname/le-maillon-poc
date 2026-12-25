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

| Ordre du parcours live | `scenario` demandé | Nom canonique du résultat |
|---:|---|---|
| 1 | `first_payment` | `first_payment` |
| 2 | `load_test` | `load_test` |
| 3 | `load_ramp` | `load_test` (alias explicite backend, sans renommage de la requête) |
| 4 | `attack_corrupt_node` | `attack_corrupt_node` |
| 5 | `attack_sybil_flood` | `attack_sybil_flood` |
| 6 | `byzantine_attack` | `byzantine_attack` |
| 7 | `network_partition` | `network_partition` |

Le parcours live enchaîne ces appels **sans reset intermédiaire**. Toute incompatibilité d’état est consignée comme finding ; elle n’est jamais masquée par un reset ou une modification du HTML.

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

La sonde a été exécutée contre le vrai uvicorn `le_maillon.api.app:app`, dans la session tmux `le-maillon-task19-uvicorn`, après vérification du port 8000 libre et attente d’OpenAPI 200. **Le parcours s’est arrêté au handshake WebSocket initial ; il ne constitue pas une validation live réussie.**

| Étape du brief | Résultat réel |
|---|---|
| `GET /openapi.json` | **200**, corps OpenAPI avec `paths`, durée 0,002079 s |
| Preflight `Origin: null` | **200**, `access-control-allow-origin: null`, durée 0,001248 s |
| Preflight `Origin: http://localhost:3000` | **200**, origine renvoyée identique, durée 0,000945 s |
| Première connexion `ws://127.0.0.1:8000/ws/telemetry` | **Échec du handshake HTTP 404**, aucune frame snapshot reçue, durée 0,001099 s |
| `/config`, `/reset` initial, les trois `/tx` et les sept scénarios | **Non exécutés** : le brief impose le snapshot WS initial avant ces appels ; aucun statut ou ID n’est inventé |
| `/reset` final et contrôle de rejeu | **Non exécutés** : aucun run n’avait été créé par le parcours |
| Code de la sonde | **1**, `ok:false`, un échec `WebSocketError: handshake WebSocket refusé: b'HTTP/1.1 404 Not Found'` |

Le log uvicorn donne la cause explicite : `No supported WebSocket library detected`, avec `websockets` et `wsproto` absents de `.venv`. Conformément au brief, **aucun paquet n’a été installé** et aucune bibliothèque serveur de substitution n’a été ajoutée. Les tests unitaires du client stdlib passent, mais ils ne doivent pas être confondus avec une connexion au vrai serveur.

La tentative finale a eu lieu à `2026-12-25T20:45:06Z` avec la sonde SHA-256 `3a6b12f15be723494c4cd94502c148d9e32c1ae465778a4042c93ef9292ff909`. Le PID créé, **224191**, a reçu `SIGTERM`, s’est arrêté proprement et la session tmux a disparu. Le port 8000 est redevenu libre. Le log ne contient aucune traceback. Les preuves machine détaillées sont dans :

- `.superpowers/sdd/PLAN_P0/task-19-live-results.json` ;
- `.superpowers/sdd/PLAN_P0/task-19-server-results.json` ;
- `~/le-maillon-task19-uvicorn.log` ;
- `.superpowers/sdd/PLAN_P0/task-19-report.md` (ces fichiers `.superpowers/` sont ignorés par Git).

### Gates locaux associés

- Contrat statique + helper d’environnement + tests unitaires de la sonde : **14 passed**.
- `tests/test_p0_loops.py` : **47 passed**.
- Suite complète avec `LE_MAILLON_ORIGINAL_HTML` prescrit : **1313 passed, 8 skipped**. Les huit skips sont ceux de liboqs, absent ; `pqcrypto-ml-dsa-65` est bien réel, sélectionné par `auto` et testé (**19 passed, 8 skipped** dans `tests/crypto/test_mldsa.py`).
- La sonde live reste en échec comme ci-dessus : le gate « sonde live code 0 » n’est donc **pas satisfait**.

## Reproduction

Tests statiques, avec échec explicite si la variable est absente :

```bash
LE_MAILLON_ORIGINAL_HTML="$PWD/.superpowers/sdd/PLAN_P0/Le maillon v2.html" \
  .venv/bin/pytest tests/contract/test_html_contract.py -v
```

Sonde HTTP/WebSocket contre un uvicorn démarré sur un port libre, puis arrêt exact du seul PID créé :

```bash
.venv/bin/uvicorn le_maillon.api.app:app --host 0.0.0.0 --port 8000
# Dans un second terminal, après GET /openapi.json = 200 :
LE_MAILLON_BASE_URL=http://127.0.0.1:8000 \
  .venv/bin/python tests/contract/live_probe.py
```

Tests unitaires de la sonde et suite complète avec la même source originale :

```bash
.venv/bin/pytest tests/contract/test_live_probe.py -v
LE_MAILLON_ORIGINAL_HTML="$PWD/.superpowers/sdd/PLAN_P0/Le maillon v2.html" \
  .venv/bin/pytest -q
```

La sonde WebSocket utilise uniquement la bibliothèque standard : handshake et validation `Sec-WebSocket-Accept`, frames client masquées, longueurs 7/16/64 bits, fragmentation, ping/pong et close. Aucun package n’est installé. Dans l’environnement actuel, la commande live ci-dessus retourne 1 au handshake initial tant que le serveur uvicorn ne dispose pas de `websockets` ou `wsproto` ; il faut une autorisation explicite pour changer cet environnement avant de pouvoir exécuter les étapes métier.
