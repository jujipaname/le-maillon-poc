# Le Maillon P0 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Construire sur la V3 un PoC Python/FastAPI observable depuis `Le maillon.html`, avec ledger MDS exact, ML-DSA-65, BLAKE3, Reed–Solomon, consensus BFT simplifié, pruning, archive intégrale et sept scénarios compatibles.

**Architecture:** Un serveur FastAPI unique héberge des nœuds virtuels dans des modules métier indépendants du framework. Les nœuds actifs utilisent SQLite et une fenêtre glissante ; une archive binaire append-only conserve tous les blocs et votes. Le HTML existant reste le client de référence ; les valeurs réelles, estimées et de démo sont séparées.

**Tech Stack:** Python 3.11+, FastAPI/Pydantic v2, Uvicorn, WebSocket Starlette, SQLite stdlib, `blake3`, `liboqs-python` puis `pqcrypto` pour ML-DSA-65, fallback binaire simulé explicitement étiqueté, `reedsolo` sur GF(256), `psutil`, `pytest`/`pytest-asyncio`/`httpx`.

**Spec:** `docs/superpowers/specs/2026-12-23-le-maillon-p0-design.md`

## Global Constraints

- Exécution et tests sur V3/WSL2 uniquement ; aucun build ou test lourd sur le hub. Le preflight du 2026-12-23 a reçu deux timeouts SSH : la tâche 1 doit revérifier `ssh -i ~/.ssh/id_ed25519_hermes jujicarro@100.65.250.11 'echo OK'` et s’arrêter si la V3 reste injoignable.
- Écoute sur `0.0.0.0:8000`, CORS pour la page locale, WebSocket `/ws/telemetry`. Aucune modification réseau/firewall sans validation explicite. Pas d’authentification au P0 : réseau local de confiance uniquement, avertissement obligatoire dans le README.
- Montants autoritaires en entiers signés 64 bits, `1 MDS = 1 000 000` unités ; jamais de flottant dans le ledger.
- ML-DSA-65 : clé publique **1 952 octets**, clé secrète **4 032 octets**, signature **3 309 octets**, y compris dans le fallback et après sérialisation/stockage/relecture. Clés secrètes jamais archivées, journalisées ou commitées.
- BLAKE3 : 32 octets. En-tête de bloc binaire : **105 octets**. Seuil : `floor(2*N/3)+1` ; à 4 nœuds, 3 votes.
- Consensus P0 : proposition déterministe, tours `prepare` puis `commit`, verrou de vote, détection d’équivocation, rotation seulement après finalité, pas de view-change automatique.
- `node_count` réel : 4–50. `committee_size` demandé : 20–300 selon le HTML, borné au nombre de nœuds virtuels pour le comité effectif.
- Scénarios publics exacts : `first_payment`, `load_test`, `attack_corrupt_node`, `attack_sybil_flood`, `load_ramp`, `byzantine_attack`, `network_partition`.
- `economy` = ledger réel ; `economy_model` = port fidèle de `simulateEconomy()` du HTML ; mode démo JavaScript séparé.
- Carence sur la reconversion, pas sur les paiements locaux ; métadonnées de tranches conservées et FIFO.
- Pruning P0 par défaut : `checkpoint_interval=5`, `retention_blocks=20`. À la hauteur de checkpoint `H`, purger les transactions des blocs `<= H-20`, conserver les 20 blocs suivants, tous les en-têtes, l’état et les checkpoints.
- Reset sans suppression destructive : créer `var/runs/<nouveau-run-id>/`, basculer `var/current` atomiquement et conserver les anciens runs hors métriques. Tout nettoyage ancien nécessite une validation séparée.
- Licence **MIT**. Prototype **`V0.1.0`** dans `VERSION`, README et release ; version Python distincte dans `pyproject.toml`.
- Remotes exacts : `origin=https://github.com/jujipaname/le-maillon-poc.git` (public), `gitea=http://100.89.158.83:3000/floriancarro/le-maillon-poc.git` (miroir personnel privé). Les deux répondaient 404 le 2026-12-23 et seront créés à la tâche 1.
- Aucun secret dans les fichiers, logs, commits ou comptes-rendus. Toute installation de dépendance est présentée commande par commande à Flo avant exécution.
- Une seule session OpenCode dans `~/projets/le-maillon-poc`, jobs longs en tmux détaché. Pas de réécriture d’historique ; corrections par commits nouveaux.
- Branches par gate : `main` pour l’initialisation, puis `p0/g1-config` (tâche 2), `p0/g2-primitives` (3–9), `p0/g3-consensus` (10–12), `p0/g4-scenarios-api` (13–18), `p0/g5-release` (19–21). Après tests, revue et validation Flo, fusion dans `main` avec `git merge --no-ff`, puis double push ; jamais de force-push.
- Le P0 reste un prototype local V3. Un déploiement Docker permanent, une inscription sur la page d’accueil ou une exposition publique supplémentaire nécessitera une validation séparée.

## Review Focus

1. **Nombres JSON hostiles** — flottants binaires, `NaN`, booléens, plus de six décimales et dépassement int64 doivent être rejetés sans modifier l’état ; tests des tâches 3, 4 et 18.
2. **Capacité demandée supérieure aux ressources** — `node_count=4` avec `committee_size=70` doit produire un comité effectif de 4 et un quorum de 3, sans faire démarrer 70 nœuds ; tests des tâches 2, 10 et 11.
3. **Fallback crypto et fidélité disque** — les longueurs 1 952/4 032/3 309 doivent survivre au round-trip et les octets crypto doivent être distingués du surcoût JSON/Base64/SQLite ; tests des tâches 6, 9 et 12.
4. **Fautes byzantines et partitions** — double vote, double dépense ou absence de quorum ne doivent jamais produire deux finalités concurrentes ; tests des tâches 10, 15 et 16.
5. **Cycle de vie concurrent** — reset pendant un scénario, reconnexion WebSocket et origine `null` de `file://` ne doivent laisser ni tâche orpheline, ni événement dupliqué, ni erreur CORS ; tests des tâches 11, 17, 18 et 19.

---

## 1. Contrat extrait de l’artefact

### 1.1 Routes et corps exacts

| Route | Corps envoyé par le HTML | Réponse P0 |
|---|---|---|
| `POST /config` | `{economy:{...},network:{...},node_count}` | `200`, snapshot telemetry dans `telemetry`. |
| `POST /scenario/{name}` | `{scenario:name,config:{...}}` | `202`, `{scenario_id,name,status:"running",telemetry:{...}}`, puis événements WS. |
| `POST /reset` | `{node_count:4,config:{...}}` | `200`, nouveau snapshot après annulation des tâches. Le `node_count` racine est autoritaire et remplace celui de `config` en cas de divergence. |
| `POST /tx` | `{amount_eurc:12.5,from:"citizen-demo",to:"merchant-demo",memo:"..."}` | `201`, `{tx_id,status:"accepted",telemetry:{...}}`. |
| `GET /ws/telemetry` | Upgrade WebSocket | Snapshot immédiat, puis toutes les 1 s et à chaque événement. |

Champs `economy` : `monthly_injection_eurc`, `exit_fee_pct`, `monthly_reconversion_quota_pct`, `lock_duration_days`, `b2b_bonus_pct`, `local_density_pct`, `simulation_months`.

Champs `network` : `users`, `merchant_rpi`, `citizen_rpi`, `availability_pct`, `malicious_pct`, `sybil_bond_pct`, `committee_size`.

Erreurs : JSON FastAPI `{detail:...}` avec `400` pour un scénario invalide métier, `404` pour un nom inconnu, `409` pour un conflit d’état/quorum, `422` pour une validation de schéma.

### 1.2 Telemetry lue par le HTML

- `metrics` : `block_height`, `tps`, `block_latency_ms`, `pqc_signing_ms`, `cpu_pct`, `ram_mb`, `fraud_alerts`.
- `economy` : `multiplier`, `vault_eurc`, `burn_eurc`, `treasury_eurc`, plus les champs de configuration lus par `p0Apply`.
- `nodes[]` : `id`, `role`, `status`, `fragments_served`. Statuts canoniques serveur : `healthy`, `compromised`, `offline`.
- `event` : `{type,message}` ; types P0 : `BLOCK_FINALIZED`, `PAYMENT_ACCEPTED`, `PQC_VERIFIED`, `FRAUD_DETECTED`, `CHECKPOINT_FINALIZED`, `PRUNING_COMPLETED`, `PARTITION_STARTED`, `PARTITION_HEALED`, `SCENARIO_COMPLETED`, `SCENARIO_FAILED`, `CRYPTO_FALLBACK_ACTIVE`.
- Ajouts sans rupture : `economy_model`, `storage`, `consensus`, `crypto`, `scenario`.

### 1.3 Configuration par défaut verrouillée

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

Au démarrage normal, les `node_count` nœuds sont `healthy` : `availability_pct` et `malicious_pct` alimentent les estimations et les scénarios, pas une loterie qui empêcherait le premier paiement. Les fautes sont injectées explicitement par les scénarios.

## 2. Arborescence verrouillée

```text
le-maillon-poc/
├── VERSION                         # V0.1.0
├── LICENSE                         # MIT
├── README.md
├── .gitignore                      # .venv/, var/, caches, secrets, *.db
├── pyproject.toml
├── Le maillon.html                 # copie de travail sans beacon, tâche 19
├── docs/
│   ├── PLAN_P0.md
│   ├── API_P0.md
│   ├── P1_PORTING.md
│   └── superpowers/specs/2026-12-23-le-maillon-p0-design.md
├── scripts/
│   ├── dev.sh
│   ├── push-all.sh
│   └── verify.sh
├── src/le_maillon/
│   ├── __main__.py
│   ├── config.py
│   ├── api/{app.py,schemas.py,routes.py,websocket.py}
│   ├── domain/{money.py,models.py,serialization.py,ledger.py,economy.py}
│   ├── crypto/{base.py,mldsa.py,fallback.py,hashing.py,merkle.py,reed_solomon.py}
│   ├── storage/{active_node.py,archive.py,metrics.py,schema.sql}
│   ├── network/{committee.py,consensus.py,node.py,simulator.py,light_client.py}
│   ├── scenarios/{base.py,registry.py,first_payment.py,load_test.py,attacks.py,partition.py}
│   ├── telemetry/{models.py,collector.py,hub.py}
│   └── util/{clock.py,ids.py}
├── tests/
│   ├── conftest.py
│   ├── fixtures/economy_model.json
│   ├── contract/test_html_contract.py
│   ├── domain/{test_config.py,test_money.py,test_serialization.py,test_ledger.py,test_economy.py}
│   ├── crypto/{test_mldsa.py,test_fallback.py,test_hashing_merkle.py,test_reed_solomon.py}
│   ├── storage/{test_active_node.py,test_archive.py,test_pruning.py}
│   ├── network/{test_committee.py,test_consensus.py,test_simulator.py,test_light_client.py}
│   ├── scenarios/{test_first_payment.py,test_load_test.py,test_attacks.py,test_partition.py}
│   ├── api/{test_routes.py,test_websocket.py}
│   └── telemetry/{test_collector.py,test_hub.py}
└── var/                            # créé à l’exécution, jamais commité
    ├── current                     # run_id actif, remplacement atomique
    └── runs/<run-id>/
        ├── nodes/<node-id>/node.db
        └── archive/{blocks.bin,index.db}
```

## 3. Formats et interfaces transverses

### 3.1 Sérialisation canonique

- Version de format `0x01`. Entiers big-endian à largeur fixe ; montants de transaction `i64` strictement positifs, champs `fee_amount`/`net_amount` `i64` non négatifs avec dépassement contrôlé, nonces `u64` sérialisés sans conversion signée (tout index SQLite de nonce utilise du texte) ; timestamps Unix en secondes `u32` dans les en-têtes et millisecondes `i64` dans les transactions.
- Chaînes : longueur `u32` puis UTF-8 ; tableaux : nombre `u32` puis éléments ; octets : longueur `u32` sauf champs crypto de taille fixe. Aucun flottant, aucun JSON non trié dans les objets signés.
- `tx_id = BLAKE3 canonical_payload`. La signature porte le payload canonique contenant type, expéditeur, destinataire, montant, memo, timestamps, durée de carence, nonce et clé publique ; elle ne porte pas son propre `tx_id`.
- En-tête de **105 octets** : `version:u8=1`, `height:u32`, `timestamp:u32`, `previous_hash:32`, `state_root:32`, `transactions_root:32`.
- Merkle : feuille `BLAKE3(0x00 || canonical_leaf)`, nœud `BLAKE3(0x01 || left || right)`, feuille impaire promue sans duplication, racine vide `BLAKE3("le-maillon:empty:v1")`. Les feuilles d’état sont triées par `account_id`/clé de trésorerie avec séparateurs de domaine explicites.

### 3.2 Modèles métier

| Modèle | Champs autoritaires |
|---|---|
| `LockTranche` | `tranche_id`, `amount:int`, `minted_at_ms:int`, `unlock_at_ms:int`, `origin_tx_id` |
| `Account` | `account_id`, `role:citizen|merchant|association`, `tranches:tuple[LockTranche,...]` ; solde dérivé = somme des tranches |
| `Transaction` | `tx_id`, `type:mint|B2C|B2B|reconversion`, `sender`, `recipient`, `amount:int`, `memo`, `created_at_ms`, `lock_duration_ms`, `nonce:u64`, `public_key:bytes[1952]`, `signature:bytes[3309]`, `fee_amount:int`, `net_amount:int` |
| `BlockHeader` | `version:u8=1`, `height:u32`, `timestamp:u32`, `previous_hash:32`, `state_root:32`, `transactions_root:32` — 105 octets |
| `BlockProposal` | `header`, `transactions:tuple[Transaction,...]`, `treasury_entries:tuple[TreasuryEntry,...]`, `proof_manifest:ProofManifest|None` |
| `Block` | `proposal:BlockProposal`, `prepare_votes:tuple[Vote,...]`, `commit_votes:tuple[Vote,...]`, `checkpoint:Checkpoint|None` |
| `Vote` | `height:u32`, `round:prepare|commit|checkpoint`, `target_hash:32`, `voter_id`, `public_key:bytes[1952]`, `signature:bytes[3309]` |
| `Checkpoint` | `height`, `block_hash`, `state_root`, `votes:tuple[Vote,...]` |
| `Committee` | `height`, `member_ids:tuple[str,...]`, `proposer_id`, `quorum:int`, `seed:int` |
| `RoundState` | `height`, `round`, `target_hash`, `valid_votes:int`, `quorum:int`, `prepared:bool`, `finalized:bool`, `equivocators:tuple[str,...]` |
| `TreasuryEntry` | `entry_id`, `block_height`, `month_index`, `kind:exit_fee|b2b_bonus`, `amount:int` positif, `related_tx_id`, `created_at_ms` ; le signe comptable vient de `kind` |
| `LedgerEffect` | `state_root`, `spent_tranche_ids`, `treasury_entries`, `fee_amount`, `net_amount`, `burned_amount` |
| `LedgerState` | `accounts`, `treasury_entries`, `monthly_usage`, `nonces` ; sérialisation canonique pour le `state_root` |
| `LightProof` | `header`, `target_tx`, `tx_merkle_proof`, `state_merkle_proof` ; ni hash de bloc ni manifeste, pour éviter tout cercle |
| `ProofManifest` | `original_proof_hash`, `original_length`, `k`, `m`, `chunk_size`, `fragment_hashes`, `merkle_root` |
| `ProofFragment` | `proof_id` = `original_proof_hash`, `index`, `k`, `m`, `payload`, `fragment_hash` |
| `ProofBundle` | `manifest:ProofManifest`, `fragments:tuple[ProofFragment,...]` |
| `PruneResult` | `checkpoint_height`, `purged_through_height`, `removed_transactions`, `removed_votes`, `removed_bytes` |
| `TxAcceptance` | `tx_id`, `status:accepted|rejected`, `reason:str|None`, `block_height:int|None` |
| `ScenarioResult` | `scenario_id`, `requested_name`, `canonical_name`, `status:running|completed|failed`, `result:dict`, `error:str|None` |

`fee_amount` et `net_amount` sont nuls hors reconversion. Pour une reconversion ils sont recalculés et validés par le ledger, puis inclus dans le payload signé.

`block_hash = BLAKE3(canonical(BlockProposal))` : le manifeste est donc couvert par le consensus, tandis que les votes et le checkpoint sont stockés dans `Block` sans modifier ce hash. Pour un checkpoint, `target_hash = BLAKE3(canonical(height || block_hash || state_root))`, votes exclus. Les fragments sont associés au bloc par le manifeste stocké dans sa proposition et par `proof_id`, jamais par un hash de bloc auto-référent.

### 3.3 Interfaces que les tâches doivent conserver

```python
def decimal_to_base_units(value: str | int | float | Decimal, *, allow_zero: bool = False) -> int
def format_base_units(amount: int) -> str
def mul_bps(amount: int, bps: int) -> int  # floor(amount*bps/10_000), dépassement contrôlé

@dataclass(frozen=True)
class KeyPair:
    public_key: bytes
    secret_key: bytes

@dataclass(frozen=True)
class BackendInfo:
    name: str
    mode: Literal["real", "simulated"]
    public_key_bytes: int = 1952
    secret_key_bytes: int = 4032
    signature_bytes: int = 3309

class SignatureBackend(Protocol):
    info: BackendInfo
    def generate_keypair(self) -> KeyPair: ...
    def sign(self, keypair: KeyPair, message: bytes) -> bytes: ...
    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool: ...

class SimulatorConfig(BaseModel):
    economy: EconomyConfig
    network: NetworkConfig
    node_count: int = 4
    pruning: PruningConfig = Field(default_factory=lambda: PruningConfig(retention_blocks=20, checkpoint_interval=5))
    seed: int = 0
    crypto_backend: Literal["auto", "liboqs", "pqcrypto", "simulated"] = "auto"
    run_id: str = Field(default_factory=lambda: uuid4().hex)

class Ledger:
    def apply(self, tx: Transaction, *, block_height: int) -> LedgerEffect: ...
    def state_root(self) -> bytes: ...
    def balance(self, account_id: str) -> int: ...
    def snapshot(self) -> LedgerState: ...

class ConsensusEngine:
    def committee_for_height(self, height: int) -> Committee: ...
    def submit_prepare(self, vote: Vote) -> RoundState: ...
    def submit_commit(self, vote: Vote) -> RoundState: ...

class NetworkSimulator:
    async def reset(self, config: SimulatorConfig) -> None: ...
    async def configure(self, config: SimulatorConfig) -> None: ...
    async def submit_transaction(self, tx: Transaction) -> TxAcceptance: ...
    async def run_scenario(self, name: str, config: SimulatorConfig) -> ScenarioResult: ...
    def snapshot(self) -> TelemetrySnapshot: ...
    async def close(self) -> None: ...
```

### 3.4 Stockage et pruning

- SQLite actif : tables `meta`, `headers`, `transactions`, `votes`, `checkpoints`, `accounts`, `tranches`, `treasury_entries`, `prune_log`. Les objets canoniques sont stockés en BLOB ; les index ne font pas autorité.
- Archive : `blocks.bin` = trames `magic:"LMB1" (4) + length:u32 + canonical_block + BLAKE3(magic+length+canonical_block):32`, donc 40 octets de surcoût par trame. `index.db` stocke `height`, `offset`, `length`, `block_hash`. Append + `fsync` à chaque bloc finalisé.
- Métriques : taille réelle des fichiers par `stat`, octets crypto bruts calculés depuis les objets relus, surcoût conteneur = total fichier − somme des objets canoniques, sans estimation cachée.
- Archive jamais prunée. Resynchronisation : vérifier chaque trame et le chaînage des hashes depuis 0, rejouer les transactions, reconstruire état/fenêtre, comparer le `state_root` final.

## 4. Tâches d’implémentation

### Task 1: Preflight V3, dépôts, suivi et documents fondateurs

**Files:**
- Create: `VERSION`, `LICENSE`, `.gitignore`, `README.md`, `scripts/push-all.sh`, `docs/PLAN_P0.md`, `docs/superpowers/specs/2026-12-23-le-maillon-p0-design.md`
- External: GitHub, Gitea, Plane, `~/gitea-workspace/homelab-scripts/PROJETS.md`

**Interfaces:**
- Produces: dépôt `main` initial sur V3, deux remotes lisibles, suivi Plane et entrée PROJETS.md.

- [ ] **Step 1: Revérifier la V3 et les outils**

Run: `ssh -i ~/.ssh/id_ed25519_hermes jujicarro@100.65.250.11 'echo OK; python3 --version; git --version; git config user.name; git config user.email; command -v tmux; command -v node || true'`
Expected: `OK`, Python ≥3.11 et identité Git présente. Sinon STOP et demander à Flo ; ne pas coder sur le hub ni inventer d’identité de commit.

- [ ] **Step 2: Vérifier l’absence de collision**

Run: test de `~/projets/le-maillon-poc`, `git ls-remote` des deux URLs et relecture des 404 API.
Expected: répertoire absent ou vide et dépôts absents. Si un dépôt existe, STOP pour inspection, ne pas écraser.

- [ ] **Step 3: Créer le suivi projet**

Charger `plane-projets` à l’exécution, créer le projet Plane `Le Maillon`, les work items correspondant aux tâches/gates, puis ajouter l’entrée dans `PROJETS.md`. Ne pas écrire dans Vikunja.
Expected: URLs/IDs relus et statut « Plan à valider » avant exécution.

- [ ] **Step 4: Créer les deux dépôts vides**

Utiliser `gh repo create jujipaname/le-maillon-poc --public` si `gh` est présent sur V3, sinon `POST https://api.github.com/user/repos` avec `{"name":"le-maillon-poc","private":false,"auto_init":false}` et l’identifiant existant sans l’afficher. Pour Gitea, `POST http://100.89.158.83:3000/api/v1/user/repos` avec `{"name":"le-maillon-poc","private":true,"auto_init":false}`. Pas d’auto-init. Toute création est exécutée après validation du présent plan.
Expected: relecture API confirmant `jujipaname/le-maillon-poc` public et `floriancarro/le-maillon-poc` privé.

- [ ] **Step 5: Initialiser et publier les documents**

Sur V3 : `git init -b main`, puis `git remote add origin https://github.com/jujipaname/le-maillon-poc.git` et `git remote add gitea http://100.89.158.83:3000/floriancarro/le-maillon-poc.git`. Copier design/plan, ajouter MIT, `VERSION` contenant `V0.1.0`, `.gitignore`, README minimal et `scripts/push-all.sh` avec shebang `#!/usr/bin/env bash`, `set -euo pipefail` puis la ligne exacte `git push origin main && git push gitea main`. Commit `docs: initialize Le Maillon P0 plan`, pousser sur les deux remotes.
Expected: `git ls-remote origin main` et `git ls-remote gitea main` retournent le même SHA que `git rev-parse HEAD`.

### Task 2: Projet Python et configuration validée

**Files:**
- Create: `pyproject.toml`, `src/le_maillon/config.py`, `tests/domain/test_config.py`
- Modify: `README.md`

**Interfaces:**
- Produces: `EconomyConfig`, `NetworkConfig`, `PruningConfig`, `SimulatorConfig`.

- [ ] **Step 1: Créer `pyproject.toml` et écrire les tests de configuration**

Assertions : valeurs du JSON par défaut identiques ; `node_count` accepte 4/50 et refuse 3/51 ; `committee_size=70` reste la valeur demandée ; plages HTML pour tous les curseurs ; `retention_blocks=20`, `checkpoint_interval=5` ; rejet des booléens et valeurs hors plage.

- [ ] **Step 2: Préparer l’environnement après approbation**

Présenter à Flo : `python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'`. Exécuter seulement après son OK commande par commande.
Expected: environnement créé sur V3, aucune installation sur le hub.

- [ ] **Step 3: Run RED**

Run: `.venv/bin/pytest tests/domain/test_config.py -v`
Expected: FAIL module absent.

- [ ] **Step 4: Implémenter la configuration**

Créer les modèles Pydantic v2 et validateurs dans `src/le_maillon/config.py`.

- [ ] **Step 5: Run GREEN**

Run: `.venv/bin/pytest tests/domain/test_config.py -v`
Expected: PASS.

- [ ] **Step 6: Commit**

`git add pyproject.toml src/le_maillon/config.py tests/domain/test_config.py && git commit -m "feat: add validated P0 configuration"`

### Task 3: Montants exacts, horloge et sérialisation canonique

**Files:**
- Create: `src/le_maillon/domain/money.py`, `serialization.py`, `src/le_maillon/util/clock.py`, `tests/domain/test_money.py`, `test_serialization.py`

**Interfaces:**
- Consumes: configurations de la tâche 2.
- Produces: `decimal_to_base_units`, `format_base_units`, `mul_bps`, `CanonicalSerializable`, `Clock`, `SimulatedClock`.

- [ ] **Step 1: Écrire les tests vecteurs**

Assertions : `12.50 → 12_500_000`, `0.000001 → 1`, `20000 → 20_000_000_000` ; refus de `0.0000001`, `NaN`, `Infinity`, `true`, négatif et dépassement int64 ; `mul_bps(12_500_000,300)=375_000` ; format inverse exact ; deux sérialisations du même objet identiques et toute modification change les octets.

- [ ] **Step 2: Run RED**

Run: `.venv/bin/pytest tests/domain/test_money.py tests/domain/test_serialization.py -v`
Expected: FAIL fonctions absentes.

- [ ] **Step 3: Implémenter les signatures de la section 3**

Utiliser `Decimal(str(value))` à la frontière JSON, contrôle d’exposant et de plage avant conversion ; horloge monotone séparée de l’horloge métier simulée.

- [ ] **Step 4: Run GREEN**

Run: `.venv/bin/pytest tests/domain/test_money.py tests/domain/test_serialization.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

`git add src/le_maillon/domain/money.py src/le_maillon/domain/serialization.py src/le_maillon/util/clock.py tests/domain/test_money.py tests/domain/test_serialization.py && git commit -m "feat: add exact money and canonical serialization"`

### Task 4: Ledger, carence, FIFO et double dépense

**Files:**
- Create: `src/le_maillon/domain/models.py`, `ledger.py`, `tests/domain/test_ledger.py`

**Interfaces:**
- Consumes: montants et sérialisation des tâches 2–3 uniquement. `Ledger.apply` reçoit une transaction dont la signature a déjà été vérifiée par `NetworkSimulator` (tâche 11, avec le backend de la tâche 6) ; les tests unitaires utilisent des fixtures à longueurs fixes sans dépendance crypto.
- Produces: modèles de la section 3.2, `Ledger`, `LedgerEffect`, `LedgerState`.

- [ ] **Step 1: Écrire les tests métier**

Cas : mint avec tranche et solde dérivé ; paiement local avant déblocage accepté avec métadonnées inchangées ; reconversion avant déblocage refusée puis acceptée après avance du `SimulatedClock` ; FIFO par `unlock_at_ms/minted_at_ms/tranche_id` ; nonce réutilisé refusé ; solde insuffisant refusé ; reconversion de 12,5 MDS à 3 % produit `fee_amount=375_000`, `net_amount=12_125_000` ; aucun état modifié après erreur.

- [ ] **Step 2: Run RED**

Run: `.venv/bin/pytest tests/domain/test_ledger.py -v`
Expected: FAIL `Ledger` absent.

- [ ] **Step 3: Implémenter `Ledger.apply` atomiquement**

Valider type/rôles/nonce/montant (la signature est déjà vérifiée par l’appelant), sélectionner les tranches, calculer les effets, puis seulement mettre à jour comptes/trésorerie/index mensuels. Conserver les reçus de reconversion pour l’archive.

- [ ] **Step 4: Run GREEN**

Run: `.venv/bin/pytest tests/domain/test_ledger.py -v`
Expected: PASS et conservation `mint = soldes + burn` sur chaque scénario.

- [ ] **Step 5: Commit**

`git add src/le_maillon/domain/models.py src/le_maillon/domain/ledger.py tests/domain/test_ledger.py && git commit -m "feat: implement MDS ledger and lock tranches"`

### Task 5: Économie réelle et modèle agrégé du HTML

**Files:**
- Create: `src/le_maillon/domain/economy.py`, `tests/domain/test_economy.py`, `tests/fixtures/economy_model.json`

**Interfaces:**
- Consumes: `LedgerState` de la tâche 4 et configurations de la tâche 2.
- Produces: `actual_economy_snapshot(state,config) -> EconomyTelemetry`, `simulate_html_model(config) -> EconomyModelResult`.

- [ ] **Step 1: Capturer les vecteurs de l’artefact**

Exécuter une copie temporaire du HTML sans beacon, avec script économique strictement identique à l’original, et relever les sorties de `simulateEconomy()` pour la configuration par défaut et les quatre scénarios de l’onglet 1. Les figer dans `tests/fixtures/economy_model.json` avec configuration et valeurs attendues ; ne jamais générer les attentes depuis le backend ni contacter Cloudflare.

- [ ] **Step 2: Écrire les tests**

Vérifier les formules `propensity`, `exitIntent`, six passages, vieillissement 30 jours, quota, `feeIncome`, plafond de prime et multiplicateur du design. Vérifier séparément que `economy` utilise les volumes B2C/B2B/mint réels et que `economy_model` reste une estimation.

- [ ] **Step 3: Run RED**

Run: `.venv/bin/pytest tests/domain/test_economy.py -v`
Expected: FAIL fonctions absentes.

- [ ] **Step 4: Implémenter les deux modèles**

Créer `actual_economy_snapshot` et `simulate_html_model` sans partager d’état mutable entre elles.

- [ ] **Step 5: Run GREEN**

Run: `.venv/bin/pytest tests/domain/test_economy.py -v`
Expected: vecteurs HTML identiques à la précision affichée et conservation du ledger réelle.

- [ ] **Step 6: Commit**

`git add src/le_maillon/domain/economy.py tests/domain/test_economy.py tests/fixtures/economy_model.json && git commit -m "feat: separate live economy from HTML model"`

### Task 6: ML-DSA-65 réel et fallback aux tailles exactes

**Files:**
- Create: `src/le_maillon/crypto/{base.py,mldsa.py,fallback.py}`, `tests/crypto/{test_mldsa.py,test_fallback.py}`

**Interfaces:**
- Produces: `KeyPair`, `BackendInfo`, `SignatureBackend`, `create_backend(mode="auto")`, constantes 1 952/4 032/3 309.

- [ ] **Step 1: Écrire les tests communs aux backends**

Pour chaque backend disponible : `len(public_key)==1952`, `len(secret_key)==4032`, `len(signature)==3309` et champs `BackendInfo` identiques à ces longueurs mesurées ; verify valide ; message/clé/signature altérés refusés ; longueurs identiques après `to_canonical_bytes`/`from_canonical_bytes`. Pour le fallback, une graine fixe reproduit clés et signature, et un message différent change la signature. Exiger ces assertions sans les marquer comme preuve de sécurité réelle.

- [ ] **Step 2: Run RED**

Run: `.venv/bin/pytest tests/crypto/test_mldsa.py tests/crypto/test_fallback.py -v`
Expected: FAIL modules absents.

- [ ] **Step 3: Valider les dépendances natives**

Présenter séparément à Flo toute commande d’installation `liboqs-python` ou `pqcrypto` ; ne pas compiler sans son OK.

- [ ] **Step 4: Implémenter les adaptateurs**

Ordre `auto` : `liboqs-python`, puis `pqcrypto`, puis fallback. `BackendInfo.mode` vaut `real` ou `simulated`. Les adaptateurs appellent `sign(keypair,message)` ; le backend réel utilise `keypair.secret_key`, le fallback utilise les deux clés. Fallback déterministe documenté : `secret = XOF_BLAKE3("le-maillon:sim-secret:v1" || random_32, 4032)`, `public = XOF_BLAKE3("le-maillon:sim-public:v1" || secret, 1952)`, `digest = BLAKE3("le-maillon:sim-sig:v1" || public || message)` (32 octets), `padding = XOF_BLAKE3("le-maillon:sim-pad:v1" || public || message || digest, 3277)`, `signature = digest || padding` (3 309 octets). Verify recalcule avec la clé publique et compare à temps constant. Avertissement explicite : ce fallback est forgeable et ne fournit aucune sécurité post-quantique.

- [ ] **Step 5: Run GREEN**

Run: `.venv/bin/pytest tests/crypto/test_mldsa.py tests/crypto/test_fallback.py -v`
Expected: tests fallback PASS ; tests réels PASS si backend installé, sinon SKIPPED avec raison visible et gate Flo pour accepter un P0 simulé.

- [ ] **Step 6: Commit**

`git add src/le_maillon/crypto/base.py src/le_maillon/crypto/mldsa.py src/le_maillon/crypto/fallback.py tests/crypto/test_mldsa.py tests/crypto/test_fallback.py && git commit -m "feat: add ML-DSA-65 backends with exact sizes"`

### Task 7: BLAKE3, identifiants et arbres de Merkle

**Files:**
- Create: `src/le_maillon/crypto/{hashing.py,merkle.py}`, `src/le_maillon/util/ids.py`, `tests/crypto/test_hashing_merkle.py`

**Interfaces:**
- Produces: `blake3_digest(data)->bytes[32]`, `merkle_root(leaves)->bytes[32]`, `merkle_proof(leaves,index)`, `verify_merkle_proof`.

- [ ] **Step 1: Écrire les tests**

Utiliser les vecteurs officiels BLAKE3 vide/`abc`, vérifier 32 octets, feuilles et séparateurs de domaine de la section 3.1, feuille impaire promue, preuve valide et preuve altérée refusée, ordre des feuilles d’état déterministe.

- [ ] **Step 2: Run RED**

Run: `.venv/bin/pytest tests/crypto/test_hashing_merkle.py -v`
Expected: FAIL modules absents.

- [ ] **Step 3: Implémenter le hachage et Merkle**

Créer les fonctions de la section Interfaces dans `hashing.py`, `merkle.py` et `ids.py`.

- [ ] **Step 4: Run GREEN**

Run: `.venv/bin/pytest tests/crypto/test_hashing_merkle.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

`git add src/le_maillon/crypto/hashing.py src/le_maillon/crypto/merkle.py src/le_maillon/util/ids.py tests/crypto/test_hashing_merkle.py && git commit -m "feat: add BLAKE3 hashing and Merkle proofs"`

### Task 8: Reed–Solomon, manifestes et client léger

**Files:**
- Create: `src/le_maillon/crypto/reed_solomon.py`, `src/le_maillon/network/light_client.py`, `tests/crypto/test_reed_solomon.py`, `tests/network/test_light_client.py`

**Interfaces:**
- Produces: `encode_proof(proof:bytes,k:int,m:int)->ProofBundle`, `decode_proof(fragments,manifest)->bytes`, `LightClient.verify(block,manifest,fragments)`.

- [ ] **Step 1: Écrire les tests**

À 4 nœuds : `k=3,m=4` ; toute combinaison de 3 fragments reconstruit le proof ; `original_length` supprime le padding ; un octet altéré est détecté par `fragment_hash`/manifeste avant reconstruction et produit `FRAUD_DETECTED` ; deux fragments invalides laissent moins de `k` fragments et font échouer la vérification ; aucun état de paiement n’est accepté sur preuve invalide. Vérifier aussi que le client léger ne persiste ni chaîne ni archive et que `block_hash = BLAKE3(canonical(BlockProposal))` se recalcule sans cercle avec le manifeste ou les fragments.

- [ ] **Step 2: Run RED**

Run: `.venv/bin/pytest tests/crypto/test_reed_solomon.py tests/network/test_light_client.py -v`
Expected: FAIL modules absents.

- [ ] **Step 3: Implémenter l’encodage systématique GF(256)**

Découper en `k` chunks de `chunk_size=ceil(original_length/k)`, padding final documenté. Pour chaque colonne d’octets, encoder les `k` octets avec `RSCodec(nsym=m-k)` en `m` octets ; fragment `i` = octet `i` de chaque codeword. Décoder avec positions manquantes déclarées comme erasures. Le manifeste et son Merkle root sont inclus dans le bloc finalisé, ce qui évite tout cercle de hash.

- [ ] **Step 4: Run GREEN**

Run: `.venv/bin/pytest tests/crypto/test_reed_solomon.py tests/network/test_light_client.py -v`
Expected: PASS sur toutes les combinaisons à 4 nœuds et vecteurs 5/7 nœuds.

- [ ] **Step 5: Commit**

`git add src/le_maillon/crypto/reed_solomon.py src/le_maillon/network/light_client.py tests/crypto/test_reed_solomon.py tests/network/test_light_client.py && git commit -m "feat: add Reed-Solomon light proofs"`

### Task 9: Stockage actif, archive binaire et mesures disque

**Files:**
- Create: `src/le_maillon/storage/{schema.sql,active_node.py,archive.py,metrics.py}`, tests du dossier `tests/storage/`

**Interfaces:**
- Produces: `ActiveNodeStorage`, `ArchiveStorage.append_block/read_block/iter_blocks`, `StorageMetrics.collect()`.

- [ ] **Step 1: Écrire les tests**

Vérifier schéma SQLite, BLOB canoniques identiques après relecture, en-tête de 105 octets, clés/signatures de 1 952/3 309 octets intactes, trame archive de 40 octets de surcoût, hash de trame altéré refusé, index offset/length exact et `stat` cohérent avec les compteurs. Un `Block` complet doit retrouver à l’identique proposition, manifeste, votes `prepare`/`commit`, checkpoint et toutes leurs signatures.

- [ ] **Step 2: Run RED**

Run: `.venv/bin/pytest tests/storage/test_active_node.py tests/storage/test_archive.py -v`
Expected: FAIL modules absents.

- [ ] **Step 3: Implémenter le stockage de la section 3.4**

Utiliser des transactions SQLite atomiques et l’append archive `fsync`. Ne stocker aucune clé secrète. Calculer `crypto_raw_bytes`, `canonical_bytes`, `container_overhead_bytes` et `disk_bytes` séparément.

- [ ] **Step 4: Run GREEN**

Run: `.venv/bin/pytest tests/storage/test_active_node.py tests/storage/test_archive.py -v`
Expected: PASS avec fallback et avec backend réel si disponible, compteurs crypto identiques.

- [ ] **Step 5: Commit**

`git add src/le_maillon/storage tests/storage/test_active_node.py tests/storage/test_archive.py && git commit -m "feat: add active storage and append-only archive"`

### Task 10: Comité rotatif et consensus à deux tours

**Files:**
- Create: `src/le_maillon/network/{committee.py,consensus.py}`, `tests/network/{test_committee.py,test_consensus.py}`

**Interfaces:**
- Consumes: votes/signatures des tâches 6–7 et stockage de la tâche 9.
- Produces: `Committee`, `RoundState`, `ConsensusEngine`, `required_quorum(n)`.

- [ ] **Step 1: Écrire les tests**

Assertions : quorum 4→3, 5→4, 6→5, 7→5, 50→34 ; `node_count=4,committee_size=70` donne effectif 4 ; proposeur déterministe ; 3 prepares puis 3 commits finalisent à 4 ; 2 votes ne finalisent pas ; double vote signé détecté ; rotation seulement à la hauteur suivante ; deux hashes concurrents jamais finalisés.

- [ ] **Step 2: Run RED**

Run: `.venv/bin/pytest tests/network/test_committee.py tests/network/test_consensus.py -v`
Expected: FAIL modules absents.

- [ ] **Step 3: Implémenter la machine à états**

Verrouiller un vote honnête par `(height,round,voter)`, vérifier signature, appartenance au comité figé et `target_hash` (hash de `BlockProposal` pour `prepare`/`commit`, hash de checkpoint pour `checkpoint`), compter les hashes distincts, émettre `FRAUD_DETECTED` sur équivocation et exclure le nœud du comité suivant. Ne jamais finaliser sur un simple compteur sans validation des votes.

- [ ] **Step 4: Run GREEN**

Run: `.venv/bin/pytest tests/network/test_committee.py tests/network/test_consensus.py -v`
Expected: PASS, y compris partition simulée sans quorum.

- [ ] **Step 5: Commit**

`git add src/le_maillon/network/committee.py src/le_maillon/network/consensus.py tests/network/test_committee.py tests/network/test_consensus.py && git commit -m "feat: implement two-round rotating BFT consensus"`

### Task 11: Simulateur de nœuds et cycle de vie

**Files:**
- Create: `src/le_maillon/network/{node.py,simulator.py}`, `tests/network/test_simulator.py`

**Interfaces:**
- Consumes: toutes les interfaces précédentes.
- Produces: `VirtualNode`, `NetworkSimulator`, `TxAcceptance`, `ScenarioResult`.

- [ ] **Step 1: Écrire les tests**

Vérifier 4 nœuds `healthy` avec la config par défaut et une instanciation bornée à 50 nœuds, rôles assignés de façon déterministe (`merchant_rpi`, puis `citizen_rpi`, reliquat merchant), comité demandé 70/effectif 4, soumission valide/invalide avec signature vérifiée avant ledger, reset pendant un scénario qui annule la tâche, aucune tâche orpheline, ancien run préservé et exclu des métriques après bascule de `var/current`.

- [ ] **Step 2: Run RED**

Run: `.venv/bin/pytest tests/network/test_simulator.py -v`
Expected: FAIL modules absents.

- [ ] **Step 3: Implémenter le simulateur**

Un `asyncio.Lock` par transition d’état, vérification de la signature et des longueurs crypto avant tout `Ledger.apply`, keypairs secrètes en mémoire uniquement, comptes genèse `association-demo` (association), `citizen-demo` (citizen), `merchant-demo` et `supplier-demo` (merchants), identifiants de nœuds `rpi-01` à `rpi-50`, registre des tâches de scénarios, annulation + `await` sur reset/close. Chaque reset crée `var/runs/<run_id>/` et bascule `var/current` atomiquement sans supprimer les anciens runs. Les pourcentages réseau ne tirent pas de fautes aléatoires au démarrage.

- [ ] **Step 4: Run GREEN**

Run: `.venv/bin/pytest tests/network/test_simulator.py -v`
Expected: PASS et `asyncio.all_tasks()` sans tâche du run après reset.

- [ ] **Step 5: Commit**

`git add src/le_maillon/network/node.py src/le_maillon/network/simulator.py tests/network/test_simulator.py && git commit -m "feat: add virtual network lifecycle"`

### Task 12: Checkpoints, State Pruning et resynchronisation

**Files:**
- Create: `tests/storage/test_pruning.py`
- Modify: `src/le_maillon/storage/{active_node.py,archive.py,metrics.py}`, `src/le_maillon/network/consensus.py`

**Interfaces:**
- Consumes: `Checkpoint`, stockage et consensus.
- Produces: `prune_through_checkpoint(height)->PruneResult`, `resync_from_archive(node_id)`.

- [ ] **Step 1: Écrire le test de fenêtre exacte**

Avec 30 blocs de 2 transactions, checkpoint tous les 5 blocs et rétention 20 : à la fin, dernier checkpoint 30, 6 checkpoints, archive 60 transactions, purge des hauteurs `<=10` soit 20 transactions, fenêtre active hauteurs 11–30 soit 40 transactions, tous les en-têtes 0–30 et tous les votes de checkpoint conservés. Vérifier `removed_bytes>0`, `disk_bytes_after <= disk_bytes_before` après `VACUUM` et des mesures fichier réelles.

- [ ] **Step 2: Run RED**

Run: `.venv/bin/pytest tests/storage/test_pruning.py -v`
Expected: FAIL fonction de pruning absente.

- [ ] **Step 3: Implémenter checkpoint puis purge**

Exiger un quorum `checkpoint` strictement >2/3 avant toute suppression. Supprimer seulement transactions et votes `prepare`/`commit` hors fenêtre ; jamais headers, comptes, tranches, treasury, checkpoints ni votes de checkpoint. Journaliser `PruneResult`, mesurer le fichier avant/après et exécuter `VACUUM` hors transaction après la purge pour que `disk_bytes` reflète réellement l’espace récupéré, sans présumer qu’un `DELETE` suffit. Émettre `PRUNING_COMPLETED`.

- [ ] **Step 4: Run GREEN**

Run: `.venv/bin/pytest tests/storage/test_pruning.py -v`
Expected: PASS ; dans un répertoire temporaire de test, créer un nœud actif vide, le resynchroniser depuis l’archive et comparer hashes, état et fenêtre. Vérifier que les compteurs crypto réel/fallback restent identiques.

- [ ] **Step 5: Commit**

`git add src/le_maillon/storage src/le_maillon/network/consensus.py tests/storage/test_pruning.py && git commit -m "feat: add checkpoints pruning and archive resync"`

### Task 13: Scénario `first_payment`

**Files:**
- Create: `src/le_maillon/scenarios/{base.py,first_payment.py,registry.py}`, `tests/scenarios/test_first_payment.py`

**Interfaces:**
- Produces: `Scenario` protocol, helpers `ensure_demo_funds()` et `finalize_proposal()` réutilisés par les scénarios, enregistrement du nom exact `first_payment`.

- [ ] **Step 1: Écrire le test de bout en bout**

Avec 4 nœuds : mint 100 MDS (`100_000_000` unités), B2C 12,5 (`12_500_000`), B2B 5 (`5_000_000`), trois blocs finalisés ; proof du B2B encodé `k=3,m=4`, reconstructible par le client léger ; événements `PAYMENT_ACCEPTED`, `BLOCK_FINALIZED`, `PQC_VERIFIED` ; archive contient les trois transactions et signatures.

- [ ] **Step 2: Run RED**

Run: `.venv/bin/pytest tests/scenarios/test_first_payment.py -v`
Expected: FAIL scénario absent.

- [ ] **Step 3: Implémenter le scénario**

Exécuter `association-demo → citizen-demo` pour le mint, puis `citizen-demo → merchant-demo` en B2C et `merchant-demo → supplier-demo` en B2B, avec validation à chaque hauteur. Produire le `LightProof` (en-tête, transaction, preuves Merkle tx/état), le manifeste et les fragments sans hash circulaire. `ensure_demo_funds()` permet aux autres scénarios de créer leurs prérequis s’ils sont lancés sur un reset frais.

- [ ] **Step 4: Run GREEN**

Run: `.venv/bin/pytest tests/scenarios/test_first_payment.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

`git add src/le_maillon/scenarios/base.py src/le_maillon/scenarios/first_payment.py src/le_maillon/scenarios/registry.py tests/scenarios/test_first_payment.py && git commit -m "feat: add first MDS payment scenario"`

### Task 14: Scénarios `load_test` et alias `load_ramp`

**Files:**
- Create: `src/le_maillon/scenarios/load_test.py`, `tests/scenarios/test_load_test.py`
- Modify: `src/le_maillon/scenarios/registry.py`

**Interfaces:**
- Produces: paramètres bornés `block_count=30`, `tx_per_block=2`, alias `load_ramp → load_test`.

- [ ] **Step 1: Écrire les tests**

Reprendre les comptes exacts de la tâche 12 : hauteur 30, 60 transactions archive, 40 actives, 20 purgées, 6 checkpoints. Vérifier TPS/latence mesurés >0 avec horloge monotone, aucun seuil de performance inventé, CPU/RAM étiquetés hôte WSL2, alias avec `requested_name=load_ramp` et `canonical_name=load_test`.

- [ ] **Step 2: Run RED**

Run: `.venv/bin/pytest tests/scenarios/test_load_test.py -v`
Expected: FAIL scénario absent.

- [ ] **Step 3: Implémenter le scénario et son alias**

Appeler `ensure_demo_funds()` si nécessaire, générer les blocs par rafales bornées, laisser le consensus et le pruning réels s’exécuter, publier la progression WS et enregistrer `load_ramp → load_test`.

- [ ] **Step 4: Run GREEN**

Run: `.venv/bin/pytest tests/scenarios/test_load_test.py -v`
Expected: PASS avec fallback ; exécuter aussi avec backend réel si installé.

- [ ] **Step 5: Commit**

`git add src/le_maillon/scenarios/load_test.py src/le_maillon/scenarios/registry.py tests/scenarios/test_load_test.py && git commit -m "feat: add load ramp and pruning stress scenario"`

### Task 15: Scénarios byzantins et fraude

**Files:**
- Create: `src/le_maillon/scenarios/attacks.py`, `tests/scenarios/test_attacks.py`
- Modify: `src/le_maillon/scenarios/registry.py`

**Interfaces:**
- Produces: `attack_corrupt_node`, `attack_sybil_flood`, `byzantine_attack`.

- [ ] **Step 1: Écrire les tests d’attaque**

Corruption : un fragment altéré incrémente `fraud_alerts`, passe le nœud `compromised`, est exclu de la reconstruction et les 3 fragments restants suffisent ; deux fragments invalides font échouer la preuve. Sybil : 20 transactions spam invalides rejetées sans hauteur supplémentaire, double dépense à nonce identique refusée, doubles votes `prepare` détectés, deux hashes jamais finalisés ; avec 2 nœuds compromis sur 4, quorum perdu et hauteur inchangée. Composite : au moins deux alertes et archive intègre.

- [ ] **Step 2: Run RED**

Run: `.venv/bin/pytest tests/scenarios/test_attacks.py -v`
Expected: FAIL scénarios absents.

- [ ] **Step 3: Implémenter les scénarios d’attaque**

Appeler `ensure_demo_funds()` et créer une preuve de référence si le scénario est lancé sur un reset frais. Injecter les fautes uniquement dans le réseau de test, journaliser les preuves de fraude et ne jamais accepter l’état invalide.

- [ ] **Step 4: Run GREEN**

Run: `.venv/bin/pytest tests/scenarios/test_attacks.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

`git add src/le_maillon/scenarios/attacks.py src/le_maillon/scenarios/registry.py tests/scenarios/test_attacks.py && git commit -m "feat: add byzantine detection scenarios"`

### Task 16: Scénario `network_partition`

**Files:**
- Create: `src/le_maillon/scenarios/partition.py`, `tests/scenarios/test_partition.py`
- Modify: `src/le_maillon/scenarios/registry.py`

**Interfaces:**
- Produces: partition 2+2, guérison et reprise à la même hauteur.

- [ ] **Step 1: Écrire le test**

Avec 4 nœuds et quorum 3, isoler deux groupes de 2 pendant trois tentatives : aucune finalité et hauteur inchangée. Rétablir les liens, resoumettre le même bloc/hash avec le même comité : finalité avec au moins 3 votes, puis rotation à la hauteur suivante. Archive sans trou ni doublon.

- [ ] **Step 2: Run RED**

Run: `.venv/bin/pytest tests/scenarios/test_partition.py -v`
Expected: FAIL scénario absent.

- [ ] **Step 3: Implémenter la partition et la reprise**

Émettre `PARTITION_STARTED` puis `PARTITION_HEALED`, ne pas changer de comité pendant la coupure et ne pas inventer de view-change.

- [ ] **Step 4: Run GREEN**

Run: `.venv/bin/pytest tests/scenarios/test_partition.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

`git add src/le_maillon/scenarios/partition.py src/le_maillon/scenarios/registry.py tests/scenarios/test_partition.py && git commit -m "feat: add network partition recovery scenario"`

### Task 17: Telemetry et WebSocket hub

**Files:**
- Create: `src/le_maillon/telemetry/{models.py,collector.py,hub.py}`, `tests/telemetry/{test_collector.py,test_hub.py}`

**Interfaces:**
- Produces: `TelemetrySnapshot`, `TelemetryCollector`, `TelemetryHub`.

- [ ] **Step 1: Écrire les tests**

Vérifier tous les champs de la section 1.2, TPS sur fenêtre monotone de 60 s, latences mesurées, CPU/RAM `psutil` étiquetés WSL2, tailles disque réelles du run courant, mode crypto et tailles 1 952/4 032/3 309, comité demandé/effectif, `economy` et `economy_model` distincts, rejet des événements d’un ancien `run_id`. Côté hub : snapshot immédiat, diffusion périodique 1 s, un seul envoi par `event_id`, client lent non bloquant et reconnexion sans doublon.

- [ ] **Step 2: Run RED**

Run: `.venv/bin/pytest tests/telemetry/test_collector.py tests/telemetry/test_hub.py -v`
Expected: FAIL modules absents.

- [ ] **Step 3: Implémenter collecteur et hub**

Snapshot immédiat à la connexion, diffusion toutes les 1 s et sur événement, un seul envoi par `event_id`, pas d’historique rejoué à la reconnexion. Calculer `tps = transactions finalisées / secondes écoulées` sur 60 s monotones, `block_latency_ms` de la proposition au commit et `pqc_signing_ms` sur les 100 dernières signatures (ou moins au démarrage). Exposer `storage.active_bytes` comme somme des nœuds actifs, `active_node_bytes` par nœud et `archive_bytes` séparé. Lire uniquement le run pointé par `var/current` et ignorer tout événement dont le `run_id` est devenu obsolète après reset. Gérer les clients lents sans bloquer le consensus.

- [ ] **Step 4: Run GREEN**

Run: `.venv/bin/pytest tests/telemetry/test_collector.py tests/telemetry/test_hub.py -v`
Expected: PASS, déconnexion/reconnexion sans duplication.

- [ ] **Step 5: Commit**

`git add src/le_maillon/telemetry tests/telemetry/test_collector.py tests/telemetry/test_hub.py && git commit -m "feat: add live telemetry and websocket hub"`

### Task 18: API FastAPI, CORS et routes

**Files:**
- Create: `src/le_maillon/api/{app.py,schemas.py,routes.py,websocket.py}`, `src/le_maillon/__main__.py`, `tests/api/{test_routes.py,test_websocket.py}`

**Interfaces:**
- Consumes: `NetworkSimulator`, `TelemetryHub`, configurations.
- Produces: application ASGI, `ConfigRequest`, `ScenarioRequest{scenario,config}`, `ResetRequest{node_count,config}`, `ManualTxRequest{amount_eurc,from,to,memo}` et contrat de la section 1. `run_id` est généré côté serveur si absent.

- [ ] **Step 1: Écrire les tests de contrat**

Rejouer les corps exacts du HTML sans `run_id` : config par défaut, reset 4, manuel 12,5 de `citizen-demo` vers `merchant-demo`, chacun des sept scénarios. Vérifier 200/201/202, erreurs 400/404/409/422, inférence B2C du paiement manuel, `409` si le compte n’a pas encore été financé puis `201` après `first_payment`, reset racine `node_count=4` avec `config.node_count=8` produisant bien 4 nœuds, CORS avec origine locale et `Origin: null`, snapshot immédiat WS et événement de fin de scénario.

- [ ] **Step 2: Run RED**

Run: `.venv/bin/pytest tests/api/test_routes.py tests/api/test_websocket.py -v`
Expected: FAIL application absente.

- [ ] **Step 3: Implémenter les routes**

Utiliser les schémas Pydantic exacts, `CORSMiddleware` sans credentials pour ce PoC local, verrou de configuration/reset et réponses contenant `telemetry` pour que `p0Update()` les consomme directement. Sur reset, appliquer le `node_count` racine. Sur `/tx`, récupérer la keypair de démo de l’expéditeur en mémoire, attribuer nonce et timestamp, inférer le type puis signer côté serveur ; ne jamais demander de clé privée au HTML.

- [ ] **Step 4: Run GREEN**

Run: `.venv/bin/pytest tests/api/test_routes.py tests/api/test_websocket.py -v`
Expected: PASS, reset concurrent sans tâche orpheline.

- [ ] **Step 5: Commit**

`git add src/le_maillon/api src/le_maillon/__main__.py tests/api/test_routes.py tests/api/test_websocket.py && git commit -m "feat: expose HTML-compatible REST and websocket API"`

### Task 19: Copie HTML et validation du contrat réel

**Files:**
- Create: `Le maillon.html`, `tests/contract/test_html_contract.py`, `docs/API_P0.md`
- Modify: `README.md`

**Interfaces:**
- Consumes: application de la tâche 18 et artefact original fourni par Flo.

- [ ] **Step 1: Préserver et comparer l’artefact**

Copier le HTML fourni sans modifier l’original. Dans la copie seulement, supprimer le `<script type="module" src="https://static.cloudflareinsights.com/...">` et son attribut associé. Test : SHA de l’original inchangé, aucune autre différence que le bloc beacon.

- [ ] **Step 2: Écrire les tests statiques du contrat**

Extraire de la copie les routes, champs `p0Config`, corps `/tx`, noms `data-scenario`, champs `p0Update` et statuts ; comparer aux schémas serveur et à `docs/API_P0.md`. Expected: aucun identifiant normalisé silencieusement.

- [ ] **Step 3: Run les tests de contrat**

Run: `.venv/bin/pytest tests/contract/test_html_contract.py -v`
Expected: PASS. Tout FAIL bloque la tâche : corriger le backend ou documenter un alias validé, jamais modifier silencieusement le HTML.

- [ ] **Step 4: Run le test live sur V3**

Lancer `.venv/bin/uvicorn le_maillon.api.app:app --host 0.0.0.0 --port 8000` en tmux détaché. Depuis un client de test, exécuter config → reset → first_payment → load_test → attaques → partition → reset et relever les réponses/WS réelles. Expected: tous les scénarios terminent avec les résultats de leurs tests.

- [ ] **Step 5: Commit**

`git add "Le maillon.html" tests/contract/test_html_contract.py docs/API_P0.md README.md && git commit -m "test: verify live HTML contract"`

### Task 20: Guide utilisateur, scripts et préparation P1

**Files:**
- Create: `scripts/{dev.sh,verify.sh}`, `docs/P1_PORTING.md`
- Modify: `README.md`, `docs/API_P0.md`, `VERSION`

**Interfaces:**
- Produces: procédure reproductible et vecteurs de portage.

- [ ] **Step 1: Écrire les tests des scripts**

Vérifier que `push-all.sh` appelle `git push origin main` puis `git push gitea main`, que `verify.sh` exécute les tests sans installer ni modifier le réseau, et que `dev.sh` utilise le venv V3 et le port 8000. Tester `push-all.sh` avec un faux exécutable `git` dans un `PATH` temporaire qui journalise les arguments, jamais contre les vrais remotes.

- [ ] **Step 2: Implémenter les scripts**

Créer `dev.sh` et `verify.sh` avec shebang et `set -euo pipefail`, chemins relatifs au dépôt et aucune installation implicite. Conserver dans `push-all.sh` l’ordre origin puis gitea et s’arrêter si le premier push échoue.

- [ ] **Step 3: Rédiger le README réel**

Inclure prérequis Python, avertissement « réseau local de confiance, sans authentification », commande d’installation validée, démarrage tmux, URL `http://<IP-LAN-V3>:8000` à saisir dans `p0BaseUrl`, dérivation `ws://<IP-LAN-V3>:8000/ws/telemetry`, ouverture du fichier sur le MacBook, ordre `reset → first_payment → transaction manuelle`, scénarios, limites, fallback simulé, mesures hôte, anciens runs conservés avec nettoyage seulement sur validation et dépannage. Ne jamais modifier le firewall pour « réparer » un accès.

- [ ] **Step 4: Rédiger `P1_PORTING.md`**

Documenter formats canoniques, largeurs d’entiers, séparateurs de domaine, vecteurs BLAKE3/Merkle/ML-DSA, machines à états `prepare/commit/checkpoint`, règles de hash sans cercle, schéma archive et interfaces à remplacer en Rust/Rattle. P1 reste hors implémentation.

- [ ] **Step 5: Run `scripts/verify.sh`**

Expected: script exécuté avec sortie réelle PASS.

- [ ] **Step 6: Commit**

`git add scripts/dev.sh scripts/verify.sh docs/P1_PORTING.md README.md docs/API_P0.md VERSION && git commit -m "docs: add P0 operation and P1 porting guides"`

### Task 21: Revue, validation complète et double publication

**Files:**
- Modify: tous les fichiers selon les revues ; ajouter uniquement des correctifs par nouveaux commits.

**Interfaces:**
- Produces: branche `main` vérifiée et release `V0.1.0` sur les deux remotes.

- [ ] **Step 1: Exécuter toute la suite dans les deux modes**

Run: `.venv/bin/pytest -q` avec fallback, puis avec backend réel si installé ; exécuter `scripts/verify.sh`.
Expected: aucun FAIL ; les SKIPPED crypto réels sont explicitement listés et soumis à Flo s’il reste en mode simulé.

- [ ] **Step 2: Revue indépendante**

Charger `superpowers:requesting-code-review` et faire relire le diff complet par un reviewer frais : sécurité des secrets, consensus, comptes, tailles crypto, pruning, contrat HTML et cycle de vie. Corriger par commits nouveaux puis relancer les tests.

- [ ] **Step 3: Validation fonctionnelle finale**

Relever les sorties réelles des sept scénarios, les compteurs archive/active et les longueurs crypto. Faire valider par Flo depuis `Le maillon.html` sur le MacBook ; si la V3 ou le port est injoignable, rapporter le blocage sans changer le réseau.

- [ ] **Step 4: Publier et vérifier**

Sur `p0/g5-release`, mettre `VERSION` et README à `V0.1.0`, commit `release: Le Maillon P0 V0.1.0`. Après validation, exécuter `git switch main && git merge --no-ff p0/g5-release`, tagger `V0.1.0` sur `main`, exécuter `scripts/push-all.sh` puis `git push origin V0.1.0 && git push gitea V0.1.0`. Expected: même SHA sur `origin/main`, `gitea/main` et le tag relu sur les deux.

- [ ] **Step 5: Clore le suivi**

Ajouter sur Plane un commentaire succinct par tâche avec résultat réel et date avant de la marquer Done, mettre à jour « Prochaine étape » et `PROJETS.md`. Rapporter à Flo les commandes réellement exécutées, les tests et les limites restantes.

## 5. Gates de validation avec Flo

- **G0 — présent document :** validation du plan avant toute création de dépôt ou installation.
- **G1 — tâches 1–2 :** dépôt, outils et configuration ; validation des commandes d’installation.
- **G2 — tâches 3–9 :** primitifs métier, crypto et stockage ; revue des vecteurs et tailles.
- **G3 — tâches 10–12 :** consensus, pruning et archive ; validation des preuves de non-finalité et de resynchronisation.
- **G4 — tâches 13–18 :** scénarios, telemetry et API ; compte-rendu groupé avec résultats réels.
- **G5 — tâches 19–21 :** test depuis le MacBook, revue, release et double push.

Au début de chaque gate, créer la branche indiquée dans les contraintes avec `git switch -c <branche>`. À la validation, après tests et revue : `git switch main && git merge --no-ff <branche> && scripts/push-all.sh`. Chaque gate est un commentaire Plane + message de résultat à Flo. Une tâche non validée porte l’étiquette `A valider` et n’est pas exécutée d’emblée.

## 6. Definition of Done

- [ ] Les sept scénarios sont exécutés avec des résultats réels et leurs tests PASS.
- [ ] Le HTML original est intact ; sa copie versionnée fonctionne sans beacon et sans modification des identifiants.
- [ ] Les montants sont exacts à six décimales et la conservation du ledger est vérifiée.
- [ ] Les longueurs ML-DSA-65 sont prouvées avant/après stockage dans les deux modes ; le mode simulé est visible.
- [ ] À 4 nœuds, 3 votes sont nécessaires ; aucune double finalité ni finalité sans quorum.
- [ ] Le test 30 blocs produit 60 transactions archive, 40 actives, 20 purgées et 6 checkpoints.
- [ ] L’archive resynchronise un nœud actif à l’identique et n’est jamais prunée.
- [ ] REST/WebSocket/CORS et reset concurrent sont testés.
- [ ] README MIT/`V0.1.0`, guide MacBook et document P1 sont présents.
- [ ] Revue indépendante terminée, suite relancée, même SHA sur GitHub et Gitea, suivi Plane/PROJETS.md à jour.

## 7. Self-review Hermes avant remise

- [x] **Spec coverage :** sections 1–16 du design couvertes par les tâches 1–21 ; contrat HTML, crypto, économie, consensus, stockage, scénarios, dépôts et P1 ont chacun des tests ou une vérification explicite.
- [x] **Step scan :** 109 étapes numérotées séquentiellement dans les 21 tâches ; les cycles RED/implementation/GREEN/commit sont séparés et chaque étape a un résultat attendu.
- [x] **Type consistency :** modèles, `target_hash`, `BlockProposal`, `KeyPair`, `SimulatorConfig`, schémas de requêtes et chemins `var/runs` alignés ; règles de hash vérifiées sans cercle manifeste/fragments/votes.
- [x] **Review Focus :** les cinq classes de risque ont leurs tests dans les tâches 3–4–18, 2–10–11, 6–9–12, 10–15–16 et 11–17–18–19.
- [x] **Proportion :** le plan fixe formats, interfaces, vecteurs et gates sans transcrire le code complet ; longueur justifiée par la demande de plan exhaustif.

Vérification mécanique du 2026-12-23 : 21 tâches, 109 étapes, aucune rupture de numérotation, aucun caractère Unicode parasite et aucune chaîne requise manquante.
