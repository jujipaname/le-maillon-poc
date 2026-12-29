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
| `maillon-cli` | commandes de reproduction et métriques JSON |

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

## Tests

```sh
cd maillon-core
cargo test --release --workspace          # 86 tests verts (1 test E2E ignoré)
cargo test --release -p maillon-bft --test e2e_network -- --ignored --nocapture
                                          # E2E réseau réel 4 nœuds (~1 min)
```

L'E2E réseau réel est marqué `#[ignore]` (trop lourd pour le test par
défaut) ; il utilise exactement le même code d'orchestration que la CLI
`energy-bft` et a été exécuté réellement (voir
`metrics/energy-bft-run-*.txt`).

## Bon à savoir

- les crates Malachite vendorisés (`../poc_p1_bft_pq/vendor/`) sont utilisés
  **par chemin, sans modification** (cf. brief vague B §1) ;
- `Cargo.lock` du workspace est versionné ; le PoC garde son propre
  workspace et sa propre lock, jamais touchés ;
- `var/` (runs E2E et registres locaux) n'est pas versionné.
