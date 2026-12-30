# Note de release — `v0.4.0-p1-proto` (prototype technique)

- **Commit testé** : `6fe55c40d66afbf562366d88f2e6927e64441989` (branche `feat/p1-phase2`)
- **Date** : 30 décembre 2026
- **Statut** : prototype technique limité — **pas un release candidate** ; tag `v0.4.0-p1-proto` non créé à ce stade (validation de Flo requise).
- **Avertissement** : **ne pas utiliser pour des transactions de valeur réelle.**

## Vérifié

| Élément | Résultat | Preuve brute |
|---|---|---|
| Consensus Malachite réel 4 nœuds | 4 processus Malachite 0.5.0 réels (libp2p/ML-DSA-65), quorum 3/4, 48 lots, résilience 3/4 → 2/4 → reprise ; tests `#[ignore]` rejoués : `village_bft_full_scenario_four_real_nodes` (56,6 s), `bft_node_failover_with_real_binary_is_ok` (50,7 s), `post_run_bft_runs_the_real_e2e` via le serveur P1 (55,3 s) | `docs/verifications/verify-6fe55c4/ignored-e2e-network.txt`, `ignored-bft.txt`, `ignored-dashboard-bft.txt`, métriques `maillon-core/metrics/energy-bft.json` |
| Signatures ML-DSA-65 | FIPS 204, signature 3 309 o, clé publique 1 952 o ; vote forgé (clé usurpée, signature altérée, longueur invalide) rejeté ; signatures vérifiées sur les relevés, lots et blocs | tests `maillon-crypto`, `maillon-energy`, `maillon-state`, E2E BFT (voir `cargo-test.txt`) |
| Module énergie (Site Isolé + Village BFT) | 12 compteurs, 2 passerelles, 24 pas : 288 relevés → 48 lots (réduction 83,3 %), conservation `152640 = 105120 + 47520`, même `state_root` final ; coupure 2 pas + resynchronisation | `cargo-test.txt` (suites `maillon-energy`, `maillon-isolated`, `maillon-bft`, `maillon-cli`), `maillon-core/metrics/energy-both-modes.json` |
| Tests Rust | `cargo test --release --workspace` : **199 passed, 0 failed, 4 ignorés** (rejoué après `cargo clean`, sans cache de build) | `docs/verifications/verify-6fe55c4/cargo-test.txt` |
| Harnais Kani | **10/10 `VERIFICATION:- SUCCESSFUL`** : 6 `maillon-state`, 1 `maillon-energy`, 3 `maillon-currency` | `docs/verifications/verify-6fe55c4/cargo-kani.txt` |
| Vérification P0 | `scripts/verify.sh` : `1508 passed, 8 skipped, 42 warnings` + `PASS — suite P0 vérifiée` ; aucun fichier P0 Python modifié par la branche | `docs/verifications/verify-6fe55c4/p0-verify.txt` |
| Correctif test dashboard P1 | `test_p1_energy_dashboard.py:117` : cause = page `docs/p1_energy_dashboard.html` non resynchronisée après la mise à jour des métriques réelles du 29/12 (56904 ms, finalité 218,15/313 ms, `state_root` `4042da40…`) ; test P0 **non modifié**, page resynchronisée → **8 passed** | `docs/verifications/verify-6fe55c4/pytest-p1-dashboard-before.txt` (1 failed, 7 passed) et `docs/verifications/verify-6fe55c4/pytest-p1-dashboard-after.txt` (8 passed) |
| Tests `#[ignore]` non vacuants | `bft_node_failover_with_real_binary_is_ok` échoue désormais si le binaire `maillon` est absent (passé réellement : 50,7 s) ; `real_gemma_planner_decides_when_server_present` échoue si `127.0.0.1:8080` est absent (échec explicite attendu, serveur arrêté lors de la vérification) | `docs/verifications/verify-6fe55c4/ignored-bft.txt`, `docs/verifications/verify-6fe55c4/ignored-gemma.txt` |
| Socle monnaie locale (mode test) | `maillon-currency` autonome (hors BFT), transactions ML-DSA-65, tranches datées, carence, FIFO, frais bps, conservation, atomicité ; `maillon currency-demo` reproductible | `cargo-test.txt`, `maillon-core/metrics/currency-ong.json` |
| Pont Gemma 4 → `maillon-cli` | `--dry-run` (mock LLM) exécute le vrai binaire `maillon` sur 3 scénarios, `status=ok`, 0 erreur ; run LLM réel non exécuté ici (serveur `:8080` absent → le test `#[ignore]` échoue explicitement, par choix) | test dry-run dans `cargo-test.txt` ; `ignored-gemma.txt` |

**Rejeu des tests lourds et de la vérification** : `cargo clean` puis `cargo test --release --workspace`, `cargo build --release --workspace`, les 10 harnais Kani un par un, `scripts/verify.sh`, test dashboard avant/après, et les 4 tests `#[ignore]` : 3 passent réellement (E2E réseau 4 nœuds 56,58 s ; BFT via serveur P1 55,27 s ; BFT via pont Gemma 50,71 s) ; le 4e (`real_gemma_planner_decides_when_server_present`) **échoue explicitement** car le serveur `127.0.0.1:8080` est absent — comportement désormais voulu, plus aucun succès à vide. Détail des sorties brutes dans le dossier [`docs/verifications/verify-6fe55c4/`](docs/verifications/verify-6fe55c4/).

## Non couvert (hors périmètre de ce prototype)

- **Exclusion persistante d'un validateur équivoque** : la rotation par epoch/metadata et la porte d'admission des votes sont en place (noyau + registre d'epoch testés), mais aucune exclusion durable (slashing/éviction persistante) d'un validateur équivoque n'est implémentée.
- **File de transactions durable et monnaie branchée au BFT** : `maillon-currency` est un socle autonome en mémoire (aucun `PayloadApplier`, aucune transaction monnaie dans les blocs ou le consensus Malachite) ; il n'existe pas de file de transactions durable.
- **Partition à 7 nœuds** : les scénarios réseau réels sont validés sur 4 nœuds (quorum 3/4) ; aucune campagne de partition à 7 nœuds n'a été exécutée.
- **Rotation dynamique des validateurs** : la rotation `V_old → V_new` est vérifiée au niveau du noyau d'état (blocs signés ML-DSA-65, multisig, epoch) et de la porte d'epoch dans la CLI `validator-rotation`, mais pas sur les 4 nœuds Malachite réels (pas de remplacement dynamique du validator set du moteur consensus).
- **Vote falsifié injecté sur le gossip** : le rejet d'un vote forgé est vérifié sur les chemins de vérification/applicatif et en aller-retour réseau légitime ; aucune injection d'un vote falsifié directement dans le transport gossip libp2p n'a été testée.
- **Planificateur Gemma réel non testé** : le serveur Gemma 4 local (`127.0.0.1:8080`) était absent lors de la vérification ; seul le `--dry-run` du pont (mock LLM, vrai binaire `maillon`) est vérifié. Le test `#[ignore]` `real_gemma_planner_decides_when_server_present` échoue désormais explicitement sans serveur.
- **P0 : 8 tests sautés et 42 avertissements** : les 8 skips sont dans `tests/crypto/test_mldsa.py` (lignes 62, 75, 87, 102, 119, 130, 144 et 223), raison unique : `liboqs-python (oqs) is not installed; real backend skipped` (le backend ML-DSA réel n'est pas testé ; seul le backend simulé P0 tourne). Les 42 avertissements : 2 `PytestCollectionWarning` (classe `TestbedConfig` non collectée car elle possède un `__init__`, depuis `tests/ai_tester/test_memory.py` et `tests/ai_tester/test_testbed.py`) et 40 `UserWarning` « Simulated ML-DSA-65 backend is forgeable and provides no post-quantum security; for visual PoC metrics only. » (`test_memory.py` 5, `test_runner.py` 12, `test_testbed.py` 16, `test_zz_debug.py` 1, `tests/scenarios/test_attacks_generalization.py` 6).

## Avertissement

Ce dépôt `v0.4.0-p1-proto` est un **prototype technique**. **Ne pas utiliser pour des transactions de valeur réelle** : aucun audit de sécurité externe, aucun cadrage juridique, monnaie locale en mode test sans euros réels, et les limites listées ci-dessus sont ouvertes.