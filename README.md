# Le Maillon — Proof of Concept P0

**Version du prototype : V0.1.0**

PoC Python/FastAPI d’une monnaie territoriale locale de test, la Monnaie de singe (MDS), avec nœuds virtuels, consensus BFT simplifié, preuves post-quantiques, State Pruning et archive intégrale.

## État

Initialisation du dépôt après validation du plan par Flo le 2026-12-23. Le code métier et la suite de tests sont implémentés tâche par tâche selon le plan ; ce README sera complété avec le guide de lancement à la tâche 20.

### Task 19 — contrat de l’interface HTML

- [Artefact `Le maillon.html`](Le%20maillon.html) et [contrat HTTP/WebSocket](docs/API_P0.md) documentés.
- Original validé : SHA-256 `2e948c9c9cfb0845ddbabc29ce2d9633e43a27748337a687374400f6f5781f89` (206591 octets). Copie : `19cb2205ac64444e64717281aad2809a22833ce63cabcd91d355aadafc4e1987` (206230 octets). Seule la ligne du beacon Cloudflare et son newline, soit 361 octets, ont été retirées.
- Les tests statiques, les **24 tests unitaires de la sonde**, les **30 tests sonde + contrat**, les **47 tests du détecteur** et la suite complète passent avec `LE_MAILLON_ORIGINAL_HTML` prescrit : **1330 passed, 8 skipped in 46.50s**. Les huit skips concernent uniquement le backend liboqs absent ; le backend réel `pqcrypto-ml-dsa-65` est sélectionné et testé.
- **Task 19 closed / green après réévaluation indépendante OK** : `ok:true`, sept scénarios completed, cinq `reset_events` tous 200 à hauteur/archive 0, `/tx` 409/422 sans mutation puis 201 avec hauteur 2 → 3, reset final sans rejeu pendant 1,5 s, `LIVE_PROBE_RETURN=0` et `PROBE_EXIT=0`. La séquence approuvée par Flo utilise des resets explicites journalisés avant `load_test`, `load_ramp` et `network_partition`. `websockets==17.4` a été installé avec son autorisation. Le PID **234133** est arrêté et le port 8000 est libre.
- Les warnings de snapshots transitoires ont été analysés en revue : les **2 tests de recovery passent**, le rejet avant publication et le retry sont démontrés, et les trois findings sont résolus. Cycle OK close enregistré à `2026-12-25T22:01:20Z`, sans pending et avec les 5 KO historiques conservés.

## Documents de référence

- [Plan d’implémentation P0](docs/PLAN_P0.md)
- [Design validé](docs/superpowers/specs/2026-12-23-le-maillon-p0-design.md)

## Environnement cible

- Minisforum V3, WSL2, Python 3.11 ou supérieur.
- Serveur FastAPI prévu sur `0.0.0.0:8000`, réseau local de confiance uniquement.
- Interface de référence : [`Le maillon.html`](Le%20maillon.html), copie préservée de l’original validé par Flo.

## Licence

MIT — voir [LICENSE](LICENSE).
