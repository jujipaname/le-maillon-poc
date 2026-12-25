# Le Maillon — Proof of Concept P0

**Version du prototype : V0.1.0**

PoC Python/FastAPI d’une monnaie territoriale locale de test, la Monnaie de singe (MDS), avec nœuds virtuels, consensus BFT simplifié, preuves post-quantiques, State Pruning et archive intégrale.

## État

Initialisation du dépôt après validation du plan par Flo le 2026-12-23. Le code métier et la suite de tests sont implémentés tâche par tâche selon le plan ; ce README sera complété avec le guide de lancement à la tâche 20.

### Task 19 — contrat de l’interface HTML

- [Artefact `Le maillon.html`](Le%20maillon.html) et [contrat HTTP/WebSocket](docs/API_P0.md) documentés.
- Original validé : SHA-256 `2e948c9c9cfb0845ddbabc29ce2d9633e43a27748337a687374400f6f5781f89` (206591 octets). Copie : `19cb2205ac64444e64717281aad2809a22833ce63cabcd91d355aadafc4e1987` (206230 octets). Seule la ligne du beacon Cloudflare et son newline, soit 361 octets, ont été retirées.
- Les tests statiques, les sept tests unitaires de la sonde WebSocket stdlib et la suite complète passent avec `LE_MAILLON_ORIGINAL_HTML` prescrit : **1313 passed, 8 skipped**. Les huit skips concernent uniquement le backend liboqs absent ; le backend réel `pqcrypto-ml-dsa-65` est sélectionné et testé.
- **Validation live bloquée, Task 19 non green** : OpenAPI et les deux preflights CORS répondent 200, mais le handshake initial `/ws/telemetry` reçoit 404 car uvicorn ne détecte ni `websockets` ni `wsproto`. Conformément au brief, aucun paquet n’a été installé et les étapes métier suivantes n’ont pas été contournées. Le PID uvicorn créé a été arrêté et le port 8000 est libre.

## Documents de référence

- [Plan d’implémentation P0](docs/PLAN_P0.md)
- [Design validé](docs/superpowers/specs/2026-12-23-le-maillon-p0-design.md)

## Environnement cible

- Minisforum V3, WSL2, Python 3.11 ou supérieur.
- Serveur FastAPI prévu sur `0.0.0.0:8000`, réseau local de confiance uniquement.
- Interface de référence : [`Le maillon.html`](Le%20maillon.html), copie préservée de l’original validé par Flo.

## Licence

MIT — voir [LICENSE](LICENSE).
