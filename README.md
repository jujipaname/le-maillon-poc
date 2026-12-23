# Le Maillon — Proof of Concept P0

**Version du prototype : V0.1.0**

PoC Python/FastAPI d’une monnaie territoriale locale de test, la Monnaie de singe (MDS), avec nœuds virtuels, consensus BFT simplifié, preuves post-quantiques, State Pruning et archive intégrale.

## État

Initialisation du dépôt après validation du plan par Flo le 2026-12-23. Le code métier et la suite de tests sont implémentés tâche par tâche selon le plan ; ce README sera complété avec le guide de lancement à la tâche 20.

## Documents de référence

- [Plan d’implémentation P0](docs/PLAN_P0.md)
- [Design validé](docs/superpowers/specs/2026-12-23-le-maillon-p0-design.md)

## Environnement cible

- Minisforum V3, WSL2, Python 3.11 ou supérieur.
- Serveur FastAPI prévu sur `0.0.0.0:8000`, réseau local de confiance uniquement.
- Interface de référence : `Le maillon.html` sur le MacBook de Flo.

## Licence

MIT — voir [LICENSE](LICENSE).
