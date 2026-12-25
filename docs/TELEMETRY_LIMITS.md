# Limites acceptées de la télémétrie P0

**Date de validation :** 2026-12-25  
**Décisions :** Flo, options A3 et A4  
**Références :** `3112eafe106f6321f27d6f5e85331c647f0dc68a`, `6f96058a280943b192916b4e70ed4907e3b53508`

Ce document versionne les limites explicitement acceptées par Flo pour la télémétrie P0. Il ne prétend pas fournir de garanties plus fortes que celles décrites.

## 1. Empreintes de fichiers optimistes — accepté en A3

Les empreintes `(size, mtime_ns, inode)` détectent de façon optimiste les writers actuels. Elles ne garantissent pas contre une réécriture délibérée de même taille avec timestamp ou inode restauré (ABA). Les writers inspectés changent normalement la taille, le mtime ou l’inode, et l’archive contrôle les trames déchirées.

Aucun hash fort ni verrou fichier partagé n’a été ajouté. Cette limite est acceptée et ne doit pas être présentée comme une garantie forte.

## 2. Livraison at-most-once non transactionnelle — accepté en A3

Il n’existe ni transaction inter-clients ni outbox. Avant le début de `_broadcast`, un échec permet le retrait de la clé et le rollback. Après ce début, `BroadcastPartialError` conserve l’événement et la clé, sans rollback ni retry automatique, car certains clients ont pu être servis.

`delivered` compte les files enfilées sans exception et `total` les clients ciblés au départ. Aucun de ces compteurs n’est un accusé de réception WebSocket. La livraison reste at-most-once et non transactionnelle entre clients.

## 3. Double log possible avec `asyncio.shield` sous Python 3.14.4 — accepté en A4

Après une annulation externe, le `_log_on_exception` installé par `asyncio.shield` sous Python 3.14.4 peut appeler le gestionnaire d’exceptions de la boucle même lorsque le done callback du hub a déjà consommé `task.exception()`. Le chemin peut donc produire à la fois le `logger.warning` du hub et un log asyncio « RuntimeError exception in shielded future ».

Flo a explicitement accepté cette limite opérationnelle le **2026-12-25**, après la revue A4 **SPEC OK / QUALITY KO**. Aucune corruption de trame, fuite de registre ou suppression de propagation aux awaiters n’a été démontrée. Le contrôleur a mesuré **1180 passed, 8 skipped in 19.96s** sur `6f96058a280943b192916b4e70ed4907e3b53508`.

Cette acceptation ne garantit pas un log unique. Si un log unique devient exigé, un chantier séparé devra caractériser le gestionnaire d’exceptions de la boucle et remplacer l’attente `shield`, sans hack sur l’API privée asyncio.

## Références de revue

- `.superpowers/sdd/PLAN_P0/task-17-fix-a3-review-report.md`
- `.superpowers/sdd/PLAN_P0/task-17-fix-a4-review-report.md`
