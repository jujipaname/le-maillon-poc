# P1 Phase 1 — Noyau d'état, Site Isolé et Énergie — Plan d'architecture

**Objectif** : livrer en Rust un noyau d'état déterministe partagé par deux modes d'exécution (site isolé à 1 passerelle et village BFT Malachite 4 validateurs), avec un module énergie complet (relevés signés ML-DSA-65, déduplication, batching Merkle BLAKE3, conservation et reprise à froid). Le P0 Python n'est pas modifié.

## 1. Workspace Rust

Nouveau workspace racine `maillon-core/`, indépendant de `poc_p1_bft_pq/` (PoC gelé, réutilisé uniquement par dépendances de chemin ciblées) :

- `maillon-core/Cargo.toml` : workspace `members = ["crates/*"]` + profil release LTO/release.
- `crates/maillon-crypto/` : primitives ML-DSA-65 (`ml-dsa`, signature 3309 o), BLAKE3, encodage canonique binaire (`serde` + `postcard`), arbre de Merkle BLAKE3, identifiants (`MeterId`, `AccountId`, `BlockHash`). Aucune logique d'état ni de transport.
- `crates/maillon-state/` : noyau déterministe. Types entiers (`Amount(u64)`, `Wh(u64)`, `Height(u64)`, `Timestamp(i64)`), `State`, `Block`, `StateRoot`, `Journal`, `Snapshot`. Expose `apply(block) -> Result<StateDelta, StateError>`, `state_root()`, `verify_journal()`, `open_and_verify(data_dir)`.
- `crates/maillon-energy/` : `MeterReading` signé, `MeterId`, `MeterSeq`, `MeterDelta`, `EnergyBatch`, Merkle BLAKE3, déduplication `(meter_id, meter_seq)`, comptabilité Wh et métriques de batching. Dépend de `maillon-crypto` et du noyau `maillon-state`.
- `crates/maillon-isolated/` : mode Site Isolé (`IsolatedNode`), registre chaîné signé ML-DSA-65 (bloc `{height, prev_hash, payload_root, timestamp, signer, signature}`), sans moteur BFT. CLI `maillon-isolated` pour init/run/verify/reprise.
- `crates/maillon-bft/` : adaptateur **transport/consensus uniquement** branché sur Malachite 0.5.0. Réutilise les crates déjà validés `malachite-signing-mldsa` et `malachite-test` du PoC via dépendances de chemin, sans modifier le PoC. Les décisions finalisées appellent `maillon-state::apply`.
- `crates/maillon-cli/` : commandes de dev/reproduction (`energy-isolated`, `energy-bft`, `verify-state`, `bench-energy`), plus scripts de lancement réseau 4 nœuds.

Règle de dépendance : `maillon-crypto` ne dépend de rien du projet ; `maillon-state` ne dépend pas de `maillon-energy` ; `maillon-energy` dépend de `maillon-core/state/crypto` ; `maillon-isolated` et `maillon-bft` sont les seules couches exécution/transport et partagent le même `State`. **Aucun flottant** dans `crypto`, `state` et `energy` (`u64`/`i64` uniquement, arithmétique vérifiée `checked_*`).

## 2. Noyau d'état et persistance

- `State` : comptes, soldes Wh, seq par compteur, vus `(meter_id, meter_seq) -> digest`, racine de batching et hauteur. Structure ordonnée (`BTreeMap`) pour un `state_root = BLAKE3(encodage canonique)` strictement reproductible.
- `Block` déterministe : hauteur, hash parent, payload (batch énergie), hash payload, `state_root`, timestamp, signataire, signature ML-DSA-65. Le hash du bloc couvre l'en-tête canonique + hash payload + `state_root`.
- Journal append-only : un enregistrement par bloc, chaîné par BLAKE3, avec `prev_hash`, `record_hash`, `state_root`. Rejeu complet au démarrage à froid : vérification de chaque hash, de la signature du bloc et de la racine d'état, arrêt sur toute corruption.
- Snapshot simple `snapshot.json`/binaire canonique + `state_root` ; écriture atomique (fichier temporaire + `rename`). Un snapshot ne fait foi que si le journal se rejoue jusqu'à sa hauteur et que la racine recalculée égale `snapshot.state_root`.
- Invariants testés : determinisme (même entrées → ordinance/hash identiques), solde jamais négatif, conservation stricte `Σ entrées == Σ sorties + stocké/crédits`, rejet d'un journal corrompu ou dont une signature est mutée.

## 3. Module énergie

- Relevé canonique signé : `{meter_id, meter_seq, timestamp, wh_in, wh_out, signature}`. L'encodage signé est préfixé d'un domaine (`le-maillon/energy-reading/v1`) et n'utilise que des entiers.
- Vérification à la passerelle : signature ML-DSA-65 du compteur enregistré, `meter_seq` strictement croissante par compteur, rejet immédiat d'une signature invalide ou d'un relevé déjà consommé avec un contenu différent.
- `EnergyBatch` par passerelle et par pas (15 min simulées, 24 pas) : liste compacte de `MeterDelta {meter_id, meter_seq, wh_in, wh_out}`, racine Merkle BLAKE3 des relevés signés (feuilles triées par `(meter_id, meter_seq)`), total `wh_in`/`wh_out`, signature ML-DSA-65 de la passerelle. Une seule transaction on-chain par passerelle et par pas.
- État énergie : crédits Wh par compteur (`Actifs à règles`), compteur global `wh_in/wh_out/stored`, déduplication idempotente `(meter_id, meter_seq)`, conservation `wh_in_total == wh_out_total + stocké/compensé`. En cas de réémission après coupure, les doublons identiques sont ignorés sans double crédit ; un doublon conflictuel est rejeté.
- Idempotence de synchronisation : un lot reçu deux fois (même `batch_id`/même racine) est accepté sans mutation ; un lot plus ancien que la hauteur/seq attendue est ignoré ou rejeté selon la règle explicite testée.

## 4. Deux modes sur le même noyau

- **Site Isolé** : un seul processus, une passerelle, aucun consensus distribué. Chaque pas produit un `Block` signé par la passerelle, chaîné au précédent, appliqué au même `State`. Redémarrage à froid et vérification du registre sont identiques au mode BFT. Teste le déploiement `1 passerelle / registre signé`.
- **Village BFT** : 4 nœuds Malachite 0.5.0 sur `127.0.0.1` (quorum 3/4, libp2p TCP/Noise/gossipsub), schéma ML-DSA-65 du PoC, même `maillon-energy`/`maillon-state` dans la couche application. Le moteur BFT ne traite que la finalité et l'ordre des blocs ; `maillon-state` ne voit ni Malachite ni le réseau.

## 5. Tests TDD et critères d'acceptation

- `maillon-crypto` : signature/vérification ML-DSA-65, tailles FIPS 204, Merkle (ordre, feuilles vides, altération, racine déterministe), rejet de signature forgée.
- `maillon-state` : application déterministe, conservation, soldes négatifs rejetés, journal corrompu rejeté, redémarrage à froid, snapshot + rejeu.
- `maillon-energy` : relevés valides/invalides, signature forgée, `meter_seq` incohérent, doublon identique idempotent, doublon conflictuel rejeté, conservation, réduction on-chain ≥ 80 % (48 lots pour 288 relevés = 83,3 % de transactions en moins, mesurée aussi en octets).
- E2E énergie `energy_microgrid` V1 : 12 compteurs (6 producteurs, 6 consommateurs), 2 passerelles, 24 pas, coupure de 2 pas sur une passerelle, resynchronisation avec réémission volontaire d'un paquet ; validé en **Site Isolé** puis en **Village BFT 4 nœuds**. Critères : aucun doublon, conservation stricte, réduction ≥ 80 %, reprise après coupure, racines/hashes identiques entre les deux modes sur le même lot.
- Tous les anciens tests P0 restent intacts ; aucun fichier Python P0 modifié.

## 6. Ordre de livraison (chaque étape = tests verts + commit)

1. Workspace + `maillon-crypto` (ML-DSA-65, BLAKE3, Merkle, encoding canonique).
2. `maillon-state` (état, blocs, journal, snapshot, reprise à froid).
3. `maillon-energy` (relevés, batching, déduplication, conservation, métriques).
4. Mode Site Isolé + CLI + scénario 12 compteurs/2 passerelles/coupure/resync.
5. Adaptateur `maillon-bft` Malachite 0.5.0 + E2E 4 nœuds.
6. Mesures JSON + documentation d'exploitation + revue de conformité (pas de flottants, P0 intact).

Hors périmètre : économie complète P1, gouvernance, slashing, interface mobile, migration P0.

## 7. Clôture P1 (2026-12-29, branche `feat/p1-phase2`)

Ce plan (phase 1) est livré et clôturé sur `feat/p1-phase2`, avec en plus
les chantiers de phase 2 (gouvernance epoch + rotation multisig, dashboard
web P1 Énergie `:8092`, pont Gemma 4 → `maillon-cli`) et la clôture ci-dessous.

**Socle monnaie locale (`maillon-currency`, mode test sans euros réels).**
Crate autonome : portefeuille (rôles `Association`/`Citizen`/`Merchant`),
transactions signées ML-DSA-65 à domaine dédié, grand livre déterministe
`CurrencyLedger` (racine BLAKE3 propre), tranches datées FIFO avec découpe
partielle, carence (paiement local autorisé avant déblocage, reconversion
seulement après), frais de reconversion en points de base (300 bps),
conservation stricte et application atomique. Scénario `currency_ong`
(8 comptes, 5 émissions de 20 MDS avec carence 30 jours, 5 paiements
locaux, 1 reconversion refusée puis 1 acceptée à 3 % — vecteur P0 :
fee 375 000, net 12 125 000) piloté par `maillon currency-demo`, métriques
JSON déterministes versionnées dans `maillon-core/metrics/currency-ong.json`.
Vérification : proptest sur le grand livre (conservation, atomicité) +
**3 harnais Kani** sur les helpers purs (`carence_gate`,
`unlock_time`, `net_amount` — `mul_bps` hors Kani : la multiplication
64×64 symbolique sature CBMC, couvert par tests unitaires + proptest).

**Livrables terrain.** `docs/P1_MATERIAUX_TERRAIN.md` (spécification
matérielle : compteur impulsion/TIC/Modbus, boîtier ESP32-S3 et stockage de
la clé ML-DSA-65 — secure elements classiques ATECC608B écartés,
incompatibles ML-DSA-65 —, antennes Wi-Fi mesh 2,4 GHz, BOM indicatif) et
2 fiches d'entretien `docs/terrain/fiche-micro-reseau-energie.md` et
`docs/terrain/fiche-monnaie-locale-ong.md` (mode test explicite : aucun
euro réel, cadrage juridique requis avant toute mise en circulation).

**Chantiers phase 2 restants (limites assumées).** Branchement de la
monnaie au noyau BFT/`PayloadApplier` (P1 : socle autonome Site Isolé/ONG),
économie complète P0 (quotas mensuels, traçabilité), entretiens terrain
réels (10–15 acteurs) et cadrage juridique — ces derniers sont listés
comme prérequis dans les fiches et dépendent de Flo.
