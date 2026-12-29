# Benchmark BFT × ML-DSA-65 — rapport P1 (runtime Malachite réel)

**Date d'exécution réelle du run réseau** : 2026-12-29
**Commande exacte** : `$HOME/.cargo/bin/cargo test --release -p informalsystems-malachitebft-example-channel --test network_p1 -- --nocapture`
**Machine** : poste local Linux (mesures `/proc` + métriques Prometheus du moteur ; pas de virtualisation ajoutée)
**Versions** : moteur **Malachite 0.5.0** (`informalsystems-malachitebft-engine` 0.5.0, crates.io) · `ml-dsa` **0.1.3** (FIPS 204 final) · `cargo 1.100.0`
**Preuves brutes** : `metrics_runtime.json` (généré par le run) et logs des nœuds dans `var/runtime/1798545129/`

---

## 1. Périmètre réel (à lire avant les chiffres)

| Composant | Testé | Non testé |
|---|---|---|
| Schéma de signature ML-DSA-65 branché sur le trait Malachite `SigningScheme` (compile-time + runtime) | ✅ | |
| `TestContext::SigningScheme` + `SigningProvider` ML-DSA-65 (votes, propositions, parties, extensions) | ✅ | |
| **Runtime Malachite 0.5.0 COMPLET** : moteur de consensus réel, gossip libp2p (TCP+Noise+gossipsub), 4 puis 7 **processus séparés** sur `127.0.0.1`, ≥ 20 blocs finalisés par nœud | ✅ | |
| Résilience : 1 validateur coupé (3/4) → finalisation continue ; 2 coupés (2/4) → arrêt, aucune sûreté violée ; relance → reprise (ValueSync) | ✅ | |
| Vote forgé / signature ML-DSA-65 invalide rejetés (codec réseau réel + provider réel) | ✅ | Injection TCP brute dans la session libp2p (voir §5) |
| Harnais local (coût CPU isolé du schéma, conservé du P0) | ✅ | |

Le moteur de consensus **n'est pas modifié** : seule la couche de signature
est adaptée (point d'extension prévu par Malachite). L'identité réseau libp2p
reste Ed25519 (imposée par libp2p) et ne signe aucun message de consensus.

## 2. Run réseau réel — 4 nœuds (processus séparés, quorum 3/4)

20 blocs consécutifs finalisés par **chacun** des 4 nœuds
(métrique moteur `malachitebft_core_consensus_time_per_block_count`).

| Mesure | Valeur |
|---|---|
| Blocs finalisés | **20/20 par nœud** (hauteur moteur 26 au moment des mesures, phase A) |
| Finalité par bloc — moyenne | **530,5 ms** (p95 : 536,0 ms ; 23 échantillons)¹ |
| Signature ML-DSA-65 **mesurée par le moteur** | **≈ 0,72 ms** (moyenne sur 234 signatures) |
| Vérification ML-DSA-65 **mesurée par le moteur** | **≈ 0,158 ms** (936 vérifications) |
| RAM par processus validateur (`VmRSS` = `VmHWM`) | 27,3 – 27,7 MB |
| CPU par processus pour 20 blocs (`/proc/<pid>/stat`) | 0,50 – 0,57 s |
| Durée de la phase A (4 nœuds, 20 blocs) | ≈ 68 s wall-clock |

¹ Inclut une **temporisation volontaire de 500 ms** de l'application d'exemple
(`sleep` entre deux commits) : le coût consensus+signature est ≈ 30 ms/bloc.

## 3. Run réseau réel — 7 nœuds (processus séparés, quorum 5/7)

20 blocs consécutifs finalisés par chacun des 7 nœuds.

| Mesure | Valeur |
|---|---|
| Blocs finalisés | **20/20 par nœud** |
| Finalité par bloc (moyenne par nœud) | **≈ 550,6 ms** (même temporisation de 500 ms) |
| RAM par validateur | 30,0 – 30,6 MB |
| CPU par validateur pour 20 blocs | 0,69 – 0,82 s |
| Durée de la phase | ≈ 21 s wall-clock |

## 4. Tailles filaires réelles (codec Protobuf du réseau Malachite)

Mesurées en encodant des messages **réellement signés par le `MlDsa65Provider`
consommé par le moteur** :

| Grandeur | Mesure |
|---|---|
| Signature ML-DSA-65 encodée | **3309 octets** |
| Clé publique | **1952 octets** |
| Graine de clé privée | **32 octets** |
| Vote `Prevote` signé complet (protobuf `SignedMessage`) | **3355 octets** |
| Proposition signée complète (protobuf `SignedMessage`) | **3355 octets** |
| Partie de proposition `Fin` signée (protobuf) | **3318 octets** |

Référence Ed25519 : ≈ 97 octets par vote signé → chaque vote ML-DSA-65 pèse
≈ **35×** le poids d'un vote Ed25519 sur le gossip.

## 5. Résilience réseau (4 nœuds, preuves dans le log du test et `metrics_runtime.json`)

| Phase | Scénario | Résultat |
|---|---|---|
| A | 4/4 en vie | **20/20 blocs finalisés par chaque nœud** |
| B | validateur 3 coupé (SIGKILL) → 3/4 | finalisation **continue** (quorum 3/4 maintenu), ≥ 5 blocs de plus finalisés |
| C | validateur 2 coupé → 2/4 (< quorum) | finalisation **stoppée** : « Number of validators having voted: 2 / 4 », « Voting power required: 3 » (log moteur) ; blocs finalisés et hauteurs **gelés sur 25 s**, processus vivants, **aucune sûreté violée** |
| D | relance des 2 nœuds coupés | resynchronisation **ValueSync** puis reprise : finalisation de nouveaux blocs, les 4 nœuds à la même hauteur |
| E | vote forgé / signature invalide | **rejeté** : vote signé par la mauvaise clé (usurpation d'identité) → rejet ; signature ML-DSA-65 mutée → rejet ; signature de mauvaise longueur (3308 o) → rejet par le codec réseau ; roundtrip codec+provider d'un vote légitime → accepté |

### Honnêteté sur la phase E

Le rejet d'un vote forgé est prouvé sur le **chemin réel de Malachite** (le
codec Protobuf utilisé par la couche réseau + le `SigningProvider` appelé par
le moteur pour vérifier les votes), mais pas par injection d'une trame TCP
brute : il faudrait d'abord établir une session libp2p valide (noise,
identité), ce qui est hors périmètre du PoC. Le même code vérifie en
production chaque vote reçu sur le gossip.

## 6. Résultats du harnais local (conservés, coût CPU isolé)

Exécution réelle antérieure : `$HOME/.cargo/bin/cargo run --release --bin bench -- --out metrics.json --blocks 20`
(quorum 3/4 et 5/7, finalité ≈ 8,6 ms/bloc à 4 validateurs et ≈ 18,9 ms/bloc à
7 validateurs sans temporisation ni réseau ; signature ≈ 0,5 ms, vérification
≈ 0,11 ms en régime permanent). Ce harnais est un simulateur local : les
chiffres de référence sont ceux des sections 2–5 (runtime réel).

## 7. `cargo test --release --workspace` : 34 tests PASS

Unitaires + intégration, tous verts :
- `poc-p1-bft-pq` : 14 unitaires (schéma, harnais) + 5 négatifs (vote forgé, signature modifiée, mauvaise longueur, en-tête altéré, cas sans quorum) ;
- `malachite-signing-mldsa` : 8 (dont sérialisation serde hex des clés/signatures) ;
- `informalsystems-malachitebft-test` : 4 (provider ML-DSA-65 votes/propositions/parties/extensions, codec certificats) ;
- `informalsystems-malachitebft-test-cli` : 2 (CLI) ;
- `informalsystems-malachitebft-example-channel` : 1 (config) + **1 test réseau réel** (run 4+7 nœuds, ≈ 90 s).

Les cibles legacy `tests/it` et `tests/unit` de `informalsystems-malachitebft-test`
(code Ed25519 en dur upstream) sont désactivées (`test = false`, non exécutées)
; les crates vendorisées compilent.

## 8. Verdict : **GO définitif** pour la poursuite P1

Conditions vérifiées sur le runtime réel :

1. **Compatibilité interface prouvée** : ML-DSA-65 branche proprement le
   `SigningScheme` **et** le `SigningProvider` Malachite 0.5.0 (moteur et
   codecs inchangés) ; tailles FIPS 204 exactes (3309/1952/32).
2. **Liveness réelle** : 4 puis 7 nœuds séparés finalisent ≥ 20 blocs
   consécutifs sur le réseau libp2p réel avec des signatures de 3309 octets.
3. **Sûreté et résilience** : 3/4 → liveness ; 2/4 → arrêt propre sans violation
   de sûreté ; reprise après relance (ValueSync) ; votes forgés rejetés.
4. **Coût compatible** : ≈ 0,72 ms/signature et ≈ 0,16 ms/vérification mesurés
   par le moteur — deux ordres de grandeur sous les temps de bloc BFT usuels ;
   RAM ≈ 30 MB par validateur, CPU négligeable. Le surcoût de bande passante
   (≈ 35× par vote) est significatif mais absorbable pour des réseaux de
   dizaines de validateurs sur LAN.

**Ce qui reste à faire avant production** (hors PoC) :
- audit indépendant de `ml-dsa` et de la crate `malachite-signing-mldsa` ;
- persistances clés durcies (fichier `priv_validator_key.json` = graine hex
  non chiffrée, comme CometBFT en dev) ;
- injection réseau hostile (vote forgé via session libp2p forgée, partitions) ;
- dimensionnement gossip WAN avec votes de 3355 octets et blocs réels ;
- retrait de la temporisation de 500 ms de l'application d'exemple pour
  mesurer la latence consensus pur.

## 9. Reproductibilité

```bash
cd poc_p1_bft_pq
$HOME/.cargo/bin/cargo test --release --workspace                     # 34 tests + run réseau (~90 s)
$HOME/.cargo/bin/cargo test --release -p informalsystems-malachitebft-example-channel --test network_p1 -- --nocapture   # run réseau seul
$HOME/.cargo/bin/cargo run --release --bin bench -- --out metrics.json --blocks 20       # harnais local
```

Clés du testnet **déterministes** (`testnet --deterministic`, graines dérivées
du RNG seedé) et signatures ML-DSA **déterministes** : les tailles et volumes
sont identiques d'une exécution à l'autre ; les chronométrages varient avec la
charge machine (ordres de grandeur stables).

Sources brutes : `metrics_runtime.json` + `var/runtime/<horodatage>/*.log`
(générés par le run réel ci-dessus).
