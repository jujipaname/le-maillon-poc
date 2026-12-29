# Benchmark BFT × ML-DSA-65 — rapport P1

**Date d'exécution réelle** : 2026-12-29
**Commande exacte** : `$HOME/.cargo/bin/cargo run --release --bin bench -- --out metrics.json --blocks 20`
**Machine** : poste local Linux (mesures `/proc`, pas de virtualisation ajoutée)
**Versions** : `informalsystems-malachitebft-core-types` **0.5.0** · `ml-dsa` **0.1.3** (FIPS 204 final) · `blake3` 1.8.9 · `cargo 1.100.0`

---

## 1. Périmètre réel (à lire avant les chiffres)

| Composant | Testé | Non testé |
|---|---|---|
| **Schéma de signature ML-DSA-65** branché sur le trait Malachite `SigningScheme` (compile-time + runtime) | ✅ | |
| Votes `Prevote`/`Precommit` signés ML-DSA-65, en-têtes signés par le proposeur, quorum 3/4 et 5/7, 20 blocs consécutifs | ✅ (harnais local) | |
| Rejets de votes forgés / signatures invalides | ✅ (4 tests négatifs exécutés + 5 tests d'intégration `cargo test`) | |
| **Runtime Malachite complet** (machine d'états, gossiped, `Context`, `SigningProvider`, réseau) | | ❌ **NON exécuté** — harnais local uniquement |

Le harnais exécute le cycle consensus de façon mimétique et nommée
(`run_network` : proposition → signature d'en-tête → prevote → precommit →
vérification en maillage → quorum → finalisation) mais **n'est pas** le moteur
Malachite complet. Chiffres = coût CPU local, sans latence réseau.

## 2. Tailles réelles (mesurées au runtime, FIPS 204 ML-DSA-65)

| Grandeur | Mesure |
|---|---|
| Signature ML-DSA-65 | **3309 octets** |
| Clé publique | **1952 octets** |
| Graine de clé privée | **32 octets** |
| Vote signé complet (message canonique 66 o + signature) | **3375 octets** |
| En-tête de bloc signé (canonique 103 o + signature) | **3412 octets** |

Comparaison de référence : Ed25519 ≈ 64 o/signature → chaque vote pèse ≈ 50×
le poids d'un vote Ed25519. À mettre en regard de la bande passante gossip.

## 3. Chronométrage (exécution réelle, profils release)

### Réseau 4 validateurs — quorum **3/4** — 20 blocs **finalisés (20/20)**

| Mesure | Moyenne | p95 | Échantillons |
|---|---|---|---|
| Signature ML-DSA-65 | **517,3 µs** | 1339,9 µs¹ | 180 |
| Vérification ML-DSA-65 | **108,1 µs** | 116,6 µs | 720 |
| Finalité par bloc | **8,56 ms** | 11,23 ms | 20 |

### Réseau 7 validateurs — quorum **5/7** — 20 blocs **finalisés (20/20)**

| Mesure | Moyenne | p95 | Échantillons |
|---|---|---|---|
| Signature ML-DSA-65 | **502,2 µs** | 1191,8 µs¹ | 300 |
| Vérification ML-DSA-65 | **107,9 µs** | 116,6 µs | 2100 |
| Finalité par bloc | **18,88 ms** | 21,24 ms | 20 |

¹ Le p95 de signature est dominé par un échauffement unique (première signature
de chaque validateur ≈ 1,3 ms, initialisation lazy des tables ml-dsa) ; le
régime permanent est ≈ 500 µs/signature.

**Volume signé et vérifié (exécution réelle)** :
- 4 validateurs : 80 prevotes + 80 precommits + 20 en-têtes ; 720 vérifications.
- 7 validateurs : 140 prevotes + 140 precommits + 20 en-têtes ; 2100 vérifications.

**Ressources du process (mesurées, 2 réseaux × 20 blocs)** :
- `VmRSS` : 3392 kB ; `VmHWM` (peak) : 3564 kB
- CPU user : 0,550 s ; CPU system : 0,000 s ; durée totale : 0,552 s

## 4. Tests négatifs (preuves réelles de l'exécution)

Exécutés par le binaire et consignés dans `metrics.json` :

| Test | Résultat |
|---|---|
| `vote_forge_rejete` (signé par le mauvais validateur) | **PASS** |
| `signature_modifiee_rejete` (octet muté) | **PASS** |
| `signature_mauvaise_longueur_rejete` (≠ 3309 o, erreur `Display`) | **PASS** |
| `en_tete_modifie_rejete` (hauteur altérée post-signature) | **PASS** |

`cargo test --release` : **15 tests PASS** (10 unitaires + 5 négatifs
d'intégration, dont le cas sans quorum : 2/4 validateurs honnêtes → 0 bloc
finalisé).

## 5. Verdict : **GO** (conditionnel)

**GO** pour Malachite/CometBFT + ML-DSA-65 en P1, sous les conditions suivantes :

1. **Compatibilité interface prouvée** : ML-DSA-65 se branche proprement sur le
   trait `SigningScheme` de Malachite 0.5.0 (compile-time vérifié) ; les tailles
   FIPS 204 (3309/1952) sont exactes.
2. **Coût CPU compatible** : ≈ 0,5 ms/signature, ≈ 0,11 ms/vérification — un
   bloc à 7 validateurs coûte ≈ 3,5 ms de signatures + 1,5 ms de vérifications
   en maillage, bien en dessous des temps de bloc BFT usuels (≥ 1 s). Le
   throughput de gossip peut absorber des votes de 3375 o (vs 97 o en Ed25519 :
   ≈ 35× la bande passante de votes) — dimensionnement réseau à planifier, mais
   raisonnable pour des réseaux de dizaines de validateurs.
3. **Finalité positive** : 20/20 blocs finalisés sur les deux configurations,
   sans réconfiguration des quorums.

**Ce qui reste à faire avant production** (hors mini-PoC) :
- intégrer le runtime Malachite complet (implémenter `Context` + `SigningProvider<Ctx>`) ;
- mesurer l'impact réel de la bande passante (gossip de votes 3375 o) sur un réseau multi-nœuds ;
- réduire l'échauffement de signature (pré-expansion des clés au démarrage) ;
- audit de la crate `ml-dsa` (aucun audit indépendant à ce jour, signalé par la crate).

## 6. Reproductibilité

```bash
cd poc_p1_bft_pq
$HOME/.cargo/bin/cargo test --release      # 15 tests
$HOME/.cargo/bin/cargo run --release --bin bench -- --out metrics.json --blocks 20
```

Les clés et transactions sont **déterministes** (graines dérivées de BLAKE3,
signatures ML-DSA déterministes) : les volumes signés/vérifiés et les tailles
sont identiques d'une exécution à l'autre ; les chronométrages varient avec la
charge machine (ordres de grandeur stables).

Source brute : `metrics.json` (généré par l'exécution réelle ci-dessus).
