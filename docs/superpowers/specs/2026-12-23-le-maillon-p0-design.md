# Le Maillon — Design du Proof of Concept P0

**Date :** 2026-12-23
**Statut :** design amendé selon les précisions de Flo du 2026-12-23 — base approuvée pour rédiger `docs/PLAN_P0.md`, aucun code produit à ce stade
**Cible :** Python 3.11+ / FastAPI sur Minisforum V3 dans WSL2
**Interface :** `Le maillon.html` sur MacBook Pro, même réseau local

## 1. Intention et raison d’être

Le Maillon explore une monnaie territoriale locale, résiliente et préparée à l’après-quantique. La première unité de test est la **Monnaie de singe (MDS)**, alignée 1:1 avec l’EURC. Le P0 doit rendre les hypothèses visibles et manipulables : paiement, circulation B2C/B2B, reconversion, consensus entre nœuds virtuels, détection de fraude et différence de stockage entre chaîne vivante et archive.

Le livrable est un **simulateur local fonctionnel et observable**, pas une monnaie réelle ni une infrastructure de production.

## 2. Objectifs du P0

- Exécuter un réseau virtuel de 4 à 50 nœuds validateurs, avec au moins un nœud archive logique.
- Piloter le réseau depuis le HTML existant, sans modifier ses boutons ni ses appels réseau.
- Exposer les endpoints REST et le WebSocket réellement attendus par le HTML.
- Signer les transactions avec ML-DSA-65 lorsque le backend cryptographique réel est disponible.
- Hacher les objets avec BLAKE3 et construire des preuves de Merkle.
- Fragmenter des preuves avec Reed–Solomon et détecter une altération par un nœud.
- Finaliser les blocs avec un comité BFT rotatif et un seuil strictement supérieur à 2/3.
- Conserver les montants exclusivement sous forme d’entiers à six décimales.
- Appliquer la carence native au mint, les transferts FIFO, la reconversion, le burn et le suivi de trésorerie.
- Élaguer les anciennes transactions des nœuds actifs après checkpoint, tout en conservant l’historique brut complet sur l’archive.
- Fournir les quatre scénarios du HTML, les alias/extras du brief, une suite `pytest` et un guide de lancement.
- Préparer une bascule P1 vers Rust/Rattle sans mélanger les règles métier à FastAPI.

## 3. Non-objectifs et anti-objectifs

- Pas de véritable réseau pair-à-pair entre machines au P0 : les nœuds sont des processus logiques simulés dans le serveur.
- Pas de benchmark représentatif du matériel RPi/Olimex ; les mesures CPU/RAM décrivent l’hôte WSL2.
- Pas d’émission réelle d’EURC, de MDS ou d’instruments financiers.
- Pas de promesse de sécurité de production, d’audit cryptographique ou de conformité MiCA.
- Pas de modification des partitions Windows de la V3.
- Pas de clés privées, jetons ou secrets dans le dépôt public.
- **Anti-objectif :** présenter des signatures simulées comme de vraies signatures post-quantiques, ou afficher des tailles/performances inventées comme des mesures réelles.

## 4. Contraintes

- Hôte d’exécution : V3 / WSL2, Python 3.11+.
- Écoute FastAPI sur `0.0.0.0:8000`, CORS autorisé pour la page ouverte depuis le MacBook.
- WebSocket : `ws://<hôte>:8000/ws/telemetry`.
- Le fichier HTML fourni est la référence du contrat ; il reste inchangé.
- Développement délégué à OpenCode sur la V3 ; échanges et versionnement via Gitea, puis miroir public GitHub.
- Toute installation de paquet ou commande système non couverte par les autorisations reste soumise à validation explicite de Flo.
- Les mesures affichées doivent distinguer valeurs mesurées, valeurs simulées et estimations.

## 5. Approches envisagées et choix

### A. HTML inchangé + compatibilité étendue — **choisie**

Le backend implémente les quatre noms appelés par les boutons du HTML et ajoute les noms du brief comme alias ou scénarios supplémentaires. Avantage : l’artefact fourni fonctionne tel quel et le brief reste couvert. Coût : sept noms de scénarios à documenter et tester.

### B. Modifier le HTML pour aligner ses boutons sur le brief

Plus simple côté backend, mais abandonnée à la demande de Flo : elle change l’artefact de référence et casse la compatibilité avec les copies déjà distribuées.

### C. Implémenter uniquement les scénarios du HTML

Compatible avec la page, mais abandonnée : `network_partition` et le scénario byzantin composite du brief ne seraient pas couverts.

### 5.1 Matrice de confrontation brief ↔ artefact

| Exigence du brief | Comportement réel de l’artefact | Décision retenue |
|---|---|---|
| Routes `/config`, `/scenario/{name}`, `/reset`, `/tx` et `/ws/telemetry` | Les mêmes routes et méthodes sont appelées par `p0Post()` et `new WebSocket()` | Contrats strictement conservés, avec tests extraits du HTML. |
| Scénarios `first_payment`, `load_ramp`, `byzantine_attack`, `network_partition` | Boutons : `first_payment`, `load_test`, `attack_corrupt_node`, `attack_sybil_flood` ; pas de bouton partition | Option 1 : artefact préservé + alias/extras, sept noms publics testés. |
| 4 à 50 nœuds réels virtuels | `node_count` est borné à 4 minimum, tandis que `committee_size` vient d’un curseur 20–300 | Valeur demandée et valeur effective distinctes ; comité borné par les validateurs actifs. |
| Blocage natif au mint et dépense FIFO | Infobulle HTML : carence avant sortie, éligibilité à la conversion | Carence sur la reconversion ; paiements locaux autorisés ; métadonnées conservées et FIFO. |
| Comptabilité MDS réelle et métriques live | `simulateEconomy()` est un modèle agrégé ; le mode démo produit des valeurs synthétiques | `economy` = ledger réel, `economy_model` = estimation HTML, démo JS strictement séparée. |
| Fallback documenté avec tailles ML-DSA-65 réelles | Le mode démo affiche des latences aléatoires et ne constitue pas une implémentation crypto | Fallback étiqueté `simulated`, longueurs binaires exactes et mesures de stockage sur fichiers réels. |
| Pruning, checkpoints et empreinte disque observables | Le HTML sait afficher des champs additionnels sans les exiger tous | Champs telemetry additifs ; aucune suppression des champs lus par la page. |
| PoC local sans secret publié | Le HTML charge un beacon Cloudflare externe | Beacon retiré uniquement de la copie versionnée ; original intact. |

## 6. Architecture logique

### 6.1 Couche application

- `api/` : routes REST, WebSocket, validation des entrées et sérialisation telemetry.
- `domain/` : montants, comptes, tranches de carence, transactions, blocs, checkpoints et règles économiques, indépendants de FastAPI.
- `crypto/` : interfaces de signature, hachage BLAKE3, Merkle et Reed–Solomon.
- `network/` : nœuds virtuels, comité rotatif, consensus, partition, détecteur byzantin et clients légers.
- `storage/` : état courant, fenêtre glissante, en-têtes, checkpoints et archive intégrale.
- `scenarios/` : générateur de trafic et scénarios de validation.
- `telemetry/` : agrégation des mesures et diffusion WebSocket.

L’arborescence exacte et les modules seront fixés dans `docs/PLAN_P0.md`.

### 6.2 Couche 1 — Clients légers et agent IA

Les clients légers simulés ne conservent ni chaîne ni archive. Ils signent des transactions, demandent des fragments à plusieurs nœuds, reconstruisent une preuve Reed–Solomon et vérifient son empreinte BLAKE3/Merkle. Un générateur scénarisé produit des paiements particuliers → commerçants et commerçants → fournisseurs.

### 6.3 Couche 2 — Chaîne vivante

Chaque nœud actif conserve :

- l’état courant : soldes et tranches de carence ;
- les en-têtes depuis le bloc 0 ;
- les checkpoints signés ;
- une fenêtre glissante configurable de transactions récentes ;
- les métadonnées de comité et de consensus nécessaires.

Après un checkpoint finalisé par strictement plus de 2/3 du comité, les transactions sorties de la fenêtre peuvent être purgées des nœuds actifs. Les en-têtes et l’état courant ne sont pas purgés.

### 6.4 Couche 3 — Archive

Le nœud archive reçoit chaque bloc finalisé et conserve 100 % de l’historique brut depuis le bloc 0 : transactions, clés publiques et signatures, votes et checkpoints. Il ne subit aucun pruning. Il sert à l’audit, aux litiges et à la resynchronisation d’un nœud actif.

### 6.5 Stockage P0 proposé

- Une base SQLite par nœud actif sous `var/runs/<run-id>/nodes/<id>/node.db`, pour rendre le pruning et l’empreinte disque observables.
- Un journal binaire append-only de blocs bruts pour l’archive sous `var/runs/<run-id>/archive/`, avec index de hauteur ; `var/current` pointe le run actif et les anciens runs ne sont pas supprimés lors d’un reset.
- Les chemins exacts, schémas et stratégie de sauvegarde seront spécifiés dans le plan. Aucun répertoire existant du homelab ne sera réutilisé comme volume de données.

## 7. Cryptographie et preuves

- **ML-DSA-65 :** backend réel prioritaire via `liboqs-python`, puis `pqcrypto` si disponible. Les longueurs réelles sont vérifiées par des tests. Références : NIST FIPS 204 et tableau des paramètres Open Quantum Safe.
- **Tailles normalisées obligatoirement conservées, y compris par le fallback :**

| Objet ML-DSA-65 | Taille exacte |
|---|---:|
| Clé publique | 1 952 octets |
| Clé secrète | 4 032 octets |
| Signature | 3 309 octets |

- **Fallback :** si aucun backend réel ne peut être compilé/installé sous WSL2, un backend de simulation peut être utilisé pour le PoC visuel. Il doit retourner des objets binaires dont `len()` vaut exactement les tailles du tableau, sans troncature ni compression, puis conserver ces longueurs après sérialisation, stockage et relecture. Des tests dédiés au fallback vérifient chaque longueur et la détection d’altération. Il sera explicitement identifié par `crypto_mode: "simulated"`, un avertissement au démarrage et un événement WebSocket ; il ne devra jamais être présenté comme une sécurité post-quantique réelle.
- **Fidélité des métriques :** les backends réel et simulé utilisent le même encodeur de stockage et les mêmes compteurs. Les métriques State Pruning/Archive distinguent les octets crypto bruts (`nombre × taille normalisée`) du surcoût réel du conteneur (JSON, Base64, index SQLite), et mesurent aussi les fichiers effectivement présents sur disque. Aucune taille estimée ne remplace une mesure. Les clés secrètes ne sont jamais archivées, journalisées ou commitées.
- **BLAKE3 :** empreintes de 32 octets pour transactions, blocs, racines de Merkle et fragments.
- **Merkle :** arbre binaire déterministe ; les feuilles et règles de concaténation seront spécifiées dans le plan.
- **Reed–Solomon :** encodage systématique sur GF(256), avec paramètres `k`/`m` configurables. Assez de fragments valides permettent la reconstruction ; un fragment altéré est détecté par comparaison des empreintes et produit `FRAUD_DETECTED`.
- La sérialisation canonique des objets signés/hachés sera versionnée pour faciliter le portage Rust.

## 8. Consensus et comité

- Minimum de démarrage : 4 nœuds actifs ; maximum P0 : 50.
- Comité rotatif déterminé de façon reproductible à partir de la hauteur de bloc et d’une graine de configuration.
- Seuil de finalité : `floor(2 * N / 3) + 1` signatures valides du comité, soit strictement plus de 2/3. Avec 4 membres, 3 signatures sont requises.
- **Protocole P0 précisé après relecture :** il ne s’agit pas d’un simple compteur de quorum, mais d’un BFT simplifié à deux tours pour une même hauteur :
  1. un proposeur déterministe soumet un bloc et son hash ;
  2. les membres valident les transactions et signent un vote `prepare` pour ce hash ; le quorum `prepare` est requis ;
  3. ils signent ensuite un vote `commit` pour le même hash ; le quorum `commit` finalise le bloc.
- Un nœud honnête ne vote que pour un seul hash par tour et par hauteur, et verrouille son vote `prepare` sur le hash préparé. Deux votes signés contradictoires du même nœud constituent une équivocation : elle est journalisée, comptée comme fraude et le nœud est exclu du comité suivant.
- Le comité ne change qu’après finalisation, à la hauteur suivante. Pendant une partition, la hauteur et le comité restent figés ; après guérison, le même tour peut reprendre. Il n’y a pas de view-change automatique au P0 : l’absence de proposeur ou de quorum produit une attente visible, jamais une finalité invalide.
- Un bloc sans quorum n’est pas finalisé. En cas de partition ou de trop grande part byzantine, le réseau peut se bloquer sans accepter de bloc invalide. Deux hashes concurrents ne peuvent pas être finalisés par des nœuds honnêtes avec les règles de vote ci-dessus.
- **Choix pour lever l’ambiguïté du HTML :** `node_count` détermine le nombre réel de nœuds virtuels. `network.committee_size`, qui vient d’un curseur pédagogique pouvant valoir 20 à 300, est conservé comme valeur demandée mais borné à `node_count`. À chaque hauteur, le comité est figé et tiré de tous les validateurs virtuels, y compris offline ou compromis, afin qu’une faute ne change pas le comité en cours de vote. La telemetry distinguera `committee_size_requested` et `committee_size_effective`.
- La tolérance byzantine et les scénarios de partition seront testés sur le comité effectif, pas sur le curseur non borné. Le P0 ne revendique pas l’implémentation complète de PBFT (notamment pas de view-change automatique).

## 9. Modèle monétaire et comptable

- Unité indivisible interne : entier signé 64 bits, `1 MDS = 1 000 000` unités.
- Aucune arithmétique métier en flottant. Le `amount_eurc` JSON du HTML est converti avec une décimale exacte, puis validé : positif, maximum six décimales, dépassement contrôlé. Les pourcentages sont convertis en entiers (points de base) et les produits monétaires sont arrondis vers le bas à l’unité indivisible, avec une règle unique testée.
- Les montants telemetry destinés à l’affichage pourront être sérialisés en chaînes décimales ; le HTML les convertit avec `Number()` pour l’affichage.
- **Carence :** chaque mint crée une tranche `{montant, date_mint, date_déblocage}`. Les paiements locaux transfèrent les tranches en conservant leur date de déblocage. La dépense et la reconversion utilisent le FIFO (`date_déblocage`, puis `date_mint`, puis identifiant).
- **Choix proposé, aligné sur le libellé du HTML :** la carence bloque l’éligibilité à la **reconversion en EURC**, pas les paiements locaux B2C/B2B.

### 9.1 Comptabilité réelle du ledger — source de `economy`

- Un mint augmente l’offre MDS et la réserve EURC 1:1 ; un paiement local ne change pas l’offre.
- Une reconversion brute `R` détruit `R` MDS et incrémente `burn_eurc` cumulé de `R`. La taxe est calculée en unités entières ; le net reconverti est `R - taxe` et la taxe alimente la trésorerie.
- Le quota mensuel s’applique par commerçant aux recettes arrivées à échéance : la somme de ses reconversions brutes du mois ne dépasse pas `quota × recettes éligibles du mois`.
- Chaque mois simulé, la prime B2B est `min(prime calculée sur le volume B2B du mois, taxes encaissées ce mois)`. `treasury_eurc` est le cumul des taxes moins les primes effectivement versées.
- `vault_eurc` est l’offre MDS encore en circulation, adossée 1:1 à la réserve. `burn_eurc` est le burn brut cumulé.
- Le multiplicateur réel est `(volume B2C cumulé + volume B2B cumulé) / volume minté cumulé`, ou zéro si aucun mint. Il mesure l’activité effectivement enregistrée par le ledger.

### 9.2 Modèle agrégé du HTML — source de `economy_model`

Pour comparer le backend à l’onglet 1 sans mélanger estimation et comptabilité réelle, le P0 portera aussi fidèlement `simulateEconomy()` du HTML dans un objet additionnel `economy_model`, clairement étiqueté comme estimation :

- injection mensuelle `I` ajoutée à l’offre et à l’inventaire à âge 0 ; les anciennes tranches vieillissent de 30 jours par mois ;
- `propensity = clamp(0.08 + 0.75 * density + 0.022 * feePct + 2 * bonusRate; 0.12; 0.82)` et `exitIntent = max(0.06; 0.42 - 0.065 * feePct)`, avec les mêmes unités que le JavaScript ;
- jusqu’à six passages B2B par mois ; éligibilité si `âge >= delay` ; burn limité par `quota × éligible - quotaDéjàUtilisé`, puis dépense locale `reste × propensity` ;
- `feeIncome = burnDuMois × fee`, `bonusPaid = min(B2B du mois × bonusRate, feeIncome)` et trésorerie cumulée `= trésorerie précédente + feeIncome - bonusPaid` ;
- multiplicateur du modèle `= (somme des injections + somme B2B) / somme des injections`, coffre = offre restante du modèle, burn = burn brut cumulé du modèle.

`economy` reste la comptabilité réelle pour le PoC live ; `economy_model` sert uniquement à la comparaison pédagogique avec l’onglet 1. Les vecteurs de test repris du JavaScript verrouilleront ces formules.

## 10. Contrat d’interface avec le HTML

### 10.1 REST

| Route | Corps attendu par le HTML | Comportement |
|---|---|---|
| `POST /config` | `{economy:{...}, network:{...}, node_count}` | Valide et applique la configuration ; retourne un accusé + snapshot telemetry. |
| `POST /scenario/{name}` | `{scenario:name, config:{...}}` | Lance le scénario nommé ; retourne son état initial ou final selon son caractère synchrone/asynchrone. |
| `POST /reset` | `{node_count:4, config:{...}}` | Arrête les tâches du réseau virtuel, réinitialise les stockages P0 et recrée 4 nœuds + archive. |
| `POST /tx` | `{amount_eurc, from, to, memo}` | Convertit le montant en unités entières, signe, valide et injecte la transaction. |

Champs `economy` attendus : `monthly_injection_eurc`, `exit_fee_pct`, `monthly_reconversion_quota_pct`, `lock_duration_days`, `b2b_bonus_pct`, `local_density_pct`, `simulation_months`.

Champs `network` attendus : `users`, `merchant_rpi`, `citizen_rpi`, `availability_pct`, `malicious_pct`, `sybil_bond_pct`, `committee_size`.

Les réponses d’erreur utiliseront des codes HTTP 4xx/5xx et un JSON `{detail: ...}`. Une réponse REST réussie pourra contenir le même objet telemetry que le WebSocket, que le HTML sait déjà consommer.

### 10.2 WebSocket

Le serveur pousse périodiquement et à chaque événement significatif un JSON de cette forme :

```json
{
  "metrics": {
    "block_height": 42,
    "tps": 14.8,
    "block_latency_ms": 185,
    "pqc_signing_ms": 2.4,
    "cpu_pct": 23.5,
    "ram_mb": 412,
    "fraud_alerts": 1
  },
  "economy": {
    "multiplier": 2.15,
    "vault_eurc": 18500,
    "burn_eurc": 1500,
    "treasury_eurc": 45
  },
  "nodes": [
    {"id": "rpi-01", "role": "merchant", "status": "healthy", "fragments_served": 128},
    {"id": "rpi-02", "role": "merchant", "status": "compromised", "fragments_served": 94}
  ],
  "event": {
    "type": "FRAUD_DETECTED",
    "message": "Fragment corrompu détecté sur rpi-02 lors de la reconstruction BLAKE3"
  }
}
```

Champs additionnels utiles : `economy_model` (estimation HTML, distincte de la comptabilité réelle), stockage actif/archive, hauteur du dernier checkpoint, nombre de transactions purgées, comité demandé/effectif et mode cryptographique. Ils seront ajoutés sans retirer les champs lus par le HTML.

### 10.3 Scénarios — option 1 validée

| Nom public | Comportement |
|---|---|
| `first_payment` | Mint → paiement B2C → réemploi B2B → bloc finalisé → fragments Reed–Solomon → vérification téléphone. |
| `load_test` | Montée en charge, mesures TPS/latence/CPU/RAM et déclenchement du pruning. |
| `attack_corrupt_node` | Un nœud altère un fragment ; reconstruction en échec et `FRAUD_DETECTED`. |
| `attack_sybil_flood` | Spam, double dépense et tentative de dépassement du quorum ; rejet ou absence de finalité selon le cas. |
| `load_ramp` | Alias documenté de `load_test`. |
| `byzantine_attack` | Scénario composite du brief : nœud compromis + double dépense + détection. |
| `network_partition` | Coupure en deux groupes, absence de quorum si nécessaire, puis guérison et reprise. |

## 11. Télémétrie et observabilité

- Mesurer les temps avec une horloge monotone ; TPS calculé sur une fenêtre définie dans le plan.
- CPU/RAM lus sur l’hôte WSL2 et étiquetés comme telles.
- Empreintes disque calculées depuis les fichiers réels des nœuds actifs et de l’archive, pas depuis une estimation du HTML.
- Journal structuré des blocs, transactions, signatures, checkpoints, purges, partitions et fraudes.
- Le mode démo JavaScript reste distinct du serveur Python ; aucune valeur de démo ne doit être confondue avec une mesure du backend.

## 12. Tests et critères de validation

La suite `pytest` couvrira au minimum :

1. vecteurs et longueurs ML-DSA-65 sur backends réels et fallback — 1 952/4 032/3 309 octets avant et après sérialisation, stockage et relecture —, détection d’altération, BLAKE3 et Merkle ;
2. conversion décimale exacte, six décimales, rejets et dépassements ;
3. mint avec carence, FIFO, transfert des tranches et reconversion avant/après déblocage ;
4. quorum BFT à 4 nœuds sur les tours `prepare`/`commit`, rotation après finalité, équivocation, double dépense et absence de finalité sans quorum ;
5. vecteurs économiques repris du JavaScript, conservation des fonds, distinction entre ledger réel et `economy_model`, arrondi entier et plafonds mensuels ;
6. Reed–Solomon : reconstruction avec fragments suffisants et détection d’un nœud corrompu ;
7. checkpoint, pruning de la fenêtre, conservation des en-têtes/état et égalité des compteurs d’octets crypto entre backends réel et fallback, avec surcoût conteneur et fichiers disque mesurés séparément ;
8. conservation intégrale et resynchronisation depuis l’archive ;
9. chacun des sept noms de scénarios publics ;
10. contrats REST/WebSocket extraits du HTML, CORS et reconnexion ;
11. réinitialisation propre sans tâche orpheline ni mélange de données entre runs.

Les critères chiffrés, fixtures et commandes seront détaillés dans `docs/PLAN_P0.md`.

## 13. Dépôts, branches et publication

- Dossier cible sur V3 : `~/projets/le-maillon-poc/`.
- Remote `origin` : `https://github.com/jujipaname/le-maillon-poc.git` — compte GitHub `jujipaname` vérifié par l’API publique.
- Remote `gitea` : `http://100.89.158.83:3000/floriancarro/le-maillon-poc.git` — miroir personnel **privé**, modèle d’URL trouvé dans `opencode-v3/SKILL.md`, compte Gitea `floriancarro` vérifié par l’API.
- À la vérification du 2026-12-23, les deux dépôts répondent 404 : ils seront créés lors de l’étape d’initialisation validée, sans présumer qu’ils existent déjà.
- Branche principale `main`, branches courtes pour les étapes validées, commits atomiques et revue avant fusion.
- `README.md`, licence **MIT**, `.gitignore`, documentation et aucun secret.
- Commande de publication prévue : `git push origin main && git push gitea main`.

## 14. Préparation de P1 Rust / Rattle

- Règles métier dans des modèles fortement typés, indépendants du framework web.
- Entiers à largeur fixe, sérialisation canonique versionnée et vecteurs de test partageables.
- Interfaces pour signature, stockage et consensus afin de remplacer les adaptateurs Python un par un.
- Les choix P0 non portables seront documentés ; P1 reste hors du périmètre d’implémentation actuel.

## 15. Décisions validées et précisions intégrées

1. Option 1 : HTML inchangé, quatre scénarios HTML + `load_ramp`, `byzantine_attack`, `network_partition`.
2. BFT simplifié à deux tours `prepare`/`commit`, votes signés, détection d’équivocation et pas de view-change automatique au P0.
3. Comité effectif borné à `node_count`, avec valeur demandée conservée séparément et composition figée pendant chaque hauteur.
4. Carence appliquée à la reconversion, tandis que les paiements locaux restent possibles avec FIFO.
5. `economy` issu de la comptabilité réelle ; `economy_model` reproduit séparément les formules pédagogiques du HTML.
6. Fallback cryptographique simulé possible uniquement s’il est clairement signalé ; longueurs exactes imposées : clé publique 1 952 octets, clé secrète 4 032 octets, signature 3 309 octets, y compris après stockage et relecture.
7. Retrait du traceur Cloudflare dans la copie versionnée du HTML, sans modifier l’original fourni.
8. URLs retrouvées et comptes vérifiés : `https://github.com/jujipaname/le-maillon-poc.git` et `http://100.89.158.83:3000/floriancarro/le-maillon-poc.git` ; les deux dépôts restent à créer.
9. Licence **MIT** validée par Flo.

## 16. Ce qui restera à décider pendant la planification

L’arborescence exacte, les schémas de base, le format binaire/canonique des objets, les paramètres Reed–Solomon par scénario, les durées et tailles des fixtures, les seuils de performance du stress-test, le découpage des commits et les commandes d’installation seront spécifiés dans `docs/PLAN_P0.md` après approbation de ce design.
