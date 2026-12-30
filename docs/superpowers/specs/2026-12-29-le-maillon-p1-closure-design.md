# Le Maillon P1 — Clôture : Socle Monnaie Locale + livrables terrain — Design

**Date** : 2026-12-29
**Statut** : approuvé par auto-validation (option recommandée retenue, décision de Flo : avancer sans questions)
**Branche de travail** : `feat/p1-phase2` (V3, `~/projets/le-maillon-poc`)

## Intention et pourquoi

P1 a livré le noyau Rust déterministe (état, énergie, Site Isolé, Village BFT Malachite 0.5.0,
vérification Kani/Proptest) puis, sur `feat/p1-phase2`, trois chantiers déjà commités :
gouvernance epoch + rotation multisig, dashboard web P1 Énergie autonome (`:8092`), pont
Gemma 4 → `maillon-cli`. Pour clore P1 (Definition of Done de `PLAN_P1` v2.0), il reste :

1. le **socle Monnaie Locale / ONG** en mode test (portefeuille simple, transactions signées,
   tranches datées / carence de base) — sans euros réels ;
2. la **spécification matérielle terrain** (compteur, stockage clé ML-DSA-65, antenne Wi-Fi
   haut gain) ;
3. les **2 fiches terrain** (micro-réseau énergie / site isolé ; monnaie locale / ONG) ;
4. la passe de validation finale (tests workspace + Kani + `git diff --check`).

Hors périmètre autonome : entretiens réels (10–15 acteurs) et cadrage juridique — ils
dépendent de Flo et sont listés comme prérequis terrain dans les fiches.

## Approches considérées (socle Monnaie Locale)

### A. Nouveau crate `maillon-currency` autonome — **retenu**

Crate dédié dans `maillon-core/crates/maillon-currency`, dépendant uniquement de
`maillon-crypto` et des types `maillon-state` (`AccountId`). Le grand livre monnaie locale
(`CurrencyLedger`) est déterministe, ordonné (`BTreeMap`), sans flottant, avec sa propre
racine (`ledger_root = BLAKE3(domaine || encodage canonique du contenu trié)`). Transactions
signées ML-DSA-65 portées par un domaine dédié, tranches datées, carence, FIFO, frais de
reconversion en points de base, conservation stricte. CLI `currency-demo` + métriques JSON
versionnées. Kani sur les helpers purs, Proptest sur l'état concret.

Avantages : ne change ni `StateContent` ni les `state_root`/métriques énergie existants ;
isole le domaine monnaie ; respecte les règles P1 (entiers, `checked_*`, `#![forbid(unsafe_code)]`).
Limite assumée : pas encore de branchement BFT/`PayloadApplier` pour la monnaie en P1 —
c'est un socle « mode test » (site isolé / ONG).

### B. Étendre `maillon-state::StateContent` — rejeté

Ajouter les comptes/tranches monnaie dans l'état énergie change `state_root` de tous les
scénarios existants et mélange deux domaines. Coût de migration des métriques et risque de
régression sur la preuve d'identité Site Isolé ↔ Village BFT.

### C. Porter toute l'économie P0 (quotas mensuels, trésorerie complète, labels) — rejeté

P1 demande explicitement un **socle** (portefeuille simple, transactions signées, tranches
datées / carence de base) en mode test. Quotas mensuels et traçabilité sont P2.

## Décisions de conception (monnaie locale)

- **Unité** : micro-MDS entières (`Units(u64)`), 1 MDS = 1 000 000 unités (6 décimales), comme P0.
- **Rôles** : `Citizen`, `Merchant`, `Association`. Seuls les comptes `Association`
  (trésorerie/émetteur ONG) peuvent émettre (`Mint`).
- **Transaction** : `TxBody { from, kind, created_at_ms, nonce }` +
  `signature ML-DSA-65`, domaine `le-maillon/currency-tx/v1`. `tx_id = hex(BLAKE3(
  domaine tx-id || encodage canonique du corps))` — hash sans cercle (la signature et le
  `tx_id` ne sont pas dans le corps signé). Vérification contre la clé publique enregistrée
  du compte `from`.
- **Types de transaction** : `Mint { to, amount, lock_duration_ms }` (crée une tranche datée
  pour `to`), `Transfer { to, amount }` (paiement local, autorisé même avant déblocage,
  métadonnées de tranche conservées), `Reconvert { amount }` (n'utilise que les tranches
  débloquées `unlock_at_ms <= now_ms`, frais `floor(amount * fee_bps / 10_000)`, sans euros
  réels : seuls des compteurs simulés bougent).
- **Nonce** : séquentiel par compte à partir de 0 ; une transaction est acceptée ssi
  `nonce == next_nonce`, puis incrémenté. Rejeu => `NonceMismatch`.
- **Tranches / FIFO** : ordre `(unlock_at_ms, minted_at_ms, id)`. Découpe partielle
  autorisée : la partie dépensée conserve l'identifiant source (listée dans
  `spent_tranche_ids`), le reliquat reste chez l'émetteur avec l'identifiant
  `"{ancien_id}:rest:{tx_id}"` et les mêmes métadonnées ; le destinataire reçoit des tranches
  `"{tx_id}:out:{index}"` avec les métadonnées d'origine.
- **Conservation** : `minted_total == Σ soldes + burned_total` à tout instant ; la
  reconversion brûle le montant brut, `fees_total` accumule les frais, `simulated_exit_total`
  le net. `check_conservation()` vérifie l'invariant.
- **Atomicité** : `apply_tx` travaille sur un clone (staging) et ne commit qu'en cas de succès
  complet — tout rejet laisse `ledger_root` strictement inchangé.
- **Helpers purs** : `mul_bps(amount, bps)` (frais exact ou `Overflow`/`InvalidFeeBps` — couvert par
  tests unitaires + Proptest, PAS par Kani : la multiplication 64×64 symbolique sature CBMC),
  `carence_gate(amount, total, unlocked)` (table de décision exacte, Kani),
  `unlock_time(created_at_ms, lock_duration_ms)` (durée négative refusée, addition vérifiée, Kani),
  `net_amount(amount, fee)` (soustraction vérifiée, Kani).
- **Scénario `currency_ong`** : déterministe (graines fixes), 8 comptes (1 association,
  5 citoyens, 2 commerçants), 5 émissions de 20 MDS avec carence 30 jours, 5 paiements
  locaux avant déblocage (acceptés), 1 reconversion anticipée (refusée `LockedBalance`),
  horloge simulée avancée de 30 jours + 1 ms, 1 reconversion de 12,5 MDS à 3 % acceptée
  (`fee = 375 000`, `net = 12 125 000` — vecteur P0). Métriques JSON déterministes
  (aucune durée) versionnées dans `metrics/currency-ong.json`.

## Décisions de conception (matériaux terrain)

- **Compteur** : comparatif impulsion/reed, Modbus RTU/TCP, TIC téléinfo, capteur ouvert
  I2C/SPI ; recommandation : compteur à impulsion (opto-coupleur sur LED pulse) ou TIC
  lorsque le compteur ENEDIS le permet, avec boîtier passerelle ESP32-S3 ; interface
  d'extension Modbus RTU RS-485.
- **Stockage clé ML-DSA-65** : clé étendue = 4032 o, graine 32 o. Les secure elements
  classiques (ATECC608B, SE050) ne supportent pas ML-DSA-65 : recommandation
  ESP32-S3 (Secure Boot v2 + flash encryption AES-XTS + graine scellée dérivée d'eFuse/OTP,
  aucune clé en clair sur le bus) ou carte Linux (CM4 + TPM 2.0 + dm-crypt) ; jamais de clé
  privée en clair dans un fichier non chiffré.
- **Antenne** : maillage Wi-Fi 2,4 GHz (Mesh) ; antenne omnidirectionnelle 8–9 dBi sur mât
  pour les nœuds village, antenne directionnelle 12–15 dBi (Yagi/panneau) pour le lien
  passerelle long ; calcul de budget de liaison et portée indicatif ; alimentation solaire.

## Livrables documentaires terrain

- `docs/P1_MATERIAUX_TERRAIN.md` — spécification matérielle (compteur, boîtier, clé, antenne,
  BOM indicative, contraintes terrain).
- `docs/terrain/fiche-micro-reseau-energie.md` — fiche 1 page pour entretiens micro-réseau.
- `docs/terrain/fiche-monnaie-locale-ong.md` — fiche 1 page pour entretiens monnaie locale/ONG.

## Ce qui reste au constructeur

Détail des fichiers, signatures exactes, tests et commandes : voir
`docs/superpowers/plans/2026-12-29-le-maillon-p1-closure.md`.