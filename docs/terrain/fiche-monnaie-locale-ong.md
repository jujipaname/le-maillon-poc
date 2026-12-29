# Fiche terrain — Monnaie locale d'ONG (Le Maillon, mode test)

**Public cible** : association de monnaie locale, ONG, trésorerie
associative. Fiche d'entretien 1 page (clôture P1, 2026-12-29).

> **Important** : Le Maillon fonctionne ici en **mode test — aucun euro
> réel n'est en circulation**. Tout cadrage juridique (émission, statut de
> la monnaie, données personnelles) est requis **avant** toute mise en
> circulation réelle ; c'est un prérequis explicite du chantier.

## Ce que Le Maillon apporte (5 lignes)

Un portefeuille simple et vérifiable pour une monnaie locale d'association :
l'ONG (rôle « Association ») émet des unités à des membres avec une période
de carence (par ex. 30 jours), les membres paient localement entre eux même
pendant la carence, et la reconversion (sortie vers l'extérieur) n'est
possible qu'après déblocage, avec des frais fixes en points de base.
Toutes les transactions sont signées (post-quantique ML-DSA-65) et le grand
livre est auditable par tous : total émis = soldes + brûlé, à tout instant.

## Comment ça marche, sans jargon (5 lignes)

1. L'association émet N unités à un membre : la somme est datée et
   débloquée seulement après la période de carence choisie.
2. Le membre paie un commerçant local **dès la réception** : le paiement
   garde la date de déblocage d'origine (pas de contournement de carence).
3. Le commerçant peut payer à son tour, ou reconvertir après déblocage :
   les frais (par ex. 3 %) sont exacts, calculés en entiers.
4. Une sortie anticipée de fonds bloqués est **refusée** — c'est vérifié
   par des preuves formelles (Kani) et des tests aléatoires (proptest).
5. Un résumé JSON du scénario (émis, brûlé, frais, soldes, racine du livre)
   sert de preuve de fonctionnement, régénérable à l'identique à la demande
   (`maillon currency-demo`).

## Ce que l'association doit fournir

1. Les **rôles** : qui émet (trésorerie), qui sont les commerçants
   accepteurs, qui sont les membres « citoyens » ;
2. La **durée de carence** souhaitée par catégorie (30 jours en défaut) ;
3. Les **frais de reconversion** (300 bps = 3 % en défaut, vecteur P0 :
   12,5 MDS reconvertis → 375 000 de frais, 12 125 000 nets) ;
4. Le volume et la cadence d'émission attendus ;
5. Un nom pour l'unité et les règles sociales d'usage (limites, etc.).

## Questions d'entretien

1. Comment fonctionne aujourd'hui l'émission et la collecte de votre
   monnaie locale (carnet, tableur, logiciel) ? Qui peut y toucher ?
2. Quelle durée de carence vous paraît juste, et pourquoi ? Comment la
   gérez-vous aujourd'hui (reboursement anticipé possible ?) ?
3. Quels commerces acceptent la monnaie et quelles sont les frictions de
   paiement (verrerie, chèques, appli) ?
4. Comment calculez-vous et prélevez-vous vos frais actuels ? Ont-ils déjà
   causé des litiges ?
5. Quelles sont vos règles anti-fraude et qui audite les comptes
   aujourd'hui ?
6. Quel volume mensuel d'échanges (nombre de transactions, montant) ?
7. Quelles données personnelles manipulez-vous et quelles contraintes
   (RGPD) vous inquiètent le plus ?
8. Si la monnaie devenait numérique et vérifiable, qu'est-ce qui vous
   ferait dire que c'est un succès ?

## Critères de stop (signaux négatifs clairs)

- Volonté d'utiliser le socle pour des **euros réels sans cadrage
  juridique** (arrêt immédiat du chantier tant que le cadre n'est pas
  établi) ;
- Règles d'émission/carence non stabilisées (aucune règle à modéliser) ;
- Refus de tout registre partagé/auditable par les membres ;
- Volume trop faible pour justifier un déploiement (1 transaction/mois).

## Prochaine étape et contact

Entretien de 45 min avec la trésorerie ; puis un pilote **mode test** avec
le scénario `currency_ong` (8 comptes, carence 30 jours, reconversion à 3 %)
et ses métriques JSON comme support de démonstration. Contact : Flo
(projet Le Maillon — `docs/P1_MATERIAUX_TERRAIN.md` pour le matériel,
`maillon-core/README.md` § monnaie locale pour le socle logiciel).
