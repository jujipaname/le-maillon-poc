# Fiche terrain — Micro-réseau énergie sur site isolé (Le Maillon)

**Public cible** : gestionnaire de micro-réseau, association d'électrification
rurale, ONG énergie. Fiche d'entretien 1 page (clôture P1, 2026-12-29).

## Ce que Le Maillon apporte (5 lignes)

Le Maillon est un registre d'énergie **déterministe et vérifiable** pour un
village hors réseau : chaque compteur signe ses relevés (post-quantique
ML-DSA-65), un petit comité de 4–7 boîtiers se met d'accord sans serveur
central (consensus BFT Malachite) et chaque facturation ou échange
producteur/consommateur est auditable par tous, même après une coupure.
Aucun cloud, aucune connexion internet permanente : le réseau fonctionne
en Wi-Fi local. La preuve de comptage ne peut être ni falsifiée ni rejouée.

## Comment ça marche, sans jargon (5 lignes)

1. Chaque compteur pousse son relevé (Wh produits/consommés) au boîtier
   local, signé et numéroté pour empêcher toute falsification ou rejeu.
2. Les 4–7 boîtiers échangent et votent ; dès qu'une majorité est d'accord,
   le lot d'énergie est « scellé » (empreinte vérifiable).
3. Les totaux (produit / consommé / stocké) restent exacts et vérifiables
   après chaque coupure et redémarrage (conservation stricte prouvée par tests).
4. Un faux relevé ou un lot altéré est rejeté sans toucher l'état.
5. Un résumé des mesures (métriques JSON) sert de preuve de fonctionnement.

## Prérequis matériels

- **Compteur** : impulsion opto-isolée (LED pulse) en standard ; TIC
  téléinfo (Linky) si disponible ; RS-485 Modbus pour compteurs
  industriels (cf. `../P1_MATERIAUX_TERRAIN.md` §2) ;
- **Passerelle** : boîtier ESP32-S3 (graine de clé scellée, jamais de clé
  privée en clair) par nœud, alimentation solaire + batterie ;
- **Réseau** : Wi-Fi mesh 2,4 GHz, antenne omni 8–9 dBi sur mât (nœuds
  village) et directionnelle 12–15 dBi pour le lien long.

## Ce que le porteur de projet doit fournir

1. Nombre de compteurs et de points de mesure (producteurs/consommateurs) ;
2. Le profil de coupures (fréquence, durée) et la disponibilité solaire ;
3. Le site d'implantation des boîtiers (mât, hauteur, câblage possible ?) ;
4. Qui héberge et administre les nœuds (ONG vs habitants) ;
5. Une estimation des distances entre nœuds (lien radio à valider).

## Questions d'entretien

1. Combien de compteurs et de points de mesure aujourd'hui ? Le relevé
   actuel est-il manuel, papier, informatisé ?
2. Qui relève, à quelle fréquence, et quel est le coût de ce relevé ?
3. Quels sont les litiges typiques (comptage contesté, répartition des
   pertes, facturation) et comment sont-ils tranchés aujourd'hui ?
4. À quelle fréquence les coupures arrivent-elles et comment le système
   actuel survit-il à une coupure (perte de données ?) ?
5. Le village a-t-il déjà du Wi-Fi ou un réseau local ? Quelle portée
   réelle entre les points les plus éloignés ?
6. Qui paierait / gérerait les boîtiers, et qui a le droit de les ouvrir ?
7. Y a-t-il des contraintes réglementaires locales sur le comptage et les
   données des habitants ?

## Critères de stop (signaux négatifs clairs)

- Pas de compteur compatible (ni impulsion, ni TIC, ni Modbus) et
  impossibilité d'en installer ;
- Inscription des données dans un registre partagé refusée par la
  communauté ou interdite localement ;
- Aucun acteur local accepté pour héberger/maintenir les boîtiers ;
- Précision du comptage jugée insuffisante par les usagers eux-mêmes.

## Prochaine étape et contact

Entretien de 45 min avec le gestionnaire + visite d'un nœud ; puis un pilote
1 compteur + 1 boîtier en mode « Site Isolé » (un seul processus, journal
vérifiable à froid). Contact : Flo (projet Le Maillon, POC —
`docs/PLAN_P1_CORE_ENERGY.md`, specification matérielle :
`docs/P1_MATERIAUX_TERRAIN.md`).
