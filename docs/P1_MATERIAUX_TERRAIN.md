# P1 — Spécification matérielle terrain (micro-réseau énergie + monnaie locale)

**Date** : 2026-12-29 — **Statut** : POC à valider terrain (entretiens Flo).
**Portée** : matériel d'un site isolé / village avec 4–7 nœuds BFT, comptage
d'énergie signé et boîtier passerelle porteur de la clé post-quantique
ML-DSA-65. Aucun engagement fournisseur : ordres de grandeur en € HT.

## 1. Exigences terrain

| Exigence | Détail |
|---|---|
| Topologie | village 4–7 nœuds BFT (consensus Malachite 0.5.0, quorum ⌈2n/3⌉+1) |
| Alimentation | discontinue : solaire + batterie, coupures fréquentes (resync prévu par le noyau) |
| Réseau | Wi-Fi Mesh 2,4 GHz (pas d'infrastructure filaire fiable) |
| Étanchéité | IP54 minimum, IP65 pour les boîtiers extérieurs (mât, compteur) |
| Anti-falsification des relevés | signature ML-DSA-65 par compteur, séquence `meter_seq` strictement croissante (anti-rejeu), digest BLAKE3 idempotent |
| Clé post-quantique | ML-DSA-65 (FIPS 204) : signature **3 309 o**, clé publique **1 952 o**, clé secrète étendue **4 032 o**, graine **32 o** |
| Contraintes calcul | pas de flottant, arithmétique entière vérifiée (`checked_*`) ; signatures ML-DSA côté passerelle (ESP32-S3 : ~0,3 ms/signature 65... à valider, cf. §3) |

## 2. Choix du compteur

| Option | Coût unitaire | Précision | Disponibilité | Intégration | Risques |
|---|---|---|---|---|---|
| Impulsion / reed (LED pulse, opto-coupleur) | 10–40 € | Wh (1 imp = 0,5–10 Wh) | très bonne, universelle | GPIO + compteur logiciel | impulsions manquées sous coupure (à compenser : horodatage + re-scan) |
| Modbus RTU (RS-485) | 60–150 € | Wh exact (registres) | bonne (compteurs industriels) | UART RS-485 + CRC | câblage bus, adresse fixe par compteur |
| Modbus TCP | 120–300 € | Wh exact | moyenne (hors budget village) | Ethernet (poids réseau) | coût, consommation |
| TIC téléinfo (ENEDIS) | 0–30 € (récup. Linky) | Wh/VA officiel | France uniquement | UART 1200/9600 bps | dispo hors France, format legacy à parser |
| Capteur ouvert I2C/SPI (INA226 + shunt, PZEM-004T) | 5–20 € | Wh approx. | très bonne | I2C/SPI direct | calibrage, précision limitée gros courants |

**Recommandation** : compteur à **impulsion opto-isolée (LED pulse)** en
standard (pas cher, universel, isolé galvaniquement), **TIC** lorsque le
compteur ENEDIS le permet, extension **RS-485 Modbus** pour les compteurs
industriels. Précision d'horodatage : chaque impulsion est horodatée à la
seconde près par la passerelle (RTC + resync NTP/BFT) ; l'anti-rejeu repose
sur `meter_seq` strictement croissante par compteur — un relevé rejoué est
ignoré (digest identique) ou rejeté (digest différent).

## 3. Boîtier et stockage de la clé ML-DSA-65

| Option | Sécurité clé | Coût | Verdict |
|---|---|---|---|
| ESP32-S3 : Secure Boot v2 + flash chiffrée AES-XTS + graine dérivée eFuse | graine 32 o scellée, jamais en clair sur le bus | 8–15 € | **retenu** |
| MCU + TPM 2.0 discret | bonne mais TPM sans ML-DSA natif (sign logiciel) | 25–60 € | variante possible |
| Linux SBC CM4 + dm-crypt + TPM 2.0 | bonne (OS durci) | 80–150 € | passerelle principale uniquement (poids/consommation) |
| Secure element ATECC608B / SE050 | ECDSA/ECC **uniquement** : incompatible ML-DSA-65 | 5–10 € | **écarté explicitement** |

**Recommandation** : ESP32-S3 + graine ML-DSA-65 scellée en eFuse/OTP (ou
flash chiffrée AES-XTS dérivée d'eFuse), **jamais de clé privée en clair** :

- provisioning **usine** : génération de la graine, injection eFuse,
  enregistrement de la clé publique (1 952 o) dans le registre des compteurs
  de confiance ; la graine ne ressort jamais du boîtier ;
- remplacement / rotation de clé de compteur : procédure transactionnelle
  de rotation (`V_old` → `V_new`, cf. rotation de validateur P1) — le
  compteur signe sa demande de re-clé avec l'ancienne clé, la passerelle
  commit la nouvelle clé publique à une hauteur d'epoch précise ;
- journal d'audit local append-only (haché BLAKE3, rejeu à froid) des
  événements de provisioning, rotations et tentatives invalides.

## 4. Antenne et réseau

- **Maillage Wi-Fi 2,4 GHz** : chaque nœud est relais ; 4–7 nœuds BFT
  couvrent un village dense ;
- **omnidirectionnelle 8–9 dBi sur mât** (3–6 m) pour les nœuds village ;
- **directionnelle 12–15 dBi** (Yagi/panneau) pour le lien passerelle long
  (> 1 km) ;
- budget de liaison indicatif : émission 20 dBm, sensibilité −90 dBm,
  affaiblissement en espace libre ≈ 100 dB à 1 km sur 2,4 GHz → marge
  ≈ 10 dB à 1 km avec antennes 8+12 dBi (hors pertes câble/Fresnel) —
  à valider par mesure terrain ;
- alimentation : panneau solaire 20–50 Wc + batterie LiFePO4 12 V 20–50 Ah
  par nœud passif ; passerelle 50–100 Wc + 50 Ah (signatures ML-DSA +
  radio) ;
- étanchéité IP65 sur mât, connecteurs N/SMA étanches, parafoudre.

## 5. BOM indicatif (€ HT, ordres de grandeur)

| Composant | Q1 | Q5 (village) | Prix unitaire |
|---|---|---|---|
| ESP32-S3 devkit (boîtier passerelle/compteur) | 1 | 5 | 12 € |
| Compteur impulsion opto-isolée | 1 | 5 | 25 € |
| Antenne omni 9 dBi + mât + câble | 1 | 5 | 35 € |
| Antenne directionnelle 14 dBi (lien long) | 1 | 2 | 45 € |
| Panneau 50 Wc + régulateur | 1 | 5 | 60 € |
| Batterie LiFePO4 12 V 50 Ah | 1 | 5 | 150 € |
| Boîtier IP65 + presse-étoupes + parasurtenseur | 1 | 5 | 30 € |
| RS-485 (extension industrielle, option) | 1 | 2 | 15 € |
| RTC + carte SD (journal d'audit local) | 1 | 5 | 10 € |
| **Total indicatif** | **≈ 380 €** | **≈ 1 860 €** | — |

## 6. Points ouverts / à valider avec Flo

1. Entretiens terrain (10–15 acteurs) : cadrage réel des distances, des
   coupures et du budget ;
2. cadrage juridique (responsabilité du comptage, données personnelles,
   monnaie locale — cf. fiche `fiche-monnaie-locale-ong.md`) ;
3. choix fournisseur / sourcing local, durabilité des batteries ;
4. validation de la marge radio réelle (mesure à 1 km + obstructions) ;
5. procédure de rotation de clé acceptée par les acteurs terrain ;
6. BFT 4–7 nœuds : who hosts the gateway nodes (ONG vs habitants).
