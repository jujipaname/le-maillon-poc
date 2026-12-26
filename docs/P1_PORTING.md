# Portage P1 Rust / Rattle — formats et vecteurs

**P1 hors implémentation.** Ce document fixe les contrats à préserver et les interfaces à remplacer ; il ne contient ni implémentation Rust, ni implémentation Rattle, ni changement métier P0. Les sources faisant autorité sont `src/le_maillon/domain/`, `src/le_maillon/crypto/`, `src/le_maillon/network/`, `src/le_maillon/storage/` et leurs tests.

## Formats canoniques et entiers

La sérialisation binaire versionnée de `domain/serialization.py` préfixe `canonical_bytes(obj)` avec la version **0x01**, suivie du payload canonique. Tous les entiers sont **big-endian**, sans alignement ni padding implicite.

| Type | Largeur | Encodage |
|---|---:|---|
| `u8` | 1 octet | entier non signé 0…255 |
| `u32` | 4 octets | entier non signé, aussi longueurs de `bytes`, chaînes et tableaux |
| `u64` | 8 octets | entier non signé, notamment nonces |
| `i64` | 8 octets | entier signé, notamment montants et timestamps métier |

Les chaînes sont de l’UTF-8 précédées de leur longueur `u32`. Les `bytes` variables et tableaux ont aussi un préfixe `u32` ; les `bytes` fixes n’ont pas de préfixe et leur longueur est validée exactement. Les décodeurs imposent la fin de flux et un ré-encodage strictement identique. Les ordres de tuples et les tris définissant les payloads sont ceux de `domain/models.py` et `util/ids.py`, pas un ordre de sérialisation JSON.

Les montants sont des **entiers à six décimales**, jamais des flottants métier : **1 MDS = 1_000_000 unités de base**. Ils sont bornés par `i64`, avec `INT64_MAX = 9_223_372_036_854_775_807` ; plus de six décimales, dépassement, booléen ou valeur non finie sont refusés. Les pourcentages utilisent des points de base et `mul_bps` applique `floor(amount * bps / 10_000)` avec contrôle de dépassement.

## Séparateurs de domaine

Les domaines empêchent la confusion entre objets et entre feuilles/nœuds. Il faut préserver à la fois leur valeur et leur encodage :

| Usage | Domaine ou préfixe exact | Encodage |
|---|---|---|
| Racine Merkle vide | `le-maillon:empty:v1` | octets bruts, sans NUL ajouté |
| Feuille Merkle | `0x00` | un octet avant la feuille canonique |
| Nœud Merkle | `0x01` | un octet avant `left || right` |
| Fragment | `le-maillon:fragment:v1\x00` | octets bruts avec NUL |
| Compte d’état | `le-maillon:state-account:v1\x00` | octets bruts avec NUL |
| Trésorerie d’état | `le-maillon:state-treasury:v1\x00` | octets bruts avec NUL |
| Usage mensuel | `le-maillon:state-usage:v1\x00` | octets bruts avec NUL |
| Nonce | `le-maillon:state-nonce:v1\x00` | octets bruts avec NUL |
| Totaux | `le-maillon:state-totals:v1\x00` | octets bruts avec NUL |
| Vote signé | `le-maillon:vote-signing:v1` | `encode_str`, donc longueur `u32` + UTF-8 |
| Vote sérialisé | `le-maillon:vote:v1` | `encode_str` |
| Checkpoint | `le-maillon:checkpoint:v1` | `encode_str` |
| Proposition de bloc | `le-maillon:block-proposal:v1` | `encode_str` |
| Bloc complet | `le-maillon:block:v1` | `encode_str` |
| Preuve Merkle | `le-maillon:merkle-proof:v1` | `encode_str` |
| Preuve légère | `le-maillon:light-proof:v1` | `encode_str` |
| Manifeste de preuve | `le-maillon:proof-manifest:v1` | `encode_str` |
| Comité | `le-maillon:committee:v1` | octets bruts dans la sélection déterministe |
| Paire de clés | `le-maillon:keypair:v1\x00` | octets bruts avec NUL |

Une évolution de format ou de domaine exige une nouvelle version explicite et des vecteurs de compatibilité ; aucun renommage silencieux n’est autorisé.

## Vecteurs BLAKE3, Merkle et ML-DSA-65

### BLAKE3 et Merkle

`blake3_digest(data)` est BLAKE3 avec un digest de **32 octets**. Les vecteurs dorés existants de `tests/crypto/test_hashing_merkle.py` sont :

| Vecteur | Entrée | Digest BLAKE3 attendu en hexadécimal |
|---|---|---|
| BLAKE3 vide | `b""` | `af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262` |
| BLAKE3 `abc` | `b"abc"` | `6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85` |
| Merkle vide | `BLAKE3(b"le-maillon:empty:v1")` | `d12304c9b0f107f25a2f5bb8dc6c0b602e93532d066628398ee2078ac22e4ac0` |

Les autres vecteurs à rejouer à l’identique en Rust sont :

- feuille : `BLAKE3(0x00 || canonical_leaf)`, notamment `canonical_leaf = b"canonical-leaf"` ;
- nœud : `BLAKE3(0x01 || left || right)`, avec enfants d’exactement 32 octets, notamment `left = 0x01 × 32` et `right = 0x02 × 32` ;
- arbre `(b"a", b"b", b"c")` : `hash_node(hash_node(h(a), h(b)), h(c))` ; la dernière feuille impaire est **promue**, jamais dupliquée ;
- arbre de cinq feuilles : promotion aux deux niveaux où le nombre est impair, puis concaténation gauche/droite ;
- preuve autoportante : `canonical_leaf`, `index`, `leaf_count`, étapes `left`/`right`/`promoted` et racine ; leur encodage utilise les codes `0`/`1`/`2`. Toute étape surnuméraire, incohérente ou altérée est refusée.

Les racines de transactions et d’état réutilisent ces règles. Les feuilles d’état sont triées selon `state_leaves()` et portent leurs domaines propres.

### ML-DSA-65

| Objet | Taille exacte |
|---|---:|
| Clé publique | **1952 octets** |
| Clé secrète | **4032 octets** |
| Signature | **3309 octets** |

Les vecteurs d’interopérabilité doivent vérifier ces longueurs avant et après sérialisation/relecture, signer un message fixe avec le backend réel FIPS 204, vérifier la signature, refuser une altération du message, de la clé publique ou de la signature et comparer le ré-encodage canonique. La paire sérialisée est `le-maillon:keypair:v1\x00 || public_key || secret_key`. Une clé secrète n’est jamais archivée, journalisée ou commitée.

Le fallback P0 utilise des XOF BLAKE3 étiquetés et des longueurs normalisées, mais reste **simulé et forgeable**. Il ne constitue pas un vecteur de sécurité ML-DSA-65 et ne doit jamais être sélectionné silencieusement quand le backend réel est exigé.

## Hash sans cercle

La règle de **hash sans cercle** interdit qu’un digest inclue son propre champ ou le digest de la trame qui le contient :

- `tx_id` est le BLAKE3 hex du payload canonique signé ; `tx_id` et la signature enveloppe ne sont pas réinjectés dans ce payload.
- Le payload signé d’un vote contient domaine, hauteur, tour, cible, votant et clé publique, mais exclut la signature.
- `compute_block_hash` hache la proposition canonique, pas les votes ni un éventuel checkpoint ; `previous_hash` référence le hash de la proposition précédente.
- La cible de checkpoint est `BLAKE3(encode_u32(height) || block_hash || state_root)`, votes exclus.
- Une trame d’archive est hachée sur `magic || length || canonical`, puis ce digest est ajouté ; il ne se hache pas lui-même.
- À la genèse, `previous_hash` vaut 32 octets nuls. Ensuite les hauteurs sont contiguës et chaque `previous_hash` doit égaler le hash recalculé du bloc précédent.

## Machines prepare/commit/checkpoint

Le quorum est strictement supérieur aux deux tiers : **floor(2*n/3) + 1**. Le comité est figé par hauteur. Un votant honnête ne signe qu’une cible par hauteur et tour ; deux cibles signées constituent une équivocation, journalisée comme fraude, avec exclusion du comité suivant.

| Machine | Transitions et invariants à porter |
|---|---|
| `prepare` | La proposition et sa cible doivent être connues et cohérentes. Les votes signés de membres sont comptés une fois. Au quorum, `prepared_target` est fixé ; une autre cible préparée est refusée. |
| `commit` | Uniquement sur la cible déjà `prepare`. Au quorum, `_append_finalized_block` est appelé avant `finalized_target`/`BLOCK_FINALIZED`, et les garanties de persistance dépendent du stockage/provider/staging détaillés dans la sous-section `Garanties réelles du commit P0`. `advance_height` est refusé sans finalité. |
| `checkpoint` | La cible lie hauteur, hash de bloc et racine d’état, votes exclus. Au quorum, le checkpoint est finalisé ; ses hash doivent correspondre à la proposition pour être attaché au bloc. Il peut être finalisé avant le commit et rester en mémoire jusqu’à son ajout au bloc. |
| `pruning` | Seulement après validation du checkpoint canonique, de son quorum et du header. La purge et son journal sont transactionnels ; l’échec de compactage est explicitement signalé. |

### Garanties réelles du commit P0

- **`_storage is None`** : aucune écriture, finalité seulement en mémoire. Références : `src/le_maillon/network/consensus.py:943-944` et `src/le_maillon/network/consensus.py:899-903`.
- **Stockage sans `block_state_provider`** : `append_block(block)` seul, aucun `LedgerState` écrit. Référence : `src/le_maillon/network/consensus.py:963-965`.
- **Provider présent** : type `LedgerState`, `state_root` et méthode `append_block_with_state` validés, écriture bloc+état dans une transaction. Références : `src/le_maillon/network/consensus.py:966-976` et `src/le_maillon/storage/active_node.py:302-324`.
- **Transaction non stagée** : `COMMIT` dans `append_block_with_state` avant retour, puis finalité. Références : `src/le_maillon/storage/active_node.py:321-324` et `src/le_maillon/network/consensus.py:899-903`.
- **`defer_block_commits`** : `BEGIN IMMEDIATE` et écritures stagées sans `COMMIT`, puis `finalized_target`/`BLOCK_FINALIZED` peuvent être fixés avant le `COMMIT` ou `ROLLBACK` ultérieur du coordinateur. Ne jamais prétendre à une persistance durable avant ce `COMMIT`. Références : `src/le_maillon/storage/active_node.py:314-324`, `src/le_maillon/scenarios/first_payment.py:470-480` et `src/le_maillon/network/consensus.py:899-903`.

Aucun view-change automatique n’est introduit par ce guide.

## Schéma archive, fenêtre active et pruning

### Archive intégrale

Sous `var/runs/<run-id>/archive/`, `blocks.bin` est append-only et `index.db` indexe les hauteurs. Chaque trame `LMB1` contient : magie 4 octets, longueur canonique `u32` big-endian, bloc canonique, digest BLAKE3 de 32 octets, soit **40 octets de surcoût**. La table `blocks(height PRIMARY KEY, offset, length, block_hash)` ne dispense jamais de vérifier magie, longueurs, digest, hauteur contiguë et chaînage.

L’**archive** conserve 100 % des blocs bruts depuis la hauteur 0, transactions, clés publiques, signatures, votes et checkpoints. Elle ne subit aucun pruning et sert à l’audit comme à la resynchronisation.

### Nœud actif et fenêtre de pruning

Sous `var/runs/<run-id>/nodes/<id>/node.db`, le schéma SQLite actif comprend `meta`, `headers`, `transactions`, `votes`, `checkpoints`, `accounts`, `tranches`, `treasury_entries`, `prune_log` et `committees`. Le BLOB canonique complet `meta["block:<height>"]` fait autorité ; les index ne le remplacent pas. Les headers canoniques de 105 octets, l’état courant, les checkpoints et les comités sont conservés.

Après un checkpoint à la hauteur `H`, `purged_through = H - retention_blocks`. Seuls les full BLOBs, transactions et votes `prepare`/`commit` dans cette fenêtre expirée peuvent être purgés du nœud **actif**. Les headers et l’état courant ne sont pas purgés ; l’archive reste intégrale. Les mesures distinguent octets crypto bruts, surcoût du conteneur et tailles réelles des fichiers avant/après.

## Interfaces Rust/Rattle à remplacer

Les noms P1 ci-dessous sont des **cibles de conception**, pas du code existant. Les signatures et formats P0 restent les vecteurs de conformité.

| Interface P0 à remplacer | Contrat à préserver | Interface P1 à spécifier puis implémenter séparément |
|---|---|---|
| `SignatureBackend` | `generate_keypair`, `sign`, `verify`, tailles exactes, mode réel/simulé visible | trait **Rust** de signature ML-DSA-65 et adaptateur de messages **Rattle**, sans fallback silencieux |
| `domain/serialization.py`, `models.py`, `util/ids.py` | version 0x01, big-endian, domaines, tris, décodage strict et hash sans cercle | codecs **Rust** versionnés et fixtures dorés partagés, exposés aux acteurs **Rattle** |
| `ConsensusEngine` | comités figés, quorum, verrous, equivocation, atomicité seulement selon les conditions de persistance de la sous-section `Garanties réelles du commit P0` et événements | machine à états **Rust** pilotée par messages **Rattle** `prepare`/`commit`/`checkpoint` |
| `ActiveNodeStorage` | BLOB autoritaire, transactions, état courant, headers et pruning journalisé | adaptateur de persistance **Rust** et commandes **Rattle** avec les mêmes invariants |
| `ArchiveStorage` | trames `LMB1`, index, chaînage, append/fsync/rollback et lecture intégrale | adaptateur **Rust** d’archive et interface **Rattle** de resynchronisation |
| Télémétrie et scénarios | compteurs, modes crypto, mesures hôte et événements observables | projections **Rust/Rattle** additives, sans changer le contrat HTML P0 implicitement |

Avant toute bascule, produire des fixtures dorés inter-langages pour chaque vecteur ci-dessus, rejouer les tests de consensus/pruning/archive et faire valider séparément le passage P1. Cette tâche ne réalise aucune de ces implémentations.
