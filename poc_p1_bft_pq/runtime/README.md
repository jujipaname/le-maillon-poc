# Example channel-based app

> **PoC P1 (Le Maillon)** : cette copie de l'exemple upstream Malachite 0.5.0
> (`examples/channel`, tag `v0.5.0`) est **adaptée à ML-DSA-65 (FIPS 204)** :
> le schéma de signature et le `SigningProvider` (`MlDsa65Provider`) viennent
> de la crate vendorisée `vendor/malachite-signing-mldsa` ; les votes,
> propositions, parties de proposition et extensions sont signés avec des
> signatures de 3309 octets. L'identité réseau libp2p reste Ed25519 (imposée
> par libp2p), dérivée de la graine ML-DSA-65 et ne signe aucun message de
> consensus. Le run réseau réel (4/7 nœuds, 20 blocs, résilience) est automatisé
> dans `tests/network_p1.rs` (cf. le README du PoC racine).

This is an example application using the high-level channel-based interface for interacting with consensus.

For more background on this application, [please read the corresponding tutorial](/docs/tutorials/channels.md) which goes over everything needed to write such an application.

## Run a local testnet

### Prerequisites

Before running the examples, make sure you have the required development environment setup as specified in this [Setup](../../../CONTRIBUTING_CODE.md#setup) section.

### Compile the app

```
$ cargo build
```

### Setup the testnet

Generate configuration and genesis for three nodes using the `testnet` command:

```
$ cargo run -- testnet --nodes 3 --home nodes
```

This will create the configuration for three nodes in the `nodes` folder. Feel free to inspect this folder and look at the generated files.

### Spawn the nodes

```
$ bash spawn.bash --nodes 3 --home nodes
```

If successful, the logs for each node can then be found at `nodes/X/logs/node.log`.

```
$ tail -f nodes/0/logs/node.log
```

Press `Ctrl-C` to stop all the nodes.

