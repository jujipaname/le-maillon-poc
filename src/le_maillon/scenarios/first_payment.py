"""Premier paiement MDS finalisé, prouvé, archivé et repris sans rejeu."""

from __future__ import annotations

import hmac
import itertools
import time
from collections.abc import Sequence
from dataclasses import dataclass, replace

from le_maillon.config import SimulatorConfig
from le_maillon.crypto.merkle import merkle_proof
from le_maillon.crypto.reed_solomon import encode_proof
from le_maillon.domain.ledger import Ledger
from le_maillon.domain.models import (
    PUBLIC_KEY_BYTES,
    SIGNATURE_BYTES,
    Block,
    BlockHeader,
    BlockProposal,
    Checkpoint,
    LedgerState,
    LightProof,
    ProofBundle,
    ProofFragment,
    ScenarioResult,
    Transaction,
    TreasuryEntry,
)
from le_maillon.network.consensus import ConsensusConflictError, sign_vote
from le_maillon.network.light_client import LightClient
from le_maillon.network.simulator import NetworkSimulator, RunStateError
from le_maillon.storage.active_node import PrunedBlockError
from le_maillon.storage.archive import ArchiveIntegrityError
from le_maillon.util.ids import (
    compute_block_hash,
    compute_checkpoint_target_hash,
    compute_state_root,
    compute_transactions_root,
    compute_tx_id,
    decode_block,
    encode_account_leaf,
    encode_block,
    encode_block_proposal,
    encode_light_proof,
    state_leaves,
)

_CANONICAL_NAME = "first_payment"
_PROOF_K = 3
_PROOF_M = 4
_ZERO_HASH = b"\x00" * 32
_DEMO_SPECS = (
    (0, "mint", "association-demo", "citizen-demo", "mint", 100_000_000),
    (1, "b2c", "citizen-demo", "merchant-demo", "B2C", 12_500_000),
    (2, "b2b", "merchant-demo", "supplier-demo", "B2B", 5_000_000),
)


@dataclass(frozen=True)
class FinalizedProposal:
    """Bloc persisté et événements effectivement émis par sa finalisation."""

    block: Block
    events: tuple[str, ...]
    light_proof: LightProof | None = None
    proof_bundle: ProofBundle | None = None


@dataclass(frozen=True)
class DemoFundsResult:
    """Les trois paiements de démonstration et leur preuve B2B autoportante."""

    mint: Transaction
    b2c: Transaction
    b2b: Transaction
    blocks: tuple[Block, Block, Block]
    light_proof: LightProof
    proof_bundle: ProofBundle
    events: tuple[str, ...]

    @property
    def fragments(self) -> tuple[ProofFragment, ...]:
        return self.proof_bundle.fragments


@dataclass
class _DemoProgress:
    """Transactions et finalisations conservés entre deux reprises actives."""

    mint: Transaction
    b2c: Transaction
    b2b: Transaction
    finalized: dict[int, FinalizedProposal]


def _run_for(simulator: NetworkSimulator, run_id: str | None):
    run = simulator._current
    if run_id is not None and run_id != run.run_id:
        raise RunStateError("run_id obsolète")
    if not run.accepting:
        raise RunStateError("run en transition")
    return run


def _validate_transaction(simulator: NetworkSimulator, tx: Transaction) -> None:
    if not isinstance(tx, Transaction):
        raise ValueError("Transaction attendue")
    info = simulator.backend.info
    if (
        info.public_key_bytes != PUBLIC_KEY_BYTES
        or info.signature_bytes != SIGNATURE_BYTES
    ):
        raise ValueError("backend crypto avec des longueurs ML-DSA-65 incohérentes")
    if type(tx.public_key) is not bytes or len(tx.public_key) != PUBLIC_KEY_BYTES:
        raise ValueError(f"public_key doit être bytes({PUBLIC_KEY_BYTES})")
    if type(tx.signature) is not bytes or len(tx.signature) != SIGNATURE_BYTES:
        raise ValueError(f"signature doit être bytes({SIGNATURE_BYTES})")
    if type(tx.sender) is not str:
        raise ValueError("expéditeur invalide")
    expected_key = simulator.account_public_keys.get(tx.sender)
    if expected_key is None or not hmac.compare_digest(tx.public_key, expected_key):
        raise ValueError("clé publique étrangère à l'expéditeur")
    try:
        if compute_tx_id(tx) != tx.tx_id:
            raise ValueError("tx_id incohérent")
        payload = tx.canonical_payload()
    except Exception as exc:
        raise ValueError(f"transaction canonique invalide: {exc}") from exc
    try:
        verified = simulator.backend.verify(
            tx.public_key, payload, tx.signature
        )
    except Exception as exc:
        raise ValueError(f"vérification signature impossible: {exc}") from exc
    if verified is not True:
        raise ValueError("signature invalide")


def _read_optional_block(storage, height: int) -> Block | None:
    try:
        return storage.read_block(height)
    except PrunedBlockError as exc:
        raise ValueError(
            f"bloc {height} purgé du stockage actif : reprise incohérente"
        ) from exc
    except KeyError:
        return None


def _checkpoint_required(run, height: int) -> bool:
    interval = run.config.pruning.checkpoint_interval
    return height > 0 and height % interval == 0


def _validate_existing_checkpoint(run, block: Block) -> None:
    height = block.proposal.header.height
    checkpoint = block.checkpoint
    if not _checkpoint_required(run, height):
        return
    if checkpoint is None:
        raise ValueError(f"checkpoint requis absent à la hauteur {height}")
    block_hash = compute_block_hash(block.proposal)
    if (
        checkpoint.height != height
        or checkpoint.block_hash != block_hash
        or checkpoint.state_root != block.proposal.header.state_root
    ):
        raise ValueError(f"checkpoint requis incohérent à la hauteur {height}")


def _proof_for_state(
    header: BlockHeader,
    transactions: tuple[Transaction, ...],
    state: LedgerState,
    target_tx_id: str,
) -> tuple[LightProof, ProofBundle]:
    matches = [
        index
        for index, tx in enumerate(transactions)
        if tx.tx_id == target_tx_id
    ]
    if len(matches) != 1:
        raise ValueError("transaction cible LightProof absente ou dupliquée")
    target_index = matches[0]
    target_tx = transactions[target_index]
    leaves = state_leaves(state)
    account_indexes = [
        index
        for index, account in enumerate(
            sorted(state.accounts, key=lambda item: item.account_id)
        )
        if account.account_id == target_tx.sender
    ]
    if len(account_indexes) != 1:
        raise ValueError("compte émetteur absent de l'état à prouver")
    account_index = account_indexes[0]
    expected_leaf = encode_account_leaf(
        sorted(state.accounts, key=lambda item: item.account_id)[account_index]
    )
    if leaves[account_index] != expected_leaf:
        raise ValueError("feuille de compte LightProof incohérente")
    proof = LightProof(
        header=header,
        target_tx=target_tx,
        tx_merkle_proof=merkle_proof(
            tuple(tx.canonical_payload() for tx in transactions),
            target_index,
        ),
        state_merkle_proof=merkle_proof(leaves, account_index),
    )
    bundle = encode_proof(
        encode_light_proof(proof), k=_PROOF_K, m=_PROOF_M
    )
    return proof, bundle


def _rebuild_existing_proof(
    simulator: NetworkSimulator,
    block: Block,
    target_tx_id: str,
) -> tuple[LightProof, ProofBundle]:
    node_ids = [node.node_id for node in simulator.nodes if node.healthy]
    if not node_ids:
        raise ValueError("aucun ledger sain pour reconstruire la preuve")
    ledger = simulator.ledger_for(node_ids[0])
    state = ledger.snapshot()
    if compute_state_root(state) != block.proposal.header.state_root:
        raise ValueError(
            "état courant différent de l'état du bloc existant : preuve non rejouable"
        )
    proof, bundle = _proof_for_state(
        block.proposal.header,
        block.proposal.transactions,
        state,
        target_tx_id,
    )
    if bundle.manifest != block.proposal.proof_manifest:
        raise ValueError(
            "manifeste du bloc existant différent de la preuve reconstruite"
        )
    return proof, bundle


def _existing_finalized(
    simulator: NetworkSimulator,
    run,
    transactions: tuple[Transaction, ...],
    *,
    height: int,
    proof_target_tx_id: str | None,
) -> FinalizedProposal | None:
    stored = {
        node_id: _read_optional_block(storage, height)
        for node_id, storage in run.active_storages.items()
    }
    present = [block for block in stored.values() if block is not None]
    if not present:
        return None
    if len(present) != len(stored):
        raise ConsensusConflictError(
            f"présence mixte du bloc à la hauteur {height} : reprise refusée"
        )
    first = present[0]
    expected_ids = tuple(tx.tx_id for tx in transactions)
    for block in present:
        if block.proposal.header.height != height:
            raise ConsensusConflictError("hauteur du bloc existant incohérente")
        if tuple(tx.tx_id for tx in block.proposal.transactions) != expected_ids:
            raise ConsensusConflictError(
                "transactions du bloc existant différentes"
            )
        if block.proposal.transactions != transactions:
            raise ConsensusConflictError(
                "enveloppes signées du bloc existant différentes"
            )
        if block.proposal != first.proposal:
            raise ConsensusConflictError(
                "proposition divergente dans les blocs existants"
            )
        _validate_existing_checkpoint(run, block)
    proof = None
    bundle = None
    if proof_target_tx_id is not None:
        proof, bundle = _rebuild_existing_proof(
            simulator, first, proof_target_tx_id
        )
    return FinalizedProposal(
        block=first,
        events=(),
        light_proof=proof,
        proof_bundle=bundle,
    )


def _entry_key(entry: TreasuryEntry) -> tuple[int, int, str, str]:
    return (
        entry.block_height,
        entry.month_index,
        entry.kind,
        entry.entry_id,
    )


def _verify_light_proof(block: Block, bundle: ProofBundle) -> None:
    manifest = block.proposal.proof_manifest
    if manifest is None or manifest != bundle.manifest:
        raise ValueError("manifeste LightProof absent ou divergent")
    for fragments in itertools.combinations(bundle.fragments, _PROOF_K):
        result = LightClient.verify(block, manifest, fragments)
        if not result.accepted or result.event != "PAYMENT_ACCEPTED":
            raise ValueError(f"LightProof refusée avant vote: {result.reason}")


async def finalize_proposal(
    simulator: NetworkSimulator,
    transactions: Sequence[Transaction],
    *,
    height: int | None = None,
    proof_target_tx_id: str | None = None,
    run_id: str | None = None,
    proposition_ns: int | None = None,
) -> FinalizedProposal:
    """Finalise sur des forks puis expose atomiquement bloc et ``LedgerState``.

    Les écritures de tous les nœuds sains restent stagées jusqu'aux quorums
    prepare/commit et, si requis, checkpoint. Toute panne avant le commit
    coordonné rollback les stockages et restaure tous les moteurs.
    """
    run = _run_for(simulator, run_id)
    try:
        txs = tuple(transactions)
    except TypeError as exc:
        raise ValueError("transactions doit être itérable") from exc
    for tx in txs:
        _validate_transaction(simulator, tx)
    if len({tx.tx_id for tx in txs}) != len(txs):
        raise ValueError("transaction dupliquée dans la proposition")

    healthy_ids = tuple(node.node_id for node in run.nodes if node.healthy)
    if not healthy_ids:
        raise ValueError("aucun nœud sain participant")
    if height is None:
        height = run.committee.height
    if (
        isinstance(height, bool)
        or not isinstance(height, int)
        or not 0 <= height <= 2**32 - 1
    ):
        raise ValueError("height invalide")

    existing = _existing_finalized(
        simulator,
        run,
        txs,
        height=height,
        proof_target_tx_id=proof_target_tx_id,
    )
    if existing is not None:
        return existing

    if proposition_ns is None:
        proposition_ns = simulator._finalization_started(run.run_id)
    engines = {node_id: run.consensuses[node_id] for node_id in healthy_ids}
    committees = {engine.committee for engine in engines.values()}
    if len(committees) != 1:
        raise ConsensusConflictError(
            "comités sains divergents avant finalisation"
        )
    committee = engines[healthy_ids[0]].committee
    if committee.height != height:
        raise ValueError(
            f"hauteur du comité {committee.height} différente de {height}"
        )
    if committee.proposer_id not in healthy_ids:
        raise ConsensusConflictError("proposeur du comité non sain")
    voters = tuple(
        node_id for node_id in committee.member_ids if node_id in healthy_ids
    )
    if len(voters) < committee.quorum:
        raise ConsensusConflictError("quorum impossible avec les nœuds sains")

    now_ms = simulator.clock.now_ms()
    if any(tx.created_at_ms != now_ms for tx in txs):
        raise ValueError("created_at_ms doit correspondre à l'horloge du simulateur")
    timestamp = now_ms // 1000
    if not 0 <= timestamp <= 2**32 - 1:
        raise ValueError("timestamp de bloc hors plage u32")

    prepared: list[
        tuple[str, Ledger, BlockProposal, LightProof | None, ProofBundle | None]
    ] = []
    for node_id in healthy_ids:
        storage = run.active_storages[node_id]
        if height == 0:
            previous_hash = _ZERO_HASH
        else:
            previous = _read_optional_block(storage, height - 1)
            if previous is None:
                raise ValueError(f"bloc précédent absent à la hauteur {height - 1}")
            previous_hash = compute_block_hash(previous.proposal)
        fork = run.ledgers[node_id].fork(clock=simulator.clock)
        effects = [fork.apply(tx, block_height=height) for tx in txs]
        header = BlockHeader(
            version=1,
            height=height,
            timestamp=timestamp,
            previous_hash=previous_hash,
            state_root=fork.state_root(),
            transactions_root=compute_transactions_root(txs),
        )
        proof = None
        bundle = None
        if proof_target_tx_id is not None:
            proof, bundle = _proof_for_state(
                header,
                txs,
                fork.snapshot(),
                proof_target_tx_id,
            )
        entries = tuple(
            sorted(
                (
                    entry
                    for effect in effects
                    for entry in effect.treasury_entries
                ),
                key=_entry_key,
            )
        )
        proposal = BlockProposal(
            header=header,
            transactions=txs,
            treasury_entries=entries,
            proof_manifest=bundle.manifest if bundle is not None else None,
        )
        prepared.append((node_id, fork, proposal, proof, bundle))

    first_proposal = prepared[0][2]
    canonical_proposal = encode_block_proposal(first_proposal)
    # Le hash n'est calculé qu'après attachement éventuel du manifeste RS.
    target = compute_block_hash(first_proposal)
    for _, _, proposal, _, _ in prepared[1:]:
        if (
            encode_block_proposal(proposal) != canonical_proposal
            or compute_block_hash(proposal) != target
        ):
            raise ConsensusConflictError(
                "proposition divergente entre les forks : votes refusés"
            )

    first_proof = prepared[0][3]
    first_bundle = prepared[0][4]
    if first_bundle is not None:
        _verify_light_proof(
            Block(
                proposal=first_proposal,
                prepare_votes=(),
                commit_votes=(),
                checkpoint=None,
            ),
            first_bundle,
        )

    snapshots = {
        node_id: engine.capture_snapshot() for node_id, engine in engines.items()
    }
    commits_started = False
    try:
        for node_id in healthy_ids:
            run.active_storages[node_id].defer_block_commits()
        for node_id, fork, proposal, _, _ in prepared:
            engine = engines[node_id]

            def provider(block: Block, *, fork=fork) -> LedgerState:
                if compute_block_hash(block.proposal) != target:
                    raise ValueError("cible du provider différente du bloc finalisé")
                return fork.snapshot()

            engine.set_block_state_provider(provider)
            if engine.propose(committee.proposer_id, proposal) != target:
                raise ValueError("hash de proposition inattendu")

        def broadcast(round_name: str, target_hash: bytes, checkpoint=None) -> None:
            for voter_id in voters:
                vote = sign_vote(
                    simulator.backend,
                    run.validator_keypairs[voter_id],
                    height,
                    round_name,
                    target_hash,
                    voter_id,
                )
                results = simulator.broadcast_vote(
                    vote,
                    sender_node_id=voter_id,
                    group=healthy_ids,
                    proposal=first_proposal if round_name != "checkpoint" else None,
                    checkpoint=checkpoint,
                )
                if set(results) != set(healthy_ids) or any(
                    not result.accepted for result in results.values()
                ):
                    raise ConsensusConflictError(
                        f"vote {round_name} refusé par un nœud"
                    )

        broadcast("prepare", target)
        for node_id, engine in engines.items():
            state = engine.state(height, "prepare", target)
            if not state.prepared or state.valid_votes < state.quorum:
                raise ConsensusConflictError(
                    f"quorum prepare absent sur {node_id}"
                )
        broadcast("commit", target)
        for node_id, engine in engines.items():
            state = engine.state(height, "commit", target)
            if not state.finalized or state.valid_votes < state.quorum:
                raise ConsensusConflictError(
                    f"quorum commit absent sur {node_id}"
                )
            staged = _read_optional_block(run.active_storages[node_id], height)
            if staged is None or compute_block_hash(staged.proposal) != target:
                raise ConsensusConflictError(
                    f"bloc+état non stagé sur {node_id}"
                )

        if _checkpoint_required(run, height):
            checkpoint_target = compute_checkpoint_target_hash(
                height, target, first_proposal.header.state_root
            )
            checkpoint = Checkpoint(
                height=height,
                block_hash=target,
                state_root=first_proposal.header.state_root,
                votes=(),
            )
            broadcast("checkpoint", checkpoint_target, checkpoint)
            for node_id, engine in engines.items():
                state = engine.state(height, "checkpoint", checkpoint_target)
                stored = _read_optional_block(run.active_storages[node_id], height)
                if (
                    not state.finalized
                    or state.valid_votes < state.quorum
                    or stored is None
                    or stored.checkpoint is None
                ):
                    raise ConsensusConflictError(
                        f"checkpoint requis non attaché sur {node_id}"
                    )

        staged_blocks = [
            _read_optional_block(run.active_storages[node_id], height)
            for node_id in healthy_ids
        ]
        if any(block is None for block in staged_blocks):
            raise ConsensusConflictError(
                "bloc stagé absent avant commit coordonné"
            )
        canonical_block = encode_block(staged_blocks[0])
        if any(
            encode_block(block) != canonical_block
            for block in staged_blocks[1:]
        ):
            raise ConsensusConflictError(
                "blocs stagés divergents avant commit coordonné"
            )

        commits_started = True
        for node_id in healthy_ids:
            run.active_storages[node_id].commit_staged_block(height)

        finalized_blocks: list[Block] = []
        for node_id, fork, _, _, _ in prepared:
            engine = engines[node_id]
            if engine.state(height, "commit", target).finalized:
                run.ledgers[node_id] = fork
            block = _read_optional_block(run.active_storages[node_id], height)
            if block is None:
                raise RuntimeError(f"bloc commit absent sur {node_id}")
            finalized_blocks.append(block)

        events = ["PAYMENT_ACCEPTED" for _ in txs]
        next_committees = []
        for node_id in healthy_ids:
            engine = engines[node_id]
            events.extend(engine.drain_events())
            if engine.state(height, "commit", target).finalized:
                next_committees.append(engine.advance_height())
            else:
                next_committees.append(engine.committee)
        if len(set(next_committees)) != 1:
            raise RuntimeError("comités sains divergents après advance_height")
        run.committee = next_committees[0]
        for node_id in healthy_ids:
            engines[node_id].set_block_state_provider(None)
            run.active_storages[node_id].end_deferred_block_commits()
        finalized = FinalizedProposal(
            block=finalized_blocks[0],
            events=tuple(events),
            light_proof=first_proof,
            proof_bundle=first_bundle,
        )
        simulator._finalization_succeeded(
            run.run_id,
            finalized.block,
            proposition_ns,
            time.monotonic_ns(),
            finalized.events,
        )
        return finalized
    except Exception as exc:
        if commits_started:
            # Un commit SQLite déjà réussi ne peut pas être défait proprement.
            # On suspend le run plutôt que d'exposer un faux rollback distribué.
            run.accepting = False
            for node_id in healthy_ids:
                storage = run.active_storages[node_id]
                try:
                    storage.rollback_staged_block(height)
                    storage.end_deferred_block_commits()
                    engines[node_id].set_block_state_provider(None)
                except Exception:
                    pass
            raise RunStateError(
                "échec pendant/après le commit coordonné : run suspendu, "
                "artefacts conservés pour inspection"
            ) from exc
        cleanup_error = None
        for node_id in healthy_ids:
            try:
                storage = run.active_storages[node_id]
                storage.rollback_staged_block(height)
                storage.end_deferred_block_commits()
                engines[node_id].set_block_state_provider(None)
                engines[node_id].restore_snapshot(snapshots[node_id])
            except Exception as restore_exc:  # noqa: BLE001
                cleanup_error = restore_exc
                run.accepting = False
        if cleanup_error is not None:
            raise RunStateError(
                f"échec initial et rollback incomplet : {cleanup_error}"
            ) from exc
        raise


def synchronize_archive(
    simulator: NetworkSimulator,
    blocks: Sequence[Block],
    *,
    run_id: str | None = None,
) -> tuple[Block, ...]:
    """Réplication idempotente, sans rejouer ledger, transactions ni votes."""
    run = _run_for(simulator, run_id)
    candidates = tuple(blocks)
    canonical = []
    for block in candidates:
        if not isinstance(block, Block):
            raise ValueError("Block attendu pour l'archive")
        encoded = encode_block(block)
        if decode_block(encoded) != block:
            raise ValueError("bloc non canonique refusé par l'archive")
        _validate_existing_checkpoint(run, block)
        canonical.append(encoded)
    for previous, block in zip(candidates, candidates[1:]):
        if block.proposal.header.previous_hash != compute_block_hash(
            previous.proposal
        ):
            raise ValueError("chaînage des blocs à archiver invalide")

    archive = run.archive_storage
    missing: list[Block] = []
    # Tous les conflits sont détectés avant la première nouvelle copie. Chaque
    # bloc existant identique est confirmé individuellement pour la telemetry.
    for block, encoded in zip(candidates, canonical, strict=True):
        height = block.proposal.header.height
        try:
            existing = archive.read_block(height)
        except KeyError:
            missing.append(block)
            continue
        if encode_block(existing) != encoded:
            raise ArchiveIntegrityError(
                f"conflit archive à la hauteur {height} : hash/contenu différent"
            )
        simulator._archive_synchronized(run.run_id, (block,))
    for block in missing:
        archive.append_block(block)
        # Un append en échec ne doit jamais rendre son bloc ready.
        simulator._archive_synchronized(run.run_id, (block,))
    return candidates


def _demo_transaction(
    simulator: NetworkSimulator,
    *,
    sender: str,
    recipient: str,
    tx_type: str,
    amount: int,
) -> Transaction:
    keypair = simulator.account_keypairs[sender]
    unsigned = Transaction(
        tx_id="",
        type=tx_type,  # type: ignore[arg-type]
        sender=sender,
        recipient=recipient,
        amount=amount,
        memo=f"first_payment:{tx_type}",
        created_at_ms=simulator.clock.now_ms(),
        lock_duration_ms=(
            simulator.config.economy.lock_duration_days * 86_400_000
        ),
        nonce=1,
        public_key=keypair.public_key,
        signature=b"\x00" * SIGNATURE_BYTES,
        fee_amount=0,
        net_amount=0,
    )
    identified = replace(unsigned, tx_id=compute_tx_id(unsigned))
    signed = replace(
        identified,
        signature=simulator.backend.sign(
            keypair, identified.canonical_payload()
        ),
    )
    _validate_transaction(simulator, signed)
    return signed


async def ensure_demo_funds(
    simulator: NetworkSimulator, *, run_id: str | None = None
) -> DemoFundsResult:
    """Crée les trois paiements une fois, puis ne rejoue que l'archive."""
    run = _run_for(simulator, run_id)
    cached = run.demo_funds
    if cached is not None:
        if not isinstance(cached, DemoFundsResult):
            raise RuntimeError("cache demo_funds de type inattendu")
        synchronize_archive(simulator, cached.blocks, run_id=run_id)
        return cached

    progress = run.demo_progress
    if progress is None:
        created = {
            attribute: _demo_transaction(
                simulator,
                sender=sender,
                recipient=recipient,
                tx_type=tx_type,
                amount=amount,
            )
            for _, attribute, sender, recipient, tx_type, amount in _DEMO_SPECS
        }
        progress = _DemoProgress(**created, finalized={})
        # Conserve les enveloppes avant la première finalisation. Seuls les
        # paiements absents pourront être recréés si l'horloge a avancé.
        run.demo_progress = progress
    elif not isinstance(progress, _DemoProgress):
        raise RuntimeError("cache demo_progress de type inattendu")

    finalized: dict[int, FinalizedProposal] = {}
    for height, attribute, sender, recipient, tx_type, amount in _DEMO_SPECS:
        final = progress.finalized.get(height)
        tx = getattr(progress, attribute)
        if final is None:
            if tx.created_at_ms != simulator.clock.now_ms():
                tx = _demo_transaction(
                    simulator,
                    sender=sender,
                    recipient=recipient,
                    tx_type=tx_type,
                    amount=amount,
                )
                setattr(progress, attribute, tx)
            final = await finalize_proposal(
                simulator,
                (tx,),
                height=height,
                proof_target_tx_id=tx.tx_id if height == 2 else None,
                run_id=run_id,
            )
            progress.finalized[height] = final
        finalized[height] = final

    mint_final = finalized[0]
    b2c_final = finalized[1]
    b2b_final = finalized[2]
    proof = b2b_final.light_proof
    bundle = b2b_final.proof_bundle
    if proof is None or bundle is None:
        proof, bundle = _rebuild_existing_proof(
            simulator, b2b_final.block, progress.b2b.tx_id
        )
    _verify_light_proof(b2b_final.block, bundle)
    events = (
        *mint_final.events,
        *b2c_final.events,
        *b2b_final.events,
        "PQC_VERIFIED",
    )
    demo = DemoFundsResult(
        mint=progress.mint,
        b2c=progress.b2c,
        b2b=progress.b2b,
        blocks=(mint_final.block, b2c_final.block, b2b_final.block),
        light_proof=proof,
        proof_bundle=bundle,
        events=events,
    )
    # Le cache actif précède toute copie archive : une panne ne rejoue rien.
    run.demo_funds = demo
    synchronize_archive(simulator, demo.blocks, run_id=run_id)
    return demo


class FirstPaymentScenario:
    """Scénario public exact ``first_payment``."""

    name = _CANONICAL_NAME
    canonical_name = _CANONICAL_NAME

    async def run(
        self,
        simulator: NetworkSimulator,
        config: SimulatorConfig,
    ) -> ScenarioResult:
        if config.run_id != simulator.run_id:
            raise RunStateError("run_id obsolète")
        demo = await ensure_demo_funds(simulator, run_id=config.run_id)
        ledger = simulator.ledger_for(simulator.nodes[0].node_id)
        state = ledger.snapshot()
        result = {
            "mint": demo.mint,
            "b2c": demo.b2c,
            "b2b": demo.b2b,
            "blocks": demo.blocks,
            "block_hashes": tuple(
                compute_block_hash(block.proposal).hex() for block in demo.blocks
            ),
            "light_proof": demo.light_proof,
            "proof_bundle": demo.proof_bundle,
            "proof_manifest": demo.proof_bundle.manifest,
            "fragments": demo.fragments,
            "events": demo.events,
            "balances": {
                "citizen-demo": ledger.balance("citizen-demo"),
                "merchant-demo": ledger.balance("merchant-demo"),
                "supplier-demo": ledger.balance("supplier-demo"),
            },
            "minted_total": state.minted_total,
            "burned_total": state.burned_total,
            "crypto_mode": simulator.backend.info.mode,
            "crypto_backend": simulator.backend.info.name,
            "crypto_public_key_bytes": simulator.backend.info.public_key_bytes,
            "crypto_signature_bytes": simulator.backend.info.signature_bytes,
        }
        return ScenarioResult(
            scenario_id="",
            requested_name=_CANONICAL_NAME,
            canonical_name=_CANONICAL_NAME,
            status="completed",
            result=result,
        )


__all__ = [
    "DemoFundsResult",
    "FinalizedProposal",
    "FirstPaymentScenario",
    "ensure_demo_funds",
    "finalize_proposal",
    "synchronize_archive",
]
