"""Scénario ``validator_rotation`` : 7 validateurs (quorum 5), 5 blocs avec
transactions, compromission de ``V7``, transaction d'administration multisig
simulée, epoch suivante ``{V1..V6, V8}`` avec nouvelle clé, rejet des votes
tardifs de ``V7`` et mesure du temps de rotation validateur.

Le quorum n'est jamais codé en dur : il est dérivé de ``floor(2*n/3)+1`` par
``le_maillon.network.committee.required_quorum``. La rotation est effective
après une transaction multisig réellement signée et vérifiée, et la chaîne
continue à la hauteur suivante sans orphelin ni perte de solde.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import replace
from typing import Any

from le_maillon.config import SimulatorConfig
from le_maillon.domain.models import (
    PUBLIC_KEY_BYTES,
    SIGNATURE_BYTES,
    BlockHeader,
    BlockProposal,
    ScenarioResult,
    Transaction,
    Vote,
)
from le_maillon.domain.serialization import (
    encode_fixed_bytes,
    encode_str,
    encode_u32,
)
from le_maillon.network.committee import required_quorum, select_committee
from le_maillon.network.consensus import (
    ConsensusConflictError,
    ConsensusEngine,
    sign_vote,
    vote_signing_payload,
)
from le_maillon.network.node import VirtualNode
from le_maillon.network.simulator import NetworkSimulator
from le_maillon.scenarios.first_payment import (
    _entry_key,
    _validate_transaction,
    finalize_proposal,
    synchronize_archive,
)
from le_maillon.storage.active_node import ActiveNodeStorage
from le_maillon.util.ids import (
    compute_block_hash,
    compute_tx_id,
    compute_transactions_root,
    encode_block,
    encode_block_proposal,
)

_CANONICAL_NAME = "validator_rotation"

_V7 = "rpi-07"
_V8 = "rpi-08"
_ROTATED_IDS = tuple(
    [f"rpi-{index:02d}" for index in range(1, 7)] + [_V8]
)
_PRE_BLOCKS = 5
_POST_BLOCKS = 5
_TX_AMOUNT = 100_000
_DAY_MS = 86_400_000
_CLOCK_STEP_MS = 1_000
_MULTISIG_DOMAIN = "le-maillon:admin-epoch:v1"
_CHECKPOINT_INTERVAL = 5
_RETENTION_BLOCKS = 20
_NODE_COUNT = 7


def _signed_transaction(
    simulator: NetworkSimulator,
    *,
    tx_type: str,
    sender: str,
    recipient: str,
    amount: int,
    nonce: int,
    memo: str,
) -> Transaction:
    keypair = simulator.account_keypairs[sender]
    unsigned = Transaction(
        tx_id="",
        type=tx_type,  # type: ignore[arg-type]
        sender=sender,
        recipient=recipient,
        amount=amount,
        memo=memo,
        created_at_ms=simulator.clock.now_ms(),
        lock_duration_ms=(
            simulator.config.economy.lock_duration_days * _DAY_MS
        ),
        nonce=nonce,
        public_key=keypair.public_key,
        signature=b"\x00" * SIGNATURE_BYTES,
        fee_amount=0,
        net_amount=0,
    )
    identified = replace(unsigned, tx_id=compute_tx_id(unsigned))
    return replace(
        identified,
        signature=simulator.backend.sign(keypair, identified.canonical_payload()),
    )


def _validate_context(simulator: NetworkSimulator, config: SimulatorConfig):
    if config.run_id != simulator.run_id:
        raise ValueError("run_id obsolète")
    if config.node_count != _NODE_COUNT:
        raise ValueError(
            "validator_rotation exige exactement 7 validateurs "
            f"(node_count=7, reçu {config.node_count})"
        )
    if config.pruning.checkpoint_interval != _CHECKPOINT_INTERVAL:
        raise ValueError(
            "checkpoint_interval doit être 5 pour le scénario validator_rotation"
        )
    if config.pruning.retention_blocks != _RETENTION_BLOCKS:
        raise ValueError(
            "retention_blocks doit être 20 pour le scénario validator_rotation"
        )
    run = simulator._current
    if run.committee.height != 0:
        raise ValueError("validator_rotation exige un run neuf à la hauteur 0")
    if any(
        list(storage.iter_blocks())
        for storage in run.active_storages.values()
    ):
        raise ValueError("stockages actifs non vides")
    if list(run.archive_storage.iter_blocks()):
        raise ValueError("archive non vide")
    if sorted(node.node_id for node in run.nodes) != sorted(
        f"rpi-{index:02d}" for index in range(1, 8)
    ):
        raise RuntimeError("identités de validateurs inattendues")
    advance = getattr(simulator.clock, "advance_ms", None)
    if not callable(advance):
        raise RuntimeError("horloge simulée avec advance_ms requise")
    return run, advance


def _reference_node(run) -> str:
    return next(node.node_id for node in run.nodes if node.healthy)


async def _finalize_without_advance(
    simulator: NetworkSimulator,
    transactions: tuple[Transaction, ...],
    *,
    height: int,
    run_id: str,
):
    """Finalise un bloc à ``height`` sans avancer le comité.

    La hauteur suivante reste vierge pour accueillir le comité de l'epoch
    suivante (retrait/ajout de validateurs) sans conflit d'enregistrement.
    Le chemin de coordination reflète ``finalize_proposal`` (staging, quorums
    prepare/commit, commit coordonné, rollback complet en cas d'échec).
    """
    run = simulator._current
    if not run.accepting:
        raise RunStateErrorLike("run en transition")
    if run_id != run.run_id:
        raise ValueError("run_id obsolète")
    txs = tuple(transactions)
    for tx in txs:
        _validate_transaction(simulator, tx)
    if len({tx.tx_id for tx in txs}) != len(txs):
        raise ValueError("transaction dupliquée dans la proposition")
    if height <= 0:
        raise ValueError("la finalisation manuelle exige une hauteur >= 1")
    if height % run.config.pruning.checkpoint_interval == 0:
        raise ValueError(
            "hauteur de checkpoint : utiliser finalize_proposal, pas la "
            "finalisation manuelle de rotation"
        )

    healthy_ids = tuple(node.node_id for node in run.nodes if node.healthy)
    if not healthy_ids:
        raise ValueError("aucun nœud sain participant")
    engines = {node_id: run.consensuses[node_id] for node_id in healthy_ids}
    committees = {engine.committee for engine in engines.values()}
    if len(committees) != 1:
        raise ConsensusConflictError(
            "comités sains divergents avant finalisation"
        )
    committee = next(iter(committees))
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

    prepared: list[tuple[str, Any, BlockProposal]] = []
    for node_id in healthy_ids:
        storage = run.active_storages[node_id]
        previous = storage.read_block(height - 1)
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
            proof_manifest=None,
        )
        prepared.append((node_id, fork, proposal))

    first_proposal = prepared[0][2]
    canonical_proposal = encode_block_proposal(first_proposal)
    target = compute_block_hash(first_proposal)
    for _, _, proposal in prepared[1:]:
        if (
            encode_block_proposal(proposal) != canonical_proposal
            or compute_block_hash(proposal) != target
        ):
            raise ConsensusConflictError(
                "proposition divergente entre les forks : votes refusés"
            )

    proposition_ns = simulator._finalization_started(run_id)
    snapshots = {
        node_id: engines[node_id].capture_snapshot()
        for node_id in healthy_ids
    }
    commits_started = False
    try:
        for node_id in healthy_ids:
            run.active_storages[node_id].defer_block_commits()
        for node_id, fork, proposal in prepared:
            engine = engines[node_id]

            def provider(block: Any, *, fork=fork) -> Any:
                if compute_block_hash(block.proposal) != target:
                    raise ValueError("cible du provider différente du bloc finalisé")
                return fork.snapshot()

            engine.set_block_state_provider(provider)
            if engine.propose(committee.proposer_id, proposal) != target:
                raise ValueError("hash de proposition inattendu")

        for round_name in ("prepare", "commit"):
            for voter_id in voters:
                vote = sign_vote(
                    simulator.backend,
                    run.validator_keypairs[voter_id],
                    height,
                    round_name,
                    target,
                    voter_id,
                )
                results = simulator.broadcast_vote(
                    vote,
                    sender_node_id=voter_id,
                    group=healthy_ids,
                    proposal=first_proposal,
                )
                if set(results) != set(healthy_ids) or any(
                    not result.accepted for result in results.values()
                ):
                    raise ConsensusConflictError(
                        f"vote {round_name} refusé par un nœud"
                    )

        for node_id, engine in engines.items():
            state = engine.state(height, "commit", target)
            if not state.finalized or state.valid_votes < committee.quorum:
                raise ConsensusConflictError(
                    f"quorum commit absent sur {node_id}"
                )

        staged_blocks = [
            run.active_storages[node_id].read_block(height)
            for node_id in healthy_ids
        ]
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

        finalized_blocks = []
        for node_id, fork, _ in prepared:
            run.ledgers[node_id] = fork
            finalized_blocks.append(
                run.active_storages[node_id].read_block(height)
            )
        events = ["PAYMENT_ACCEPTED" for _ in txs]
        for node_id in healthy_ids:
            events.extend(engines[node_id].drain_events())
            engines[node_id].set_block_state_provider(None)
            run.active_storages[node_id].end_deferred_block_commits()
        block = finalized_blocks[0]
        simulator._finalization_succeeded(
            run_id,
            block,
            proposition_ns,
            time.monotonic_ns(),
            tuple(events),
        )
        synchronize_archive(simulator, (block,), run_id=run_id)
        return block
    except Exception as exc:
        if commits_started:
            run.accepting = False
            for node_id in healthy_ids:
                storage = run.active_storages[node_id]
                try:
                    storage.rollback_staged_block(height)
                    storage.end_deferred_block_commits()
                    engines[node_id].set_block_state_provider(None)
                except Exception:  # noqa: BLE001
                    pass
            raise RunStateErrorLike(
                "échec pendant/après le commit coordonné de rotation : "
                "run suspendu, artefacts conservés pour inspection"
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
            raise RunStateErrorLike(
                f"échec initial et rollback incomplet : {cleanup_error}"
            ) from exc
        raise


class RunStateErrorLike(RuntimeError):
    """Échec de coordination de rotation, miroir de RunStateError."""


def _balances(state) -> dict[str, int]:
    return {
        account.account_id: account.balance for account in state.accounts
    }


async def _validator_rotation(
    simulator: NetworkSimulator, config: SimulatorConfig
) -> dict[str, Any]:
    run, advance = _validate_context(simulator, config)
    run_id = config.run_id
    started_ns = time.monotonic_ns()
    latencies_ns: list[int] = []
    reference_node = _reference_node(run)

    # 5 blocs avec transactions : la genèse porte le mint, puis 4 paiements B2C.
    pre_heights: list[int] = []
    pre_v7_votes = 0
    for height in range(_PRE_BLOCKS):
        advance(_CLOCK_STEP_MS)
        if height == 0:
            transactions = (
                _signed_transaction(
                    simulator,
                    tx_type="mint",
                    sender="association-demo",
                    recipient="citizen-demo",
                    amount=10_000_000,
                    nonce=1,
                    memo="validator_rotation:dotation:citizen-demo",
                ),
            )
        else:
            nonce = height + 1
            transactions = (
                _signed_transaction(
                    simulator,
                    tx_type="B2C",
                    sender="citizen-demo",
                    recipient="merchant-demo",
                    amount=_TX_AMOUNT,
                    nonce=nonce,
                    memo=f"validator_rotation:paiement:{height}",
                ),
            )
        start_ns = time.monotonic_ns()
        if height == _PRE_BLOCKS - 1:
            # Dernier bloc pré-rotation : finalisation coordonnée sans avance
            # de comité, pour laisser la hauteur suivante vierge pour le
            # comité de l'epoch suivante ({V1..V6, V8}).
            finalized_block = await _finalize_without_advance(
                simulator, transactions, height=height, run_id=run_id
            )
        else:
            finalized = await finalize_proposal(
                simulator, transactions, height=height, run_id=run_id
            )
            finalized_block = finalized.block
        latencies_ns.append(time.monotonic_ns() - start_ns)
        synchronize_archive(simulator, (finalized_block,), run_id=run_id)
        pre_heights.append(height)
        block_voters = {
            vote.voter_id
            for vote in (
                *finalized_block.prepare_votes,
                *finalized_block.commit_votes,
            )
        }
        if _V7 in block_voters:
            pre_v7_votes += 1
    if pre_v7_votes != _PRE_BLOCKS:
        raise RuntimeError("V7 ne participe pas aux blocs pré-rotation")

    state_before_rotation = simulator.ledger_for(reference_node).snapshot()
    balances_before_rotation = _balances(state_before_rotation)

    # Compromission de V7 (équivocation/compromission simulée).
    simulator.set_node_status(_V7, "compromised")

    # Transaction d'administration multisig simulée : 5 signatures (quorum)
    # de validateurs sains sur la décision d'epoch, clé de V8 incluse.
    keypair_v8 = simulator._generate_keypair(
        run.raw_backend, config, run_id, "validator", 8
    )
    rotation_height = run.committee.height + 1  # 5
    multisig_payload = b"".join(
        [
            encode_str(_MULTISIG_DOMAIN),
            encode_str(run_id),
            encode_u32(rotation_height),
            encode_str(f"remove:{_V7}"),
            encode_str(f"add:{_V8}"),
            encode_fixed_bytes(keypair_v8.public_key, PUBLIC_KEY_BYTES),
        ]
    )
    signers = tuple(f"rpi-{index:02d}" for index in range(1, 6))
    if len(signers) != run.committee.quorum:
        raise RuntimeError("le seuil multisig doit valoir le quorum courant")
    multisig_signatures: list[str] = []
    for signer in signers:
        keypair = run.validator_keypairs[signer]
        signature = run.backend.sign(keypair, multisig_payload)
        if (
            run.backend.verify(keypair.public_key, multisig_payload, signature)
            is not True
        ):
            raise RuntimeError(f"signature multisig invalide pour {signer}")
        multisig_signatures.append(signature.hex())

    rotation_start_ns = time.monotonic_ns()

    # Epoch suivante : retrait de V7, ajout de V8 avec sa nouvelle clé.
    storage_v8 = ActiveNodeStorage(
        run.root / "nodes" / _V8 / "node.db",
        retention_blocks=config.pruning.retention_blocks,
    )
    run.active_storages[_V8] = storage_v8
    for block in list(run.archive_storage.iter_blocks())[:_PRE_BLOCKS]:
        storage_v8.append_block(block)
    run.ledgers[_V8] = run.ledgers[reference_node].fork(clock=simulator.clock)
    node_v8 = VirtualNode(
        node_id=_V8,
        role="merchant",
        storage=storage_v8,
        keypair=keypair_v8,
        storage_path=run.root / "nodes" / _V8 / "node.db",
        status="healthy",
    )
    run.nodes = (*run.nodes, node_v8)
    run.validator_keypairs[_V8] = keypair_v8
    member_keys = {
        node_id: run.validator_keypairs[node_id].public_key
        for node_id in _ROTATED_IDS
    }
    committee_before_rotation = run.committee
    new_committee = select_committee(
        _ROTATED_IDS,
        height=rotation_height,
        seed=run.committee.seed,
        requested_size=config.network.committee_size,
    )
    for node_id in _ROTATED_IDS:
        run.consensuses[node_id] = ConsensusEngine(
            new_committee,
            run.backend,
            run.active_storages[node_id],
            member_keys=member_keys,
            node_ids=_ROTATED_IDS,
            requested_size=config.network.committee_size,
        )
    run.committee = new_committee

    state_after_rotation = simulator.ledger_for(reference_node).snapshot()
    balances_unchanged = (
        state_after_rotation == state_before_rotation
        and _balances(state_after_rotation) == balances_before_rotation
    )
    if not balances_unchanged:
        raise RuntimeError("la rotation a muté l'état du grand livre")

    # Tout vote tardif signé par V7 à la nouvelle epoch est rejeté.
    late_vote = sign_vote(
        simulator.backend,
        run.validator_keypairs[_V7],
        rotation_height,
        "prepare",
        b"\x11" * 32,
        _V7,
    )
    rotation_engine = run.consensuses["rpi-01"]
    late_result = rotation_engine.submit_vote(late_vote)
    if late_result.accepted or late_result.counted:
        raise RuntimeError("vote tardif de V7 accepté : invariant rompu")
    if late_result.reason != "voter non membre du comité figé":
        raise RuntimeError(
            f"rejet tardif inattendu: {late_result.reason!r}"
        )

    spoof_unsigned = Vote(
        height=rotation_height,
        round="prepare",
        target_hash=b"\x22" * 32,
        voter_id=_V8,
        public_key=run.validator_keypairs[_V7].public_key,
        signature=b"\x00" * SIGNATURE_BYTES,
    )
    spoof_signature = run.backend.sign(
        run.validator_keypairs[_V7],
        vote_signing_payload(spoof_unsigned),
    )
    spoof_vote = replace(spoof_unsigned, signature=spoof_signature)
    spoof_result = rotation_engine.submit_vote(spoof_vote)
    if spoof_result.accepted or spoof_result.counted:
        raise RuntimeError("vote usurpé accepté : invariant rompu")
    if spoof_result.reason != "clé publique non enregistrée pour ce votant":
        raise RuntimeError(
            f"rejet usurpation inattendu: {spoof_result.reason!r}"
        )

    broadcast_late = simulator.broadcast_vote(
        late_vote, sender_node_id=_V7
    )
    network_dropped = broadcast_late == {}

    # 5 nouveaux blocs finalisés avec {V1..V6, V8}.
    post_heights: list[int] = []
    v8_vote_heights: list[int] = []
    for offset in range(_POST_BLOCKS):
        height = rotation_height + offset
        advance(_CLOCK_STEP_MS)
        transactions = (
            _signed_transaction(
                simulator,
                tx_type="B2C",
                sender="citizen-demo",
                recipient="merchant-demo",
                amount=_TX_AMOUNT,
                nonce=_PRE_BLOCKS + offset + 1,
                memo=f"validator_rotation:paiement-post-rotation:{height}",
            ),
        )
        start_ns = time.monotonic_ns()
        finalized = await finalize_proposal(
            simulator, transactions, height=height, run_id=run_id
        )
        latencies_ns.append(time.monotonic_ns() - start_ns)
        synchronize_archive(simulator, (finalized.block,), run_id=run_id)
        post_heights.append(height)
        block_voters = {
            vote.voter_id
            for vote in (
                *finalized.block.prepare_votes,
                *finalized.block.commit_votes,
            )
        }
        if _V7 in block_voters:
            raise RuntimeError("V7 vote encore après la rotation")
        if _V8 not in block_voters:
            raise RuntimeError(f"V8 ne signe pas le bloc {height}")
        v8_vote_heights.append(height)
        if height == rotation_height:
            rotation_time_ns = time.monotonic_ns() - rotation_start_ns

    # Continuité de la chaîne, aucun bloc orphelin, aucune perte de solde.
    archive_blocks = list(run.archive_storage.iter_blocks())
    heights = [block.proposal.header.height for block in archive_blocks]
    if heights != list(range(len(heights))):
        raise RuntimeError("hauteurs d'archive non contiguës (orphelin)")
    for previous, block in zip(archive_blocks, archive_blocks[1:]):
        if block.proposal.header.previous_hash != compute_block_hash(
            previous.proposal
        ):
            raise RuntimeError("chaînage previous_hash rompu")

    healthy_ids = tuple(node.node_id for node in run.nodes if node.healthy)
    for node_id in healthy_ids:
        stored_blocks = list(run.active_storages[node_id].iter_blocks())
        stored_heights = [
            block.proposal.header.height for block in stored_blocks
        ]
        if stored_heights != list(range(len(heights))):
            raise RuntimeError(
                f"chaîne active incomplète sur {node_id}: {stored_heights}"
            )
        if stored_blocks != archive_blocks:
            raise RuntimeError(f"chaîne divergente de l'archive sur {node_id}")

    final_state = simulator.ledger_for(reference_node).snapshot()
    reference_root = compute_block_hash(archive_blocks[-1].proposal)
    if archive_blocks[-1].proposal.header.state_root != (
        run.ledgers[reference_node].state_root()
    ):
        raise RuntimeError("state_root final incohérent avec la chaîne")
    for node_id in healthy_ids:
        if run.ledgers[node_id].state_root() != (
            archive_blocks[-1].proposal.header.state_root
        ):
            raise RuntimeError(f"state_root divergent sur {node_id}")

    balances_after = _balances(final_state)
    conservation_ok = sum(balances_after.values()) == (
        final_state.minted_total - final_state.burned_total
    )
    if not conservation_ok:
        raise RuntimeError("conservation stricte violée après rotation")

    # Aucune perte de solde : les paiements post-rotation expliquent chaque
    # écart de balance, rien d'autre n'a bougé pendant la rotation.
    expected_citizen = balances_before_rotation["citizen-demo"]
    expected_citizen -= _TX_AMOUNT * _POST_BLOCKS
    expected_merchant = balances_before_rotation["merchant-demo"]
    expected_merchant += _TX_AMOUNT * _POST_BLOCKS
    if (
        balances_after["citizen-demo"] != expected_citizen
        or balances_after["merchant-demo"] != expected_merchant
    ):
        raise RuntimeError("perte de solde inexpliquée après rotation")

    block_sizes = [len(encode_block(block)) for block in archive_blocks]
    duration_ns = time.monotonic_ns() - started_ns
    duration_s = duration_ns / 1_000_000_000
    total_transactions = sum(
        len(block.proposal.transactions) for block in archive_blocks
    )
    tps = total_transactions / duration_s
    info = simulator.backend.info
    return {
        "node_count": config.node_count,
        "validators": {
            "initial": [f"rpi-{index:02d}" for index in range(1, 8)],
            "count": _NODE_COUNT,
            "quorum_before": required_quorum_of(_NODE_COUNT),
            "quorum_after": new_committee.quorum,
        },
        "pre_rotation": {
            "heights": pre_heights,
            "transactions": sum(
                len(archive_blocks[height].proposal.transactions)
                for height in pre_heights
            ),
            "v7_participated": pre_v7_votes == _PRE_BLOCKS,
        },
        "compromise": {"node_id": _V7, "status": "compromised"},
        "multisig": {
            "threshold": run.committee.quorum,
            "signers": list(signers),
            "signatures_verified": len(multisig_signatures),
            "decision": [f"remove:{_V7}", f"add:{_V8}"],
            "payload_sha256": hashlib.sha256(multisig_payload).hexdigest(),
        },
        "rotation": {
            "epoch_height": rotation_height,
            "removed": _V7,
            "added": _V8,
            "committee_before": list(committee_before_rotation.member_ids),
            "committee_after": list(new_committee.member_ids),
            "new_public_key_sha256": hashlib.sha256(
                keypair_v8.public_key
            ).hexdigest(),
            "rotation_time_ms": rotation_time_ns / 1_000_000,
        },
        "late_vote_rejections": [
            {
                "voter_id": _V7,
                "key": "old",
                "accepted": late_result.accepted,
                "reason": late_result.reason,
            },
            {
                "voter_id": _V8,
                "key": "old_v7",
                "accepted": spoof_result.accepted,
                "reason": spoof_result.reason,
            },
        ],
        "network_level_rejection": {
            "dropped": network_dropped,
            "sender": _V7,
        },
        "post_rotation": {
            "heights": post_heights,
            "transactions": sum(
                len(archive_blocks[height].proposal.transactions)
                for height in post_heights
            ),
            "quorum": new_committee.quorum,
            "v8_vote_heights": v8_vote_heights,
        },
        "chain": {
            "heights": heights,
            "contiguous": heights == list(range(len(heights))),
            "no_orphan": True,
            "archive_block_count": len(archive_blocks),
        },
        "state": {
            "balances_unchanged_by_rotation": balances_unchanged,
            "conservation_ok": conservation_ok,
            "state_root_coherent": True,
            "balances_before_rotation": balances_before_rotation,
            "balances_after_rotation": balances_after,
            "conservation": {
                "sum_soldes": sum(balances_after.values()),
                "emitted_total": final_state.minted_total,
                "burned_total": final_state.burned_total,
            },
        },
        "metrics": {
            "duration_ns": duration_ns,
            "duration_s": duration_s,
            "tps": tps,
            "transactions": total_transactions,
            "blocks": len(archive_blocks),
            "block_sizes_bytes": block_sizes,
            "finalization_latencies_ns": latencies_ns,
        },
        "crypto_mode": info.mode,
        "crypto_backend": info.name,
        "crypto_public_key_bytes": info.public_key_bytes,
        "crypto_signature_bytes": info.signature_bytes,
    }


def required_quorum_of(node_count: int) -> int:
    """Quorum dynamique ``floor(2*n/3)+1``, jamais codé en dur."""
    return required_quorum(node_count)


class ValidatorRotationScenario:
    """Scénario public exact ``validator_rotation``."""

    name = _CANONICAL_NAME
    canonical_name = _CANONICAL_NAME

    async def run(
        self,
        simulator: NetworkSimulator,
        config: SimulatorConfig,
    ) -> ScenarioResult:
        result = await _validator_rotation(simulator, config)
        return ScenarioResult(
            scenario_id="",
            requested_name=_CANONICAL_NAME,
            canonical_name=_CANONICAL_NAME,
            status="completed",
            result=result,
        )


async def validator_rotation(
    simulator: NetworkSimulator,
    config: SimulatorConfig,
) -> ScenarioResult:
    return await ValidatorRotationScenario().run(simulator, config)


__all__ = [
    "ValidatorRotationScenario",
    "validator_rotation",
]
