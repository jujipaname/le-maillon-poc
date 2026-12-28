"""Scénario ``network_partition`` : blocage 2+2, guérison et reprise réelle."""

from __future__ import annotations

import hashlib
import time
from typing import Any

from le_maillon.config import SimulatorConfig
from le_maillon.domain.models import (
    BlockHeader,
    BlockProposal,
    Committee,
    ScenarioResult,
)
from le_maillon.network.committee import select_committee
from le_maillon.network.consensus import sign_vote, vote_signing_payload
from le_maillon.network.simulator import NetworkSimulator
from le_maillon.scenarios.first_payment import synchronize_archive
from le_maillon.util.ids import (
    compute_block_hash,
    compute_transactions_root,
    encode_block,
)

_CANONICAL_NAME = "network_partition"
_ATTEMPTS = 3
_GROUPS = (
    ("rpi-01", "rpi-02"),
    ("rpi-03", "rpi-04"),
)
_ZERO_HASH = b"\x00" * 32


def _validate_run(simulator: NetworkSimulator, config: SimulatorConfig) -> Any:
    if config.run_id != simulator.run_id:
        raise ValueError("run_id obsolète")
    run = simulator._current
    if not run.accepting:
        raise RuntimeError("run en transition")
    return run


def _archive_snapshot(simulator: NetworkSimulator) -> dict[str, Any]:
    archive = simulator.archive_storage
    blocks = list(archive.iter_blocks())
    heights = [block.proposal.header.height for block in blocks]
    expected_heights = list(range(len(blocks)))
    if heights != expected_heights:
        raise RuntimeError("hauteurs d'archive non contiguës")
    if len(set(heights)) != len(heights):
        raise RuntimeError("hauteur dupliquée dans l'archive")
    block_hashes = [
        compute_block_hash(block.proposal).hex() for block in blocks
    ]
    blocks_bytes = archive.blocks_path.read_bytes()
    index_bytes = archive.index_path.read_bytes()
    digest = hashlib.sha256(
        blocks_bytes + b"\x00" + index_bytes
    ).hexdigest()
    return {
        "hash": digest,
        "block_count": len(blocks),
        "heights": heights,
        "block_hashes": block_hashes,
    }


def _votes_snapshot(engine, target: bytes) -> dict[str, Any]:
    height = engine.committee.height
    prepare = engine.state(height, "prepare", target)
    commit = engine.state(height, "commit", target)
    return {
        "prepare": prepare.valid_votes,
        "commit": commit.valid_votes,
        "prepared": prepare.prepared,
        "finalized": commit.finalized,
    }


def _votes_by_node(simulator: NetworkSimulator, target: bytes) -> dict[str, Any]:
    return {
        node_id: _votes_snapshot(simulator.consensus_for(node_id), target)
        for node_id in sorted(node.node_id for node in simulator.nodes)
    }


def _committee_summary(committee: Committee) -> dict[str, Any]:
    return {
        "height": committee.height,
        "member_ids": list(committee.member_ids),
        "proposer_id": committee.proposer_id,
        "quorum": committee.quorum,
        "seed": committee.seed,
    }


def _make_genesis_proposal(simulator: NetworkSimulator) -> BlockProposal:
    ledgers = [
        simulator.ledger_for(node.node_id) for node in simulator.nodes
    ]
    state_roots = {ledger.state_root() for ledger in ledgers}
    if len(state_roots) != 1:
        raise RuntimeError("state_root divergent entre les nœuds avant genèse")
    state_root = next(iter(state_roots))
    timestamp = simulator.clock.now_ms() // 1000
    if not 0 <= timestamp <= 2**32 - 1:
        raise RuntimeError("timestamp de genèse hors plage u32")
    header = BlockHeader(
        version=1,
        height=0,
        timestamp=timestamp,
        previous_hash=_ZERO_HASH,
        state_root=state_root,
        transactions_root=compute_transactions_root(()),
    )
    return BlockProposal(
        header=header,
        transactions=(),
        treasury_entries=(),
        proof_manifest=None,
    )


def _propose_to_all(
    simulator: NetworkSimulator,
    proposer_id: str,
    proposal: BlockProposal,
) -> bytes:
    target = compute_block_hash(proposal)
    for node in simulator.nodes:
        engine = simulator.consensus_for(node.node_id)
        if engine.propose(proposer_id, proposal) != target:
            raise RuntimeError(
                f"hash de proposition incohérent sur {node.node_id}"
            )
    return target


def _assert_results_shape(
    results: dict[str, Any],
    expected_node_ids: set[str],
    *,
    context: str,
) -> None:
    if set(results) != expected_node_ids:
        raise RuntimeError(f"destinataires inattendus pour {context}")


def _build_signed_votes(
    simulator: NetworkSimulator,
    *,
    height: int,
    target: bytes,
    node_ids: list[str],
) -> tuple[dict[str, Any], dict[str, Any]]:
    prepare_votes: dict[str, Any] = {}
    commit_votes: dict[str, Any] = {}
    for node_id in node_ids:
        keypair = simulator.validator_keypairs[node_id]
        for round_name, destination in (
            ("prepare", prepare_votes),
            ("commit", commit_votes),
        ):
            vote = sign_vote(
                simulator.backend,
                keypair,
                height,
                round_name,
                target,
                node_id,
            )
            if simulator.backend.verify(
                vote.public_key,
                vote_signing_payload(vote),
                vote.signature,
            ) is not True:
                raise RuntimeError(
                    f"signature de vote {round_name} invalide sur {node_id}"
                )
            destination[node_id] = vote
    return prepare_votes, commit_votes


async def _network_partition(
    simulator: NetworkSimulator, config: SimulatorConfig
) -> dict[str, Any]:
    run = _validate_run(simulator, config)
    node_ids = sorted(node.node_id for node in simulator.nodes)
    expected_node_ids = sorted(
        node_id for group in _GROUPS for node_id in group
    )
    if node_ids != expected_node_ids:
        raise ValueError("network_partition exige exactement les quatre nœuds rpi-01 à rpi-04")
    committee_before = run.committee
    if committee_before.quorum != 3:
        raise RuntimeError("network_partition exige un quorum de 3")
    if committee_before.height != 0:
        raise ValueError("network_partition exige un run à la hauteur 0")
    if any(
        list(run.active_storages[node_id].iter_blocks())
        for node_id in node_ids
    ):
        raise ValueError("network_partition exige des stockages actifs vides")
    archive_before = _archive_snapshot(simulator)
    if archive_before["block_count"] != 0:
        raise ValueError("network_partition exige une archive vide")

    proposition_ns = simulator._finalization_started(config.run_id)
    proposal = _make_genesis_proposal(simulator)
    target = _propose_to_all(
        simulator, committee_before.proposer_id, proposal
    )
    prepare_votes, commit_votes = _build_signed_votes(
        simulator,
        height=committee_before.height,
        target=target,
        node_ids=node_ids,
    )

    events: list[str] = []
    attempts = _ATTEMPTS
    groups = [list(group) for group in _GROUPS]
    cross_partition_error: str | None = None
    votes_before = _votes_by_node(simulator, target)
    if any(
        votes["prepare"] or votes["commit"]
        or votes["prepared"] or votes["finalized"]
        for votes in votes_before.values()
    ):
        raise RuntimeError("votes présents avant le début de la partition")

    try:
        simulator.set_partition(_GROUPS)
        events.append("PARTITION_STARTED")

        try:
            simulator.broadcast_vote(
                prepare_votes["rpi-01"],
                sender_node_id="rpi-01",
                group=_GROUPS[1],
                proposal=proposal,
            )
        except ValueError as exc:
            if "partition" not in str(exc):
                raise RuntimeError(
                    f"refus de franchissement inattendu: {exc}"
                ) from exc
            cross_partition_error = str(exc)
        else:
            raise RuntimeError(
                "une diffusion a franchi la partition sans être refusée"
            )

        for attempt in range(attempts):
            for group in groups:
                group_set = set(group)
                for voter_id in group:
                    results = simulator.broadcast_vote(
                        prepare_votes[voter_id],
                        sender_node_id=voter_id,
                        group=group,
                        proposal=proposal,
                    )
                    _assert_results_shape(
                        results, group_set, context=f"prepare {voter_id}"
                    )
                    for result in results.values():
                        if not result.accepted:
                            raise RuntimeError(
                                f"vote prepare refusé dans le groupe {group}"
                            )
                        if result.counted is not (attempt == 0):
                            raise RuntimeError(
                                "compteur de vote prepare non idempotent"
                            )
                for voter_id in group:
                    results = simulator.broadcast_vote(
                        commit_votes[voter_id],
                        sender_node_id=voter_id,
                        group=group,
                        proposal=proposal,
                    )
                    _assert_results_shape(
                        results, group_set, context=f"commit {voter_id}"
                    )
                    if any(
                        result.accepted or result.counted
                        for result in results.values()
                    ):
                        raise RuntimeError(
                            "vote commit accepté malgré l'absence de quorum"
                        )

        height_during_partition = committee_before.height
        votes_during_partition = _votes_by_node(simulator, target)
        for node_id in node_ids:
            votes = votes_during_partition[node_id]
            if votes != {
                "prepare": 2,
                "commit": 0,
                "prepared": False,
                "finalized": False,
            }:
                raise RuntimeError(
                    f"état de votes inattendu pendant la partition sur {node_id}: {votes}"
                )
            engine = simulator.consensus_for(node_id)
            if engine.committee != committee_before:
                raise RuntimeError(
                    f"comité modifié pendant la partition sur {node_id}"
                )
            if engine.drain_events():
                raise RuntimeError(
                    f"événement émis pendant la partition sur {node_id}"
                )
        if simulator.committee != committee_before:
            raise RuntimeError("comité du simulateur modifié pendant la partition")
        archive_during_partition = _archive_snapshot(simulator)
        if archive_during_partition["hash"] != archive_before["hash"]:
            raise RuntimeError("archive mutée pendant la partition")
    finally:
        simulator.clear_partition()

    if run.partition is not None:
        raise RuntimeError("partition non guérie après clear_partition")
    events.append("PARTITION_HEALED")

    # Réintégration des votes manquants avec les mêmes enveloppes signées.
    all_nodes = set(node_ids)
    for voter_id in node_ids:
        results = simulator.broadcast_vote(
            prepare_votes[voter_id],
            sender_node_id=voter_id,
            proposal=proposal,
        )
        _assert_results_shape(
            results, all_nodes, context=f"prepare guérison {voter_id}"
        )
        if any(not result.accepted for result in results.values()):
            raise RuntimeError("vote prepare refusé après guérison")
    for node_id in node_ids:
        prepare_state = simulator.consensus_for(node_id).state(
            committee_before.height, "prepare", target
        )
        if (
            prepare_state.valid_votes != 4
            or not prepare_state.prepared
            or prepare_state.finalized
        ):
            raise RuntimeError(
                f"prepare non finalisé correctement après guérison sur {node_id}"
            )

    for voter_id in node_ids:
        results = simulator.broadcast_vote(
            commit_votes[voter_id],
            sender_node_id=voter_id,
            proposal=proposal,
        )
        _assert_results_shape(
            results, all_nodes, context=f"commit guérison {voter_id}"
        )
        if any(not result.accepted for result in results.values()):
            raise RuntimeError("vote commit refusé après guérison")

    stored_blocks: dict[str, Any] = {}
    votes_after: dict[str, Any] = {}
    for node_id in node_ids:
        engine = simulator.consensus_for(node_id)
        state = engine.state(committee_before.height, "commit", target)
        if not state.finalized or state.valid_votes < committee_before.quorum:
            raise RuntimeError(
                f"finalité absente ou quorum insuffisant sur {node_id}"
            )
        if engine.committee != committee_before:
            raise RuntimeError(
                f"comité modifié avant advance_height sur {node_id}"
            )
        try:
            stored_blocks[node_id] = run.active_storages[node_id].read_block(0)
        except KeyError as exc:
            raise RuntimeError(f"bloc finalisé absent sur {node_id}") from exc
        votes_after[node_id] = _votes_snapshot(engine, target)
        engine_events = engine.drain_events()
        if engine_events != ["BLOCK_FINALIZED"]:
            raise RuntimeError(
                f"événements de finalisation inattendus sur {node_id}: {engine_events}"
            )
        events.extend(engine_events)

    canonical_block = encode_block(stored_blocks[node_ids[0]])
    if any(
        encode_block(block) != canonical_block
        for block in stored_blocks.values()
    ):
        raise RuntimeError("blocs finalisés divergents entre les nœuds")
    finalized_block = stored_blocks[node_ids[0]]
    if compute_block_hash(finalized_block.proposal) != target:
        raise RuntimeError("hash du bloc finalisé différent de la cible")
    if len(finalized_block.commit_votes) < committee_before.quorum:
        raise RuntimeError("bloc finalisé avec moins de trois votes commit")
    if len(finalized_block.prepare_votes) < committee_before.quorum:
        raise RuntimeError("bloc finalisé avec moins de trois votes prepare")
    for vote in (
        *finalized_block.prepare_votes,
        *finalized_block.commit_votes,
    ):
        if simulator.backend.verify(
            vote.public_key,
            vote_signing_payload(vote),
            vote.signature,
        ) is not True:
            raise RuntimeError("signature de vote du bloc finalisé invalide")

    height_after_finalization = committee_before.height

    # Rejeu des votes déjà comptés : aucune nouvelle finalité ni écriture.
    for voter_id in node_ids:
        results = simulator.broadcast_vote(
            commit_votes[voter_id],
            sender_node_id=voter_id,
            proposal=proposal,
        )
        _assert_results_shape(
            results, all_nodes, context=f"replay commit {voter_id}"
        )
        if any(
            not result.accepted or result.counted
            for result in results.values()
        ):
            raise RuntimeError("replay de commit non idempotent")
    for node_id in node_ids:
        engine = simulator.consensus_for(node_id)
        if _votes_snapshot(engine, target) != votes_after[node_id]:
            raise RuntimeError(
                f"compteurs modifiés par le replay sur {node_id}"
            )
        if engine.drain_events():
            raise RuntimeError(
                f"événement émis par le replay sur {node_id}"
            )
        if encode_block(run.active_storages[node_id].read_block(0)) != canonical_block:
            raise RuntimeError(
                f"bloc modifié par le replay sur {node_id}"
            )
    commit_replay_idempotent = True

    # Rotation uniquement après finalité, à la hauteur suivante déterministe.
    next_committee = select_committee(
        node_ids,
        height=committee_before.height + 1,
        seed=committee_before.seed,
        requested_size=run.config.network.committee_size,
    )
    for node_id in node_ids:
        advanced = simulator.consensus_for(node_id).advance_height()
        if advanced != next_committee:
            raise RuntimeError(
                f"comité suivant divergent sur {node_id}: {advanced!r}"
            )
    run.committee = next_committee
    rotated = next_committee != committee_before

    simulator._finalization_succeeded(
        config.run_id,
        finalized_block,
        proposition_ns,
        time.monotonic_ns(),
        events,
    )
    synchronize_archive(simulator, (finalized_block,), run_id=config.run_id)
    archive_after = _archive_snapshot(simulator)
    synchronize_archive(simulator, (finalized_block,), run_id=config.run_id)
    archive_after_replay = _archive_snapshot(simulator)
    expected_archive_hashes = [target.hex()]
    if (
        archive_after["block_count"] != 1
        or archive_after["heights"] != [0]
        or archive_after["block_hashes"] != expected_archive_hashes
        or archive_after_replay != archive_after
    ):
        raise RuntimeError("archive incohérente après synchronisation rejouée")
    if simulator.archive_storage.read_block(0) != finalized_block:
        raise RuntimeError("bloc d'archive différent du bloc finalisé")
    archive_intact = (
        archive_before["hash"] == archive_during_partition["hash"]
        and archive_after["hash"] == archive_after_replay["hash"]
        and archive_after["block_count"] == 1
        and archive_after["heights"] == [0]
        and len(set(archive_after["block_hashes"])) == 1
    )
    if not archive_intact:
        raise RuntimeError("intégrité d'archive non vérifiée")

    info = simulator.backend.info
    return {
        "events": events,
        "attempts": attempts,
        "groups": groups,
        "target_hash": target.hex(),
        "height_before": committee_before.height,
        "height_during_partition": height_during_partition,
        "height_after_finalization": height_after_finalization,
        "height_after": next_committee.height,
        "committee_before": _committee_summary(committee_before),
        "committee_after": _committee_summary(next_committee),
        "committee_height_before": committee_before.height,
        "committee_height_after": next_committee.height,
        "committee_member_ids_before": list(committee_before.member_ids),
        "committee_member_ids_after": list(next_committee.member_ids),
        "committee_proposer_before": committee_before.proposer_id,
        "committee_proposer_after": next_committee.proposer_id,
        "quorum_required": committee_before.quorum,
        "votes_before": votes_before,
        "votes_during_partition": votes_during_partition,
        "votes_after": votes_after,
        "finalized": True,
        "finalized_by_node": {
            node_id: votes_after[node_id]["finalized"]
            for node_id in node_ids
        },
        "rotated": rotated,
        "cross_partition_rejected": cross_partition_error is not None,
        "cross_partition_error": cross_partition_error,
        "commit_replay_idempotent": commit_replay_idempotent,
        "archive_block_count": archive_after["block_count"],
        "archive_block_count_before": archive_before["block_count"],
        "archive_block_count_after": archive_after["block_count"],
        "archive_block_count_after_replay": archive_after_replay[
            "block_count"
        ],
        "archive_heights_before": archive_before["heights"],
        "archive_heights_after": archive_after["heights"],
        "archive_block_hashes_before": archive_before["block_hashes"],
        "archive_block_hashes_after": archive_after["block_hashes"],
        "archive_hash_before": archive_before["hash"],
        "archive_hash_during_partition": archive_during_partition["hash"],
        "archive_hash_after": archive_after["hash"],
        "archive_hash_after_replay": archive_after_replay["hash"],
        "archive_intact": archive_intact,
        "crypto_mode": info.mode,
        "crypto_backend": info.name,
        "crypto_public_key_bytes": info.public_key_bytes,
        "crypto_secret_key_bytes": info.secret_key_bytes,
        "crypto_signature_bytes": info.signature_bytes,
    }


class NetworkPartitionScenario:
    """Scénario public exact ``network_partition``."""

    name = _CANONICAL_NAME
    canonical_name = _CANONICAL_NAME

    async def run(
        self,
        simulator: NetworkSimulator,
        config: SimulatorConfig,
    ) -> ScenarioResult:
        result = await _network_partition(simulator, config)
        return ScenarioResult(
            scenario_id="",
            requested_name=_CANONICAL_NAME,
            canonical_name=_CANONICAL_NAME,
            status="completed",
            result=result,
        )


async def network_partition(
    simulator: NetworkSimulator,
    config: SimulatorConfig,
) -> ScenarioResult:
    return await NetworkPartitionScenario().run(simulator, config)


__all__ = [
    "NetworkPartitionScenario",
    "network_partition",
]
