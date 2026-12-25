"""Scénario ``load_test`` : 30 blocs, checkpoints réels, pruning et mesures."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from typing import Any

from le_maillon.config import SimulatorConfig
from le_maillon.domain.models import (
    SIGNATURE_BYTES,
    PruneResult,
    ScenarioResult,
    Transaction,
)
from le_maillon.network.simulator import NetworkSimulator
from le_maillon.scenarios.first_payment import (
    finalize_proposal,
    synchronize_archive,
)
from le_maillon.util.ids import (
    compute_block_hash,
    compute_transactions_root,
    compute_tx_id,
)

_CANONICAL_NAME = "load_test"
BLOCK_COUNT = 30
TX_PER_BLOCK = 2
MAX_BURST_BLOCKS = 5
CHECKPOINT_HEIGHTS = (5, 10, 15, 20, 25, 30)
CHECKPOINT_INTERVAL = 5
RETENTION_BLOCKS = 20
_CLOCK_STEP_MS = 1000
_EMPTY_TX_ROOT = compute_transactions_root(())

ProgressCallback = Callable[[Mapping[str, Any]], None]


@dataclass(frozen=True)
class LoadTestParameters:
    """Paramètres bornés du scénario de charge mesuré."""

    block_count: int = BLOCK_COUNT
    tx_per_block: int = TX_PER_BLOCK
    burst_size: int = MAX_BURST_BLOCKS

    def __post_init__(self) -> None:
        if (
            isinstance(self.block_count, bool)
            or not isinstance(self.block_count, int)
            or not 1 <= self.block_count <= BLOCK_COUNT
        ):
            raise ValueError(
                f"block_count doit être un entier compris entre 1 et {BLOCK_COUNT}"
            )
        if (
            isinstance(self.tx_per_block, bool)
            or not isinstance(self.tx_per_block, int)
            or self.tx_per_block != TX_PER_BLOCK
        ):
            raise ValueError(
                f"tx_per_block doit être un entier égal à {TX_PER_BLOCK}"
            )
        if (
            isinstance(self.burst_size, bool)
            or not isinstance(self.burst_size, int)
            or not 1 <= self.burst_size <= MAX_BURST_BLOCKS
        ):
            raise ValueError(
                "burst_size doit être un entier compris entre 1 et "
                f"{MAX_BURST_BLOCKS}"
            )


def _signed_transaction(
    simulator: NetworkSimulator,
    *,
    height: int,
    tx_type: str,
    sender: str,
    recipient: str,
    amount: int,
    nonce: int,
    fee_amount: int = 0,
    net_amount: int = 0,
) -> Transaction:
    keypair = simulator.account_keypairs[sender]
    unsigned = Transaction(
        tx_id="",
        type=tx_type,  # type: ignore[arg-type]
        sender=sender,
        recipient=recipient,
        amount=amount,
        memo=f"load_test:{height}:{tx_type}",
        created_at_ms=simulator.clock.now_ms(),
        lock_duration_ms=(
            simulator.config.economy.lock_duration_days * 86_400_000
        ),
        nonce=nonce,
        public_key=keypair.public_key,
        signature=b"\x00" * SIGNATURE_BYTES,
        fee_amount=fee_amount,
        net_amount=net_amount,
    )
    identified = replace(unsigned, tx_id=compute_tx_id(unsigned))
    signed = replace(
        identified,
        signature=simulator.backend.sign(
            keypair, identified.canonical_payload()
        ),
    )
    return signed


def _block_transactions(
    simulator: NetworkSimulator, height: int
) -> tuple[Transaction, Transaction]:
    # Reprend exactement la fixture Task 12 : mint puis reconversion signés.
    mint = _signed_transaction(
        simulator,
        height=height,
        tx_type="mint",
        sender="association-demo",
        recipient="merchant-demo",
        amount=1000,
        nonce=height,
    )
    reconversion = _signed_transaction(
        simulator,
        height=height,
        tx_type="reconversion",
        sender="merchant-demo",
        recipient="association-demo",
        amount=100,
        nonce=height,
        fee_amount=3,
        net_amount=97,
    )
    return mint, reconversion


def _prune_summary(height: int, result: PruneResult) -> dict[str, Any]:
    return {
        "height": height,
        "checkpoint_height": result.checkpoint_height,
        "purged_through_height": result.purged_through_height,
        "removed_transactions": result.removed_transactions,
        "removed_votes": result.removed_votes,
        "removed_bytes": result.removed_bytes,
        "disk_bytes_before": result.disk_bytes_before,
        "disk_bytes_after": result.disk_bytes_after,
        "prune_log_id": result.prune_log_id,
    }


def _host_metrics() -> dict[str, Any]:
    try:
        import psutil
    except ImportError as exc:  # pragma: no cover - dépend de l'environnement
        raise RuntimeError(
            "psutil requis pour host_metrics ; aucune installation automatique"
        ) from exc
    memory = psutil.virtual_memory()
    return {
        "host": "WSL2",
        "scope": "host_not_per_node",
        "note": "mesures de l'hôte WSL2, pas des mesures par nœud",
        "cpu_percent": float(psutil.cpu_percent(interval=0.01)),
        "cpu_count": int(psutil.cpu_count(logical=True) or 1),
        "ram_total_bytes": int(memory.total),
        "ram_available_bytes": int(memory.available),
        "ram_used_bytes": int(memory.total - memory.available),
    }


class LoadTestScenario:
    """Scénario public exact ``load_test`` et alias ``load_ramp``."""

    name = _CANONICAL_NAME
    canonical_name = _CANONICAL_NAME

    def __init__(
        self,
        *,
        block_count: int = BLOCK_COUNT,
        tx_per_block: int = TX_PER_BLOCK,
        burst_size: int = MAX_BURST_BLOCKS,
        progress_callback: ProgressCallback | None = None,
    ) -> None:
        self.parameters = LoadTestParameters(
            block_count=block_count,
            tx_per_block=tx_per_block,
            burst_size=burst_size,
        )
        if progress_callback is not None and not callable(progress_callback):
            raise TypeError("progress_callback doit être callable")
        self._progress_callback = progress_callback

    async def run(
        self,
        simulator: NetworkSimulator,
        config: SimulatorConfig,
    ) -> ScenarioResult:
        if config.run_id != simulator.run_id:
            raise ValueError("run_id obsolète")
        if config.pruning.checkpoint_interval != CHECKPOINT_INTERVAL:
            raise ValueError(
                "checkpoint_interval doit être 5 pour le scénario load_test"
            )
        if config.pruning.retention_blocks != RETENTION_BLOCKS:
            raise ValueError(
                "retention_blocks doit être 20 pour le scénario load_test"
            )
        advance = getattr(simulator.clock, "advance_ms", None)
        if not callable(advance):
            raise RuntimeError("horloge simulée avec advance_ms requise")

        parameters = self.parameters
        run_id = config.run_id
        block_count = parameters.block_count
        tx_per_block = parameters.tx_per_block
        burst_size = parameters.burst_size
        total_transactions = block_count * tx_per_block
        expected_checkpoint_heights = tuple(
            height
            for height in CHECKPOINT_HEIGHTS
            if height <= block_count
        )

        progress: list[dict[str, Any]] = []
        latencies_ns: list[int] = []
        pruning_by_node: dict[str, list[dict[str, Any]]] = {
            node.node_id: [] for node in simulator.nodes
        }

        def emit(event: dict[str, Any]) -> None:
            progress.append(event)
            if self._progress_callback is not None:
                self._progress_callback(dict(event))

        run_start_ns = time.monotonic_ns()

        # Genèse vide à la hauteur 0, finalisée par le vrai consensus.
        final_start_ns = time.monotonic_ns()
        genesis = await finalize_proposal(
            simulator, (), height=0, run_id=run_id
        )
        latencies_ns.append(time.monotonic_ns() - final_start_ns)
        if genesis.block.proposal.transactions != ():
            raise RuntimeError("la genèse load_test doit être vide")
        synchronize_archive(simulator, (genesis.block,), run_id=run_id)
        emit(
            {
                "event_id": f"{run_id}:{_CANONICAL_NAME}:{0:04d}",
                "run_id": run_id,
                "scenario": _CANONICAL_NAME,
                "height": 0,
                "blocks_completed": 1,
                "transactions_completed": 0,
                "checkpoint": None,
                "pruning": None,
            }
        )

        # Rafales bornées de blocs ; un yield entre rafales permet
        # l'observation et l'annulation sans créer de tâche orpheline.
        for burst_start in range(1, block_count + 1, burst_size):
            burst_end = min(block_count, burst_start + burst_size - 1)
            for height in range(burst_start, burst_end + 1):
                advance(_CLOCK_STEP_MS)
                transactions = _block_transactions(simulator, height)
                final_start_ns = time.monotonic_ns()
                finalized = await finalize_proposal(
                    simulator,
                    transactions,
                    height=height,
                    run_id=run_id,
                )
                latencies_ns.append(time.monotonic_ns() - final_start_ns)
                synchronize_archive(
                    simulator, (finalized.block,), run_id=run_id
                )

                event: dict[str, Any] = {
                    "event_id": f"{run_id}:{_CANONICAL_NAME}:{height:04d}",
                    "run_id": run_id,
                    "scenario": _CANONICAL_NAME,
                    "height": height,
                    "blocks_completed": height + 1,
                    "transactions_completed": height * tx_per_block,
                    "checkpoint": None,
                    "pruning": None,
                }
                if height in expected_checkpoint_heights:
                    checkpoint = finalized.block.checkpoint
                    if checkpoint is None:
                        raise RuntimeError(
                            f"checkpoint requis absent à la hauteur {height}"
                        )
                    event["checkpoint"] = {
                        "height": height,
                        "block_hash": compute_block_hash(
                            finalized.block.proposal
                        ).hex(),
                        "votes": len(checkpoint.votes),
                    }
                    pruned: dict[str, dict[str, Any]] = {}
                    for node in simulator.nodes:
                        if not node.healthy:
                            continue
                        result = simulator.prune_through_checkpoint(
                            node.node_id, height
                        )
                        summary = _prune_summary(height, result)
                        pruning_by_node[node.node_id].append(summary)
                        pruned[node.node_id] = summary
                    event["pruning"] = pruned
                emit(event)
            if burst_end < block_count:
                await asyncio.sleep(0)

        run_end_ns = time.monotonic_ns()
        total_ns = run_end_ns - run_start_ns
        duration_s = total_ns / 1_000_000_000
        if total_ns <= 0 or duration_s <= 0:
            raise RuntimeError("durée mesurée non strictement positive")
        tps = total_transactions / duration_s
        average_latency_ns = sum(latencies_ns) // len(latencies_ns)
        if tps <= 0 or average_latency_ns <= 0:
            raise RuntimeError("TPS ou latence moyenne non strictement positive")

        result = self._collect_result(
            simulator=simulator,
            parameters=parameters,
            progress=progress,
            latencies_ns=latencies_ns,
            pruning_by_node=pruning_by_node,
            duration_ns=total_ns,
            duration_s=duration_s,
            tps=tps,
            average_latency_ns=average_latency_ns,
        )
        return ScenarioResult(
            scenario_id="",
            requested_name=_CANONICAL_NAME,
            canonical_name=_CANONICAL_NAME,
            status="completed",
            result=result,
        )

    def _collect_result(
        self,
        *,
        simulator: NetworkSimulator,
        parameters: LoadTestParameters,
        progress: list[dict[str, Any]],
        latencies_ns: list[int],
        pruning_by_node: dict[str, list[dict[str, Any]]],
        duration_ns: int,
        duration_s: float,
        tps: float,
        average_latency_ns: int,
    ) -> dict[str, Any]:
        final_height = parameters.block_count
        expected_heights = list(range(final_height + 1))
        expected_checkpoint_heights = [
            height
            for height in CHECKPOINT_HEIGHTS
            if height <= final_height
        ]

        archive_blocks = list(simulator.archive_storage.iter_blocks())
        archive_headers = [block.proposal.header for block in archive_blocks]
        if [header.height for header in archive_headers] != expected_heights:
            raise RuntimeError(
                f"hauteurs d'archive non contiguës 0..{final_height}"
            )
        if archive_blocks[0].proposal.transactions != ():
            raise RuntimeError("genèse d'archive non vide")
        if archive_headers[0].previous_hash != b"\x00" * 32:
            raise RuntimeError("previous_hash de genèse d'archive incohérent")
        archive_transactions = sum(
            len(block.proposal.transactions) for block in archive_blocks
        )
        expected_transactions = final_height * parameters.tx_per_block
        if archive_transactions != expected_transactions:
            raise RuntimeError(
                "compteur de transactions d'archive incohérent"
            )
        archive_checkpoint_heights = [
            block.proposal.header.height
            for block in archive_blocks
            if block.checkpoint is not None
        ]
        if archive_checkpoint_heights != expected_checkpoint_heights:
            raise RuntimeError("checkpoints d'archive incohérents")

        node_stats: dict[str, dict[str, Any]] = {}
        checkpoints_votes_by_node: dict[str, dict[int, int]] = {}
        for node in simulator.nodes:
            node_id = node.node_id
            storage = simulator.active_storages[node_id]
            headers = list(storage.iter_headers())
            if [header.height for header in headers] != expected_heights:
                raise RuntimeError(
                    f"en-têtes actifs incomplets sur {node_id}"
                )
            for height, (header, archive_header) in enumerate(
                zip(headers, archive_headers)
            ):
                if header != archive_header:
                    raise RuntimeError(
                        f"en-tête actif divergent de l'archive sur {node_id} "
                        f"à la hauteur {height}"
                    )
            if headers[0].transactions_root != _EMPTY_TX_ROOT:
                raise RuntimeError(
                    f"en-tête de genèse non vide sur {node_id}"
                )
            if headers[0].previous_hash != b"\x00" * 32:
                raise RuntimeError(
                    f"previous_hash de genèse incohérent sur {node_id}"
                )
            for height in range(1, final_height + 1):
                expected_previous_hash = compute_block_hash(
                    archive_blocks[height - 1].proposal
                )
                if headers[height].previous_hash != expected_previous_hash:
                    raise RuntimeError(
                        f"chaînage previous_hash incohérent sur {node_id} "
                        f"à la hauteur {height}"
                    )
            active_blocks = list(storage.iter_blocks())
            node_pruning = pruning_by_node.get(node_id, [])
            last_purged = (
                node_pruning[-1]["purged_through_height"]
                if node_pruning
                else -1
            )
            active_start = 0 if last_purged < 0 else last_purged + 1
            expected_active_heights = list(
                range(active_start, final_height + 1)
            )
            if [
                block.proposal.header.height for block in active_blocks
            ] != expected_active_heights:
                raise RuntimeError(
                    f"fenêtre active incohérente sur {node_id}"
                )
            if active_blocks != [
                archive_blocks[height] for height in expected_active_heights
            ]:
                raise RuntimeError(
                    f"blocs actifs divergents de l'archive sur {node_id}"
                )
            active_transactions = sum(
                len(block.proposal.transactions) for block in active_blocks
            )
            purged_transactions = sum(
                event["removed_transactions"] for event in node_pruning
            )
            if (
                active_transactions + purged_transactions
                != archive_transactions
            ):
                raise RuntimeError(
                    f"compteurs purge/actif incohérents sur {node_id}"
                )
            stored_checkpoints = list(storage.iter_checkpoints())
            if [
                checkpoint.height for checkpoint in stored_checkpoints
            ] != expected_checkpoint_heights:
                raise RuntimeError(
                    f"checkpoints actifs incohérents sur {node_id}"
                )
            votes_by_height: dict[int, int] = {}
            for checkpoint in stored_checkpoints:
                archived_block = archive_blocks[checkpoint.height]
                if archived_block.checkpoint != checkpoint:
                    raise RuntimeError(
                        f"checkpoint actif divergent sur {node_id}"
                    )
                if not checkpoint.votes:
                    raise RuntimeError(
                        f"votes de checkpoint absents sur {node_id}"
                    )
                if storage.read_header(checkpoint.height).height != (
                    checkpoint.height
                ):
                    raise RuntimeError(
                        f"en-tête de checkpoint absent sur {node_id}"
                    )
                votes_by_height[checkpoint.height] = len(checkpoint.votes)
            checkpoints_votes_by_node[node_id] = votes_by_height

            node_stats[node_id] = {
                "block_count": len(active_blocks),
                "header_count": len(headers),
                "transaction_count": active_transactions,
                "purged_transaction_count": purged_transactions,
                "checkpoint_count": len(stored_checkpoints),
                "active_heights": expected_active_heights,
                "header_heights": [
                    header.height for header in headers
                ],
                "checkpoint_heights": [
                    checkpoint.height
                    for checkpoint in stored_checkpoints
                ],
            }

        checkpoint_summary = []
        for height in expected_checkpoint_heights:
            block = archive_blocks[height]
            checkpoint = block.checkpoint
            if checkpoint is None:
                raise RuntimeError(
                    f"checkpoint d'archive absent à la hauteur {height}"
                )
            checkpoint_summary.append(
                {
                    "height": height,
                    "block_hash": compute_block_hash(
                        block.proposal
                    ).hex(),
                    "votes": len(checkpoint.votes),
                    "votes_by_node": {
                        node_id: votes_by_height[height]
                        for node_id, votes_by_height in (
                            checkpoints_votes_by_node.items()
                        )
                    },
                }
            )

        pruning_summary = {
            node_id: {
                "removed_transactions": sum(
                    event["removed_transactions"] for event in events
                ),
                "removed_votes": sum(
                    event["removed_votes"] for event in events
                ),
                "removed_bytes": sum(
                    event["removed_bytes"] for event in events
                ),
                "prune_log_rows": sum(
                    1 for event in events if event["prune_log_id"] is not None
                ),
                "events": events,
            }
            for node_id, events in pruning_by_node.items()
        }

        info = simulator.backend.info
        return {
            "parameters": {
                "block_count": parameters.block_count,
                "tx_per_block": parameters.tx_per_block,
                "burst_size": parameters.burst_size,
                "max_burst_blocks": MAX_BURST_BLOCKS,
                "total_transactions": final_height * parameters.tx_per_block,
                "burst_count": (
                    final_height + parameters.burst_size - 1
                )
                // parameters.burst_size,
                "checkpoint_heights": list(expected_checkpoint_heights),
                "checkpoint_interval": CHECKPOINT_INTERVAL,
                "retention_blocks": RETENTION_BLOCKS,
            },
            "final_height": final_height,
            "archive": {
                "block_count": len(archive_blocks),
                "header_count": len(archive_blocks),
                "transaction_count": archive_transactions,
                "checkpoint_count": len(archive_checkpoint_heights),
                "checkpoint_heights": archive_checkpoint_heights,
                "heights": expected_heights,
            },
            "active": node_stats,
            "checkpoints": checkpoint_summary,
            "pruning": pruning_summary,
            "metrics": {
                "duration_ns": duration_ns,
                "duration_s": duration_s,
                "tps": tps,
                "throughput_tps": tps,
                "average_latency_ns": average_latency_ns,
                "average_latency_ms": average_latency_ns / 1_000_000,
                "finalization_latencies_ns": list(latencies_ns),
                "finalization_count": len(latencies_ns),
                "transactions": final_height * parameters.tx_per_block,
                "blocks": len(archive_blocks),
            },
            "host_metrics": _host_metrics(),
            "progress": progress,
            "crypto_mode": info.mode,
            "crypto_backend": info.name,
            "crypto_public_key_bytes": info.public_key_bytes,
            "crypto_secret_key_bytes": info.secret_key_bytes,
            "crypto_signature_bytes": info.signature_bytes,
            "crypto_sizes": {
                "public_key_bytes": info.public_key_bytes,
                "secret_key_bytes": info.secret_key_bytes,
                "signature_bytes": info.signature_bytes,
            },
        }


__all__ = [
    "BLOCK_COUNT",
    "CHECKPOINT_HEIGHTS",
    "CHECKPOINT_INTERVAL",
    "LoadTestParameters",
    "LoadTestScenario",
    "MAX_BURST_BLOCKS",
    "RETENTION_BLOCKS",
    "TX_PER_BLOCK",
]
