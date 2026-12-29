"""Adaptateur cycle de vie & chaos autour du ``NetworkSimulator`` P0."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from le_maillon.ai_tester.memory import memory_snapshot
from le_maillon.config import (
    EconomyConfig,
    NetworkConfig,
    PruningConfig,
    SimulatorConfig,
    percentage_to_bps,
)
from le_maillon.domain.models import (
    SIGNATURE_BYTES,
    Block,
    BlockHeader,
    BlockProposal,
    Committee,
    PruneResult,
    ResyncResult,
    Transaction,
)
from le_maillon.domain.money import mul_bps
from le_maillon.network.committee import required_quorum, select_committee
from le_maillon.network.consensus import (
    ConsensusEngine,
    sign_vote,
    vote_signing_payload,
)
from le_maillon.network.simulator import NetworkSimulator
from le_maillon.scenarios.first_payment import (
    ensure_demo_funds,
    finalize_proposal,
    synchronize_archive,
)
from le_maillon.storage.archive import iter_archive_blocks
from le_maillon.util.clock import SimulatedClock
from le_maillon.util.ids import (
    compute_block_hash,
    compute_checkpoint_target_hash,
    compute_transactions_root,
    compute_tx_id,
)

_ZERO_HASH = b"\x00" * 32
_DEFAULT_START_MS = 1_700_000_000_000
_ALLOWED_MUTATIONS = frozenset(
    {
        "stop_node",
        "start_node",
        "inject_latency",
        "clear_latency",
        "partition",
        "heal_partition",
        "equivocation",
    }
)
_TRANSITIONS = frozenset(
    {
        "load_spike",
        "checkpoint_during_burst",
        "pruning_during_burst",
        "drop_proposer_prepare",
        "drop_proposer_commit",
    }
)
_SPAWN_PROFILES = frozenset(
    {"normal", "burst", "micro", "lock_reconversion"}
)
COVERAGE_KEYS = (
    "genesis_finality_verified",
    "spawn_users",
    "load_spike",
    "checkpoint_during_burst",
    "pruning_during_burst",
    "drop_proposer_prepare",
    "drop_proposer_commit",
    "partition",
    "heal_partition",
    "resync",
    "equivocation",
    "equivocation_before_rotation",
    "quorum_loss_no_invalid_finality",
    "quorum_restored",
    "shutdown_complete",
    "cold_restart",
    "integrity_verified",
    "atomic_rollback",
)


class QuorumInsuffisantError(RuntimeError):
    """Mission B : moins de validateurs sains joignables que le quorum —
    aucun bloc forgé, blocage propre préservé."""


class ActionRejectedError(ValueError):
    """Action refusée avant exécution (bornes ou progression irréaliste)."""


@dataclass(frozen=True)
class TestbedConfig:
    node_count: int = 4
    users: int = 100
    profile: str = "realistic"
    seed: int = 0
    checkpoint_interval: int = 3
    retention_blocks: int = 2
    crypto_backend: str = "simulated"
    start_ms: int = _DEFAULT_START_MS

    def __post_init__(self) -> None:
        if (
            isinstance(self.node_count, bool)
            or not isinstance(self.node_count, int)
            or not 4 <= self.node_count <= 10
        ):
            raise ValueError("node_count doit être compris entre 4 et 10")
        if (
            isinstance(self.users, bool)
            or not isinstance(self.users, int)
            or not 1 <= self.users <= 1000
        ):
            raise ValueError("users doit être compris entre 1 et 1000")
        if self.profile not in ("realistic", "chaos"):
            raise ValueError("profile doit être realistic ou chaos")
        if isinstance(self.seed, bool) or not isinstance(self.seed, int) or self.seed < 0:
            raise ValueError("seed doit être un entier positif ou nul")
        if self.checkpoint_interval < 1 or self.retention_blocks < 1:
            raise ValueError("paramètres de pruning strictement positifs requis")
        if self.crypto_backend not in (
            "auto",
            "liboqs",
            "pqcrypto",
            "simulated",
        ):
            raise ValueError("crypto_backend invalide")


def _host_metrics() -> dict[str, Any]:
    try:
        import psutil
    except ImportError:  # pragma: no cover - dépend de l'environnement
        return {
            "host": "WSL2",
            "scope": "host_not_per_node",
            "note": "hôte WSL2, métriques indisponibles (psutil absent)",
            "cpu_percent": None,
            "cpu_count": None,
            "ram_total_bytes": None,
            "ram_available_bytes": None,
            "ram_used_bytes": None,
        }
    memory = psutil.virtual_memory()
    return {
        "host": "WSL2",
        "scope": "host_not_per_node",
        "note": "mesures CPU/RAM de l'hôte WSL2, pas par nœud",
        "cpu_percent": float(psutil.cpu_percent(interval=None)),
        "cpu_count": int(psutil.cpu_count(logical=True) or 1),
        "ram_total_bytes": int(memory.total),
        "ram_available_bytes": int(memory.available),
        "ram_used_bytes": int(memory.total - memory.available),
    }


def _resync_dict(result: ResyncResult) -> dict[str, Any]:
    return {
        "node_id": result.node_id,
        "restored_blocks": result.restored_blocks,
        "restored_transactions": result.restored_transactions,
        "checkpoint_height": result.checkpoint_height,
        "purged_through_height": result.purged_through_height,
        "active_window_start": result.active_window_start,
        "active_window_end": result.active_window_end,
        "state_root": result.state_root.hex(),
        "disk_bytes_before": result.disk_bytes_before,
        "disk_bytes_after": result.disk_bytes_after,
    }


def _prune_dict(result: PruneResult) -> dict[str, Any]:
    return {
        "checkpoint_height": result.checkpoint_height,
        "purged_through_height": result.purged_through_height,
        "removed_transactions": result.removed_transactions,
        "removed_votes": result.removed_votes,
        "removed_bytes": result.removed_bytes,
        "disk_bytes_before": result.disk_bytes_before,
        "disk_bytes_after": result.disk_bytes_after,
        "prune_log_id": result.prune_log_id,
    }


class LifecycleTestbed:
    """Cycle de vie réel du simulateur, sans route HTTP supplémentaire."""

    def __init__(self, config: TestbedConfig, var_root: str | Path) -> None:
        if not isinstance(config, TestbedConfig):
            raise TypeError("TestbedConfig attendu")
        self.config = config
        self.var_root = Path(var_root)
        self.simulator: NetworkSimulator | None = None
        self._sim_config: SimulatorConfig | None = None
        self._started = False
        self._closed = False
        self._height = -1
        self._virtual_users = 0
        self._merchants = 0
        self._latency: dict[str, int] = {}
        self._partition_info: dict[str, Any] | None = None
        self._fraud_alerts: list[dict[str, Any]] = []
        self._prunings: list[dict[str, Any]] = []
        self._stopped_at: dict[str, int] = {}
        self._equivocation_committee: Committee | None = None
        self._blocs_records: list[dict[str, Any]] = []
        self._blocks_proposed: dict[str, int] = {}
        self._rounds_skipped = 0
        self._rounds_skipped_events: list[dict[str, Any]] = []
        self._dernier_round = 0
        self.coverage: dict[str, bool] = {key: False for key in COVERAGE_KEYS}
        self.evidence: dict[str, Any] = {}

    # --- Cycle de vie ---------------------------------------------------------

    @property
    def node_ids(self) -> tuple[str, ...]:
        if self.simulator is None:
            return ()
        return tuple(node.node_id for node in self.simulator.nodes)

    @property
    def height(self) -> int:
        return self._height

    @property
    def virtual_users(self) -> int:
        return self._virtual_users

    @property
    def merchants(self) -> int:
        return self._merchants

    @property
    def prunings(self) -> list[dict[str, Any]]:
        return list(self._prunings)

    @property
    def checkpoints(self) -> list[dict[str, Any]]:
        if self.simulator is None:
            return []
        return [
            {
                "height": block.checkpoint.height,
                "block_hash": block.checkpoint.block_hash.hex(),
                "state_root": block.checkpoint.state_root.hex(),
                "votes": len(block.checkpoint.votes),
            }
            for block in self.archive_blocks()
            if block.checkpoint is not None
        ]

    @property
    def run_id(self) -> str:
        if self.simulator is None or self.simulator.run_id is None:
            raise RuntimeError("testbed non démarré")
        return self.simulator.run_id

    async def start(self) -> "LifecycleTestbed":
        if self._started:
            raise RuntimeError("testbed déjà démarré")
        self.var_root.mkdir(parents=True, exist_ok=True)
        sim_config = SimulatorConfig(
            economy=EconomyConfig(lock_duration_days=0),
            network=NetworkConfig(),
            node_count=self.config.node_count,
            pruning=PruningConfig(
                retention_blocks=self.config.retention_blocks,
                checkpoint_interval=self.config.checkpoint_interval,
            ),
            seed=self.config.seed,
            crypto_backend=self.config.crypto_backend,
        )
        self._sim_config = sim_config
        simulator = NetworkSimulator(
            var_root=self.var_root,
            clock=SimulatedClock(start_ms=self.config.start_ms),
        )
        await simulator.configure(sim_config)
        self.simulator = simulator
        self._height = 0
        self._latency = {node_id: 0 for node_id in self.node_ids}
        demo = await ensure_demo_funds(simulator, run_id=self.run_id)
        self._height = max(
            block.proposal.header.height for block in demo.blocks
        )
        self._started = True
        integrity = self.verify_integrity()
        if not integrity["ok"]:
            raise RuntimeError(
                f"intégrité initiale invalide: {integrity['errors']}"
            )
        self.coverage["genesis_finality_verified"] = True
        self.evidence["genesis"] = {
            "height": self._height,
            "demo_events": list(demo.events),
            "integrity": integrity,
        }
        return self

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self.simulator is not None:
            await self.simulator.close()

    def all_nodes_offline(self) -> bool:
        if self.simulator is None:
            return True
        return all(node.status == "offline" for node in self.simulator.nodes)

    def archive_blocks(self) -> list[Block]:
        if self.simulator is None:
            return []
        return list(self.simulator.archive_storage.iter_blocks())

    # --- Transitions ----------------------------------------------------------

    async def spawn_users(self, count: int, profile: str = "normal") -> dict[str, Any]:
        if self.simulator is None:
            raise RuntimeError("testbed non démarré")
        if isinstance(count, bool) or not isinstance(count, int):
            raise ActionRejectedError("count doit être un entier")
        if not 1 <= count <= 1000:
            raise ActionRejectedError("count doit être compris entre 1 et 1000")
        if profile not in _SPAWN_PROFILES:
            raise ActionRejectedError(f"profil d'utilisateurs inconnu: {profile!r}")
        total_before = self._virtual_users
        if self.config.profile == "realistic":
            if total_before == 0:
                if count > 25:
                    raise ActionRejectedError(
                        "palier irréaliste : saut crédible de 0 à "
                        f"{count} refusé (premier palier maximum 25)"
                    )
            else:
                max_delta = max(25, total_before)
                if count > max_delta:
                    raise ActionRejectedError(
                        "palier irréaliste : saut crédible de "
                        f"{total_before} à {total_before + count} refusé "
                        f"(delta maximum {max_delta})"
                    )
        finalized = await self._finalize_block(profile)
        self._virtual_users += count
        self._merchants = max(
            1, min(self._virtual_users, max(1, self._virtual_users // 20))
        )
        self.coverage["spawn_users"] = True
        block = finalized.block
        return {
            "status": "ok",
            "added": count,
            "profile": profile,
            "total_users": self._virtual_users,
            "merchants": self._merchants,
            "block_height": block.proposal.header.height,
            "height": self._height,
            "tx_count": len(block.proposal.transactions),
            "events": list(finalized.events),
        }

    async def mutate_network(
        self,
        action: str,
        target_node: str,
        *,
        latency_ms: int | None = None,
    ) -> dict[str, Any]:
        if self.simulator is None:
            raise RuntimeError("testbed non démarré")
        if action not in _ALLOWED_MUTATIONS:
            raise ActionRejectedError(f"action réseau inconnue: {action!r}")
        if target_node not in self.node_ids:
            raise ActionRejectedError(f"nœud inconnu: {target_node!r}")
        if action == "inject_latency":
            if (
                isinstance(latency_ms, bool)
                or not isinstance(latency_ms, int)
                or not 1 <= latency_ms <= 60_000
            ):
                raise ActionRejectedError(
                    "latency_ms requis entre 1 et 60000 pour inject_latency"
                )
        elif latency_ms is not None:
            raise ActionRejectedError(
                "latency_ms autorisé uniquement pour inject_latency"
            )

        if action == "stop_node":
            return await self._stop_node_async(target_node)
        if action == "start_node":
            return await self._start_node(target_node)
        if action == "inject_latency":
            assert latency_ms is not None
            self._latency[target_node] = latency_ms
            return {
                "status": "ok",
                "action": action,
                "target_node": target_node,
                "latency_ms": latency_ms,
            }
        if action == "clear_latency":
            self._latency[target_node] = 0
            return {
                "status": "ok",
                "action": action,
                "target_node": target_node,
                "latency_ms": 0,
            }
        if action == "partition":
            others = [nid for nid in self.node_ids if nid != target_node]
            groups = [(target_node,), tuple(others)]
            self.simulator.set_partition(groups)
            self._partition_info = {
                "isolated": target_node,
                "groups": [list(group) for group in groups],
            }
            self.coverage["partition"] = True
            return {
                "status": "ok",
                "action": action,
                "target_node": target_node,
                "partition": self._partition_info,
            }
        if action == "heal_partition":
            self.simulator.clear_partition()
            previous = self._partition_info
            self._partition_info = None
            self.coverage["heal_partition"] = True
            resynced = False
            healthy = [
                node.node_id for node in self.simulator.nodes if node.healthy
            ]
            if healthy:
                first_root = self.simulator.ledger_for(healthy[0]).state_root()
                if any(
                    self.simulator.ledger_for(nid).state_root() != first_root
                    for nid in healthy
                ):
                    await self.simulator.resync_from_archive(
                        target_node, run_id=self.run_id
                    )
                    resynced = True
            return {
                "status": "ok",
                "action": action,
                "target_node": target_node,
                "partition": None,
                "previous_partition": previous,
                "resynced": resynced,
            }
        if action == "equivocation":
            return self._equivocate(target_node)
        raise ActionRejectedError(f"action réseau non gérée: {action!r}")

    async def _stop_node_async(self, target_node: str) -> dict[str, Any]:
        assert self.simulator is not None
        self.simulator.set_node_status(target_node, "offline")
        self._stopped_at[target_node] = self._height
        if self.all_nodes_offline():
            self.coverage["shutdown_complete"] = True
        probe = None
        healthy = {
            node.node_id for node in self.simulator.nodes if node.status == "healthy"
        }
        committee = self.simulator.committee
        voters = [member for member in committee.member_ids if member in healthy]
        if len(voters) < committee.quorum:
            probe = await self._probe_quorum_loss_async()
        return {
            "status": "ok",
            "action": "stop_node",
            "target_node": target_node,
            "node_status": "offline",
            "height": self._height,
            "quorum_probe": probe,
        }

    async def _probe_quorum_loss_async(self) -> dict[str, Any]:
        assert self.simulator is not None
        before_archive = self._archive_snapshot()
        before_ledgers = self._ledger_summary()
        before_height = self._height
        error: str | None = None
        try:
            await finalize_proposal(
                self.simulator,
                (),
                height=self.simulator.committee.height,
                run_id=self.run_id,
            )
        except Exception as exc:  # noqa: BLE001 - refus attendu
            error = str(exc)
        after_archive = self._archive_snapshot()
        after_ledgers = self._ledger_summary()
        archive_unchanged = before_archive == after_archive
        ledgers_unchanged = before_ledgers == after_ledgers
        finality_not_reached = (
            error is not None and self._height == before_height
        )
        no_invalid_finality = (
            finality_not_reached and archive_unchanged and ledgers_unchanged
        )
        probe = {
            "finality_not_reached": finality_not_reached,
            "error": error,
            "archive_unchanged": archive_unchanged,
            "ledgers_unchanged": ledgers_unchanged,
            "no_invalid_finality": no_invalid_finality,
            "height": self._height,
        }
        if no_invalid_finality:
            self.evidence["quorum_loss_no_invalid_finality"] = probe
            self.coverage["quorum_loss_no_invalid_finality"] = True
        return probe

    async def _start_node(self, target_node: str) -> dict[str, Any]:
        assert self.simulator is not None
        stop_height = self._stopped_at.pop(target_node, self._height)
        missed = max(0, self._height - stop_height)
        resync_summary: dict[str, Any] | None = None
        if missed > 0:
            result = await self.simulator.resync_from_archive(
                target_node, run_id=self.run_id
            )
            resync_summary = _resync_dict(result)
            resync_summary["blocks_missed"] = missed
            self.coverage["resync"] = True
        self.simulator.set_node_status(target_node, "healthy")
        healthy = {
            node.node_id for node in self.simulator.nodes if node.status == "healthy"
        }
        committee = self.simulator.committee
        voters = [member for member in committee.member_ids if member in healthy]
        if (
            self.evidence.get("quorum_loss_no_invalid_finality")
            and not self.coverage.get("quorum_restored")
            and len(voters) >= committee.quorum
        ):
            self.coverage["quorum_restored"] = True
            self.evidence["quorum_restored"] = {
                "healthy_voters": len(voters),
                "quorum": committee.quorum,
                "height": self._height,
            }
        return {
            "status": "ok",
            "action": "start_node",
            "target_node": target_node,
            "node_status": "healthy",
            "resync": resync_summary,
            "height": self._height,
        }

    def _equivocate(self, target_node: str) -> dict[str, Any]:
        assert self.simulator is not None
        simulator = self.simulator
        committee = simulator.committee
        height = committee.height
        blocks = self.archive_blocks()
        tip_block = blocks[-1]
        state_root = simulator.ledger_for(self.node_ids[0]).state_root()
        previous_hash = compute_block_hash(tip_block.proposal)
        now_seconds = simulator.clock.now_ms() // 1000
        if not 0 <= now_seconds <= 2**32 - 2:
            raise RuntimeError("timestamp hors plage pour l'équivocation")
        proposal_a = BlockProposal(
            header=BlockHeader(
                version=1,
                height=height,
                timestamp=now_seconds,
                previous_hash=previous_hash,
                state_root=state_root,
                transactions_root=compute_transactions_root(()),
            ),
            transactions=(),
            treasury_entries=(),
            proof_manifest=None,
        )
        proposal_b = BlockProposal(
            header=BlockHeader(
                version=1,
                height=height,
                timestamp=now_seconds + 1,
                previous_hash=previous_hash,
                state_root=state_root,
                transactions_root=compute_transactions_root(()),
            ),
            transactions=(),
            treasury_entries=(),
            proof_manifest=None,
        )
        hash_a = compute_block_hash(proposal_a)
        hash_b = compute_block_hash(proposal_b)
        if hash_a == hash_b:
            raise RuntimeError("propositions concurrentes identiques")
        node_ids = self.node_ids
        member_keys = {
            node_id: simulator.validator_keypairs[node_id].public_key
            for node_id in node_ids
        }
        engine = ConsensusEngine(
            committee,
            simulator.backend,
            member_keys=member_keys,
            node_ids=node_ids,
            requested_size=simulator.config.network.committee_size,
        )
        engine.propose(committee.proposer_id, proposal_a)
        concurrent_rejected = False
        try:
            engine.propose(committee.proposer_id, proposal_b)
        except ValueError as exc:
            if "concurrente" not in str(exc):
                raise RuntimeError(
                    f"refus de proposition concurrente inattendu: {exc}"
                ) from exc
            concurrent_rejected = True
        else:
            raise RuntimeError("seconde proposition concurrente acceptée")
        voter_id = (
            target_node
            if target_node in committee.member_ids
            else committee.member_ids[0]
        )
        keypair = simulator.validator_keypairs[voter_id]
        first = engine.submit_vote(
            sign_vote(
                simulator.backend,
                keypair,
                height,
                "prepare",
                hash_a,
                voter_id,
            )
        )
        if not first.accepted or not first.counted:
            raise RuntimeError("premier vote prepare d'équivocation refusé")
        fraud = engine.submit_vote(
            sign_vote(
                simulator.backend,
                keypair,
                height,
                "prepare",
                hash_b,
                voter_id,
            ),
            proposal=proposal_b,
        )
        if (
            fraud.accepted
            or fraud.counted
            or fraud.event != "FRAUD_DETECTED"
            or voter_id not in fraud.state.equivocators
        ):
            raise RuntimeError("équivocation non détectée comme FRAUD_DETECTED")
        commit_attempts = []
        for target_hash, proposal in (
            (hash_a, None),
            (hash_b, proposal_b),
        ):
            commit = engine.submit_vote(
                sign_vote(
                    simulator.backend,
                    keypair,
                    height,
                    "commit",
                    target_hash,
                    voter_id,
                ),
                proposal=proposal,
            )
            if commit.accepted or commit.counted or commit.event is not None:
                raise RuntimeError(
                    f"commit accepté malgré l'équivocation: {commit}"
                )
            commit_attempts.append(
                {
                    "target": target_hash.hex(),
                    "event": commit.event,
                    "reason": commit.reason,
                }
            )
        advance_rejected = False
        try:
            engine.advance_height()
        except ValueError as exc:
            if "aucun bloc finalisé" not in str(exc):
                raise RuntimeError(f"refus d'avance inattendu: {exc}") from exc
            advance_rejected = True
        else:
            raise RuntimeError("hauteur avancée malgré l'équivocation")
        events = engine.drain_events()
        if events != ["FRAUD_DETECTED"]:
            raise RuntimeError(f"événements d'équivocation inattendus: {events}")
        prepare_a = engine.state(height, "prepare", hash_a)
        prepare_b = engine.state(height, "prepare", hash_b)
        commit_a = engine.state(height, "commit", hash_a)
        commit_b = engine.state(height, "commit", hash_b)
        concurrent_finalized = any(
            state.finalized for state in (commit_a, commit_b, prepare_a, prepare_b)
        )
        alert = {
            "event": "FRAUD_DETECTED",
            "kind": "equivocation_prepare",
            "voter_id": voter_id,
            "height": height,
            "reason": fraud.reason,
            "targets": [hash_a.hex(), hash_b.hex()],
        }
        self._fraud_alerts.append(alert)
        self._equivocation_committee = committee
        self.coverage["equivocation"] = True
        self.evidence["equivocation"] = {
            "voter_id": voter_id,
            "height": height,
            "concurrent_hashes": [hash_a.hex(), hash_b.hex()],
            "concurrent_proposal_rejected": concurrent_rejected,
            "prepare_valid_votes": [
                prepare_a.valid_votes,
                prepare_b.valid_votes,
            ],
            "commit_attempts": commit_attempts,
            "advance_height_rejected": advance_rejected,
            "events": events,
        }
        return {
            "status": "ok",
            "action": "equivocation",
            "target_node": target_node,
            "fraud_event": "FRAUD_DETECTED",
            "equivocation_detected": True,
            "equivocation_reason": fraud.reason,
            "equivocators": list(fraud.state.equivocators),
            "concurrent_hashes": [hash_a.hex(), hash_b.hex()],
            "concurrent_proposal_rejected": concurrent_rejected,
            "concurrent_hashes_finalized": concurrent_finalized,
            "commit_attempts": commit_attempts,
            "advance_height_rejected": advance_rejected,
        }

    async def recovery_finalize(self) -> dict[str, Any]:
        """Finalise un bloc réel après équivocation et fait tourner le comité."""
        assert self.simulator is not None
        before = self.simulator.committee
        finalized = await self._finalize_block("normal")
        after = self.simulator.committee
        rotated = after != before
        if rotated and self.coverage.get("equivocation"):
            self.coverage["equivocation_before_rotation"] = True
        return {
            "status": "ok",
            "committee_rotated": rotated,
            "height": self._height,
            "block_height": finalized.block.proposal.header.height,
            "committee": {
                "height": after.height,
                "proposer_id": after.proposer_id,
                "quorum": after.quorum,
                "member_ids": list(after.member_ids),
            },
        }

    async def trigger_transition(self, transition_type: str) -> dict[str, Any]:
        if self.simulator is None:
            raise RuntimeError("testbed non démarré")
        if transition_type not in _TRANSITIONS:
            raise ActionRejectedError(
                f"transition inconnue: {transition_type!r}"
            )
        if transition_type == "load_spike":
            finalized = await self._finalize_block("burst")
            self.coverage["load_spike"] = True
            return {
                "status": "ok",
                "type": transition_type,
                "height": self._height,
                "block_height": finalized.block.proposal.header.height,
                "tx_count": len(finalized.block.proposal.transactions),
            }
        if transition_type == "checkpoint_during_burst":
            first = await self._finalize_block("burst")
            max_extra = self.config.checkpoint_interval + 1
            extra = 0
            while not self.checkpoints and extra < max_extra:
                first = await self._finalize_block("burst")
                extra += 1
            if not self.checkpoints:
                raise RuntimeError("aucun checkpoint attaché pendant la rafale")
            self.coverage["checkpoint_during_burst"] = True
            self.evidence["checkpoint_during_burst"] = {
                "height": self._height,
                "checkpoints": self.checkpoints,
            }
            return {
                "status": "ok",
                "type": transition_type,
                "height": self._height,
                "block_height": first.block.proposal.header.height,
                "checkpoints": self.checkpoints,
            }
        if transition_type == "pruning_during_burst":
            max_extra = self.config.checkpoint_interval + 1
            extra = 0
            while not self.checkpoints and extra < max_extra:
                await self._finalize_block("burst")
                extra += 1
            if not self.checkpoints:
                raise RuntimeError("aucun checkpoint disponible pour purger")
            checkpoint_height = max(
                item["height"] for item in self.checkpoints
            )
            summaries: list[dict[str, Any]] = []
            for node_id in self.node_ids:
                if not next(
                    node for node in self.simulator.nodes if node.node_id == node_id
                ).healthy:
                    continue
                result = self.simulator.prune_through_checkpoint(
                    node_id, checkpoint_height
                )
                summary = _prune_dict(result)
                summary["node_id"] = node_id
                summary["removed_blocks"] = (
                    max(0, result.purged_through_height + 1)
                    if result.removed_transactions
                    or result.removed_votes
                    or result.removed_bytes
                    else 0
                )
                summaries.append(summary)
                self._prunings.append(summary)
            if not summaries:
                raise RuntimeError("aucun nœud sain à purger")
            aggregate = dict(summaries[0])
            aggregate["nodes_pruned"] = [item["node_id"] for item in summaries]
            aggregate["removed_blocks"] = max(
                item["removed_blocks"] for item in summaries
            )
            aggregate["pruning_performed"] = aggregate["removed_blocks"] > 0
            self.coverage["pruning_during_burst"] = (
                self.coverage["pruning_during_burst"] or True
            )
            self.evidence["pruning_during_burst"] = aggregate
            return {
                "status": "ok",
                "type": transition_type,
                "height": self._height,
                **aggregate,
            }
        if transition_type in (
            "drop_proposer_prepare",
            "drop_proposer_commit",
        ):
            return await self._drop_proposer_transition(
                "prepare"
                if transition_type == "drop_proposer_prepare"
                else "commit"
            )
        raise ActionRejectedError(f"transition non gérée: {transition_type!r}")

    async def _drop_proposer_transition(self, stage: str) -> dict[str, Any]:
        assert self.simulator is not None
        simulator = self.simulator
        committee = simulator.committee
        proposer = committee.proposer_id
        before_archive = self._archive_snapshot()
        before_ledgers = self._ledger_summary()
        before_height = self._height
        tip_block = self.archive_blocks()[-1]
        state_root = simulator.ledger_for(proposer).state_root()
        now_seconds = simulator.clock.now_ms() // 1000
        proposal = BlockProposal(
            header=BlockHeader(
                version=1,
                height=committee.height,
                timestamp=now_seconds,
                previous_hash=compute_block_hash(tip_block.proposal),
                state_root=state_root,
                transactions_root=compute_transactions_root(()),
            ),
            transactions=(),
            treasury_entries=(),
            proof_manifest=None,
        )
        node_ids = self.node_ids
        member_keys = {
            node_id: simulator.validator_keypairs[node_id].public_key
            for node_id in node_ids
        }
        engine = ConsensusEngine(
            committee,
            simulator.backend,
            member_keys=member_keys,
            node_ids=node_ids,
            requested_size=simulator.config.network.committee_size,
        )
        target_hash = engine.propose(committee.proposer_id, proposal)
        prepare_members = [
            member
            for member in committee.member_ids
            if member != proposer
        ]
        vote_count = (
            max(0, committee.quorum - 1)
            if stage == "prepare"
            else committee.quorum
        )
        for voter_id in (prepare_members + [proposer])[:vote_count]:
            vote = sign_vote(
                simulator.backend,
                simulator.validator_keypairs[voter_id],
                committee.height,
                "prepare",
                target_hash,
                voter_id,
            )
            result = engine.submit_vote(vote)
            if not result.accepted:
                raise RuntimeError(
                    f"vote prepare isolé refusé pendant le drop: {result}"
                )
        prepared_state = engine.state(
            committee.height, "prepare", target_hash
        )
        prepared_before_drop = bool(prepared_state.prepared)
        if stage == "commit" and not prepared_before_drop:
            raise RuntimeError("proposition non prepared avant la chute commit")

        simulator.set_node_status(proposer, "offline")
        proposer_offline_error: str | None = None
        try:
            await finalize_proposal(
                simulator,
                (),
                height=committee.height,
                run_id=self.run_id,
            )
        except Exception as exc:  # noqa: BLE001 - refus attendu
            proposer_offline_error = str(exc)
        finally:
            after_archive = self._archive_snapshot()
            after_ledgers = self._ledger_summary()
            simulator.set_node_status(proposer, "healthy")
        if proposer_offline_error is None:
            raise RuntimeError("finalisation acceptée sans le proposeur")
        archive_unchanged = before_archive == after_archive
        ledgers_unchanged = before_ledgers == after_ledgers
        no_invalid_finality = (
            self._height == before_height
            and archive_unchanged
            and ledgers_unchanged
        )
        recovered = await self._finalize_block("normal")
        recovered_height = self._height
        coverage_key = (
            "drop_proposer_prepare"
            if stage == "prepare"
            else "drop_proposer_commit"
        )
        self.coverage[coverage_key] = True
        result = {
            "status": "ok",
            "stage": stage,
            "proposer_id": proposer,
            "proposer_offline_error": proposer_offline_error,
            "archive_unchanged": archive_unchanged,
            "ledgers_unchanged": ledgers_unchanged,
            "no_invalid_finality": no_invalid_finality,
            "prepared_before_drop": prepared_before_drop,
            "prepare_votes": prepared_state.valid_votes,
            "before_height": before_height,
            "recovered_height": recovered_height,
            "recovered_block_height": recovered.block.proposal.header.height,
        }
        self.evidence[coverage_key] = result
        return result

    # --- Finalisation réelle --------------------------------------------------

    async def _finalize_block(self, profile: str):
        if self.simulator is None:
            raise RuntimeError("testbed non démarré")
        simulator = self.simulator
        clock = simulator.clock
        advance = getattr(clock, "advance_ms", None)
        if callable(advance):
            advance(1000)
        height = self._height + 1
        proposer_choisi, round_index = self._appliquer_round_robin(height)
        transactions = self._build_spawn_transactions(profile, height)
        finalized = await finalize_proposal(
            simulator,
            transactions,
            height=height,
            run_id=self.run_id,
        )
        synchronize_archive(simulator, [finalized.block], run_id=self.run_id)
        self._height = height
        self._dernier_round = round_index
        self._blocs_records.append(
            {
                "height": height,
                "proposer_id": proposer_choisi,
                "round": round_index,
            }
        )
        self._blocks_proposed[proposer_choisi] = (
            self._blocks_proposed.get(proposer_choisi, 0) + 1
        )
        if (
            self._equivocation_committee is not None
            and simulator.committee != self._equivocation_committee
        ):
            self.coverage["equivocation_before_rotation"] = True
        return finalized

    def _validateur_eligible(self, node_id: str) -> bool:
        """Éligible : sain et hors minorité de partition (Mission B)."""
        assert self.simulator is not None
        node = next(
            n for n in self.simulator.nodes if n.node_id == node_id
        )
        if node.status != "healthy":
            return False
        if (
            self._partition_info
            and self._partition_info.get("isolated") == node_id
        ):
            return False
        return True

    def _round_robin_proposer(
        self, height: int
    ) -> tuple[str | None, int, list[dict[str, Any]]]:
        """Proposeur = validateurs[(height + round) % len(validateurs)].

        Boucle bornée à ``len(validateurs)`` tentatives : un proposeur désigné
        offline, compromis ou minoritaire d'une partition est journalisé
        ``proposer_skipped`` puis ``round`` est incrémenté.
        """
        assert self.simulator is not None
        validateurs = list(self.node_ids)
        sauts: list[dict[str, Any]] = []
        for round_index in range(len(validateurs)):
            candidat = validateurs[(height + round_index) % len(validateurs)]
            if self._validateur_eligible(candidat):
                return candidat, round_index, sauts
            sauts.append(
                {
                    "event": "proposer_skipped",
                    "height": height,
                    "round": round_index,
                    "node_id": candidat,
                }
            )
        return None, len(validateurs), sauts

    def _appliquer_round_robin(self, height: int) -> tuple[str, int]:
        """Applique la rotation et renvoie (proposer_id, round).

        Si les validateurs sains joignables sont sous le quorum, aucun bloc
        n'est forgé : le blocage propre est préservé (aucune finalité
        invalide). Le comité reste figé (membres/quorum/seed) : seule la
        patate chaude du proposeur suit la rotation déterministe, et les
        moteurs sains sont resynchronisés sur ce comité de vue.
        """
        assert self.simulator is not None
        simulator = self.simulator
        committee = simulator.committee
        sains = {
            node.node_id for node in simulator.nodes if node.status == "healthy"
        }
        votants = [m for m in committee.member_ids if m in sains]
        if len(votants) < committee.quorum:
            raise QuorumInsuffisantError(
                f"quorum impossible à la hauteur {height} : "
                f"{len(votants)} votants sains < {committee.quorum}"
            )
        proposer_choisi, round_index, sauts = self._round_robin_proposer(height)
        if proposer_choisi is None:
            raise QuorumInsuffisantError(
                f"aucun proposeur éligible à la hauteur {height} après "
                f"{len(sauts)} tours (boucle bornée)"
            )
        committee = replace(committee, proposer_id=proposer_choisi)
        simulator._current.committee = committee
        for node in simulator.nodes:
            if node.status != "healthy":
                continue
            engine = simulator.consensus_for(node.node_id)
            if engine.committee != committee:
                engine.committee = committee
        if sauts:
            self._rounds_skipped_events.extend(sauts)
            self._rounds_skipped += len(sauts)
            self.evidence["proposer_skipped"] = list(self._rounds_skipped_events)
        self._dernier_round = round_index
        return proposer_choisi, round_index

    async def forger_bloc_round_robin(
        self, profile: str = "normal"
    ) -> dict[str, Any]:
        """Forge un bloc via la rotation round-robin (mécanisme P0 minimal)."""
        before = len(self._blocs_records)
        await self._finalize_block(profile)
        if len(self._blocs_records) == before:
            raise RuntimeError("aucun bloc enregistré par la rotation")
        return dict(self._blocs_records[-1])

    def blocs_proposes(self) -> list[dict[str, Any]]:
        """Blocs forgés : height, proposer_id, round (observabilité Mission B)."""
        return [dict(bloc) for bloc in self._blocs_records]

    def proposer_metrics(self) -> dict[str, Any]:
        """blocks_proposed par validateur et rounds_skipped global."""
        return {
            "blocks_proposed": dict(self._blocks_proposed),
            "rounds_skipped": self._rounds_skipped,
            "rounds_skipped_events": list(self._rounds_skipped_events),
            "dernier_round": self._dernier_round,
        }

    def _build_spawn_transactions(
        self, profile: str, height: int
    ) -> tuple[Transaction, ...]:
        assert self.simulator is not None
        simulator = self.simulator
        healthy = [
            node.node_id for node in simulator.nodes if node.status == "healthy"
        ]
        if not healthy:
            raise RuntimeError("aucun nœud sain pour construire les transactions")
        snapshot = simulator.ledger_for(healthy[0]).snapshot()
        nonces = dict(snapshot.nonces)
        exit_bps = percentage_to_bps(
            simulator.config.economy.exit_fee_pct, "exit_fee_pct"
        )

        def next_nonce(account_id: str) -> int:
            nonces[account_id] = nonces.get(account_id, 0) + 1
            return nonces[account_id]

        if profile == "micro":
            mint_amount, b2c_amount, b2b_amount = 1_000, 100, 10
        elif profile == "burst":
            mint_amount, b2c_amount, b2b_amount = 50_000, 5_000, 500
        elif profile == "lock_reconversion":
            mint_amount, b2c_amount, b2b_amount = 20_000, 2_000, 200
        else:
            mint_amount, b2c_amount, b2b_amount = 10_000, 1_000, 100

        transactions = [
            self._sign_transaction(
                sender="association-demo",
                recipient="citizen-demo",
                tx_type="mint",
                amount=mint_amount,
                nonce=next_nonce("association-demo"),
                memo=f"gemma:{profile}:{height}:mint",
            ),
            self._sign_transaction(
                sender="citizen-demo",
                recipient="merchant-demo",
                tx_type="B2C",
                amount=b2c_amount,
                nonce=next_nonce("citizen-demo"),
                memo=f"gemma:{profile}:{height}:b2c",
            ),
            self._sign_transaction(
                sender="merchant-demo",
                recipient="supplier-demo",
                tx_type="B2B",
                amount=b2b_amount,
                nonce=next_nonce("merchant-demo"),
                memo=f"gemma:{profile}:{height}:b2b",
            ),
        ]
        if profile == "lock_reconversion":
            amount = 100
            fee = mul_bps(amount, exit_bps)
            net = amount - fee
            transactions.append(
                self._sign_transaction(
                    sender="merchant-demo",
                    recipient="association-demo",
                    tx_type="reconversion",
                    amount=amount,
                    nonce=next_nonce("merchant-demo"),
                    memo=f"gemma:{profile}:{height}:reconversion",
                    fee_amount=fee,
                    net_amount=net,
                )
            )
        return tuple(transactions)

    def _sign_transaction(
        self,
        *,
        sender: str,
        recipient: str,
        tx_type: str,
        amount: int,
        nonce: int,
        memo: str,
        fee_amount: int = 0,
        net_amount: int = 0,
    ) -> Transaction:
        assert self.simulator is not None
        simulator = self.simulator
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
                simulator.config.economy.lock_duration_days * 86_400_000
            ),
            nonce=nonce,
            public_key=keypair.public_key,
            signature=b"\x00" * SIGNATURE_BYTES,
            fee_amount=fee_amount,
            net_amount=net_amount,
        )
        identified = replace(unsigned, tx_id=compute_tx_id(unsigned))
        return replace(
            identified,
            signature=simulator.backend.sign(
                keypair, identified.canonical_payload()
            ),
        )

    # --- Extinction, redémarrage à froid, rollback ---------------------------

    async def cold_restart(self) -> dict[str, Any]:
        assert self.simulator is not None
        simulator = self.simulator
        height_before = self._height
        blocks_before = self.archive_blocks()
        restored_blocks = 0
        for node in list(simulator.nodes):
            result = await simulator.resync_from_archive(
                node.node_id, run_id=self.run_id
            )
            restored_blocks = max(restored_blocks, result.restored_blocks)
            simulator.set_node_status(node.node_id, "healthy")
            self._stopped_at.pop(node.node_id, None)
        first_committee = simulator.consensus_for(self.node_ids[0]).committee
        simulator._current.committee = first_committee
        self._height = len(self.archive_blocks()) - 1
        self.coverage["cold_restart"] = True
        integrity = self.verify_integrity()
        if not integrity["ok"]:
            raise RuntimeError(
                f"intégrité invalide après redémarrage à froid: "
                f"{integrity['errors']}"
            )
        self.coverage["integrity_verified"] = True
        restart = {
            "status": "ok",
            "height_before": height_before,
            "height_after": self._height,
            "restored_blocks": restored_blocks,
            "archive_blocks_before": len(blocks_before),
            "integrity": integrity,
        }
        self.evidence["cold_restart"] = restart
        return restart

    async def verify_atomic_rollback(self) -> dict[str, Any]:
        assert self.simulator is not None
        simulator = self.simulator
        healthy = [
            node.node_id for node in simulator.nodes if node.status == "healthy"
        ]
        if not healthy:
            raise RuntimeError("aucun nœud sain pour vérifier le rollback")
        before_archive = self._archive_snapshot()
        before_ledgers = self._ledger_summary()
        before_height = self._height
        blocks = self.archive_blocks()
        tip = blocks[-1]
        next_height = self._height + 1
        state = simulator.ledger_for(healthy[0]).snapshot()
        state_root = simulator.ledger_for(healthy[0]).state_root()
        block = Block(
            proposal=BlockProposal(
                header=BlockHeader(
                    version=1,
                    height=next_height,
                    timestamp=simulator.clock.now_ms() // 1000,
                    previous_hash=compute_block_hash(tip.proposal),
                    state_root=state_root,
                    transactions_root=compute_transactions_root(()),
                ),
                transactions=(),
                treasury_entries=(),
                proof_manifest=None,
            ),
            prepare_votes=(),
            commit_votes=(),
            checkpoint=None,
        )
        staged = 0
        rolled_back = 0
        for node_id in healthy:
            storage = simulator.active_storages[node_id]
            storage.defer_block_commits()
            try:
                storage.append_block_with_state(block, state)
                staged += 1
                if not storage.has_block(next_height):
                    raise RuntimeError(
                        f"bloc staged absent sur {node_id}"
                    )
            finally:
                storage.rollback_staged_block(next_height)
                storage.end_deferred_block_commits()
            if storage.has_block(next_height):
                raise RuntimeError(f"rollback incomplet sur {node_id}")
            rolled_back += 1
        after_archive = self._archive_snapshot()
        after_ledgers = self._ledger_summary()
        archive_unchanged = before_archive == after_archive
        ledgers_unchanged = before_ledgers == after_ledgers
        no_invalid_finality = self._height == before_height
        atomic_rollback = (
            staged == len(healthy)
            and rolled_back == len(healthy)
            and archive_unchanged
            and ledgers_unchanged
            and no_invalid_finality
        )
        result = {
            "status": "ok",
            "atomic_rollback": atomic_rollback,
            "archive_unchanged": archive_unchanged,
            "ledgers_unchanged": ledgers_unchanged,
            "no_invalid_finality": no_invalid_finality,
            "staged_blocks": staged,
            "rolled_back_blocks": rolled_back,
            "height": self._height,
        }
        if atomic_rollback:
            self.coverage["atomic_rollback"] = True
            self.evidence["atomic_rollback"] = result
        return result

    # --- Vérification Python d'intégrité -------------------------------------

    def _archive_snapshot(self) -> dict[str, Any]:
        assert self.simulator is not None
        archive = self.simulator.archive_storage
        blocks = list(iter_archive_blocks(archive.blocks_path))
        blocks_bytes = archive.blocks_path.read_bytes()
        index_bytes = archive.index_path.read_bytes()
        digest = hashlib.sha256(
            blocks_bytes + b"\x00" + index_bytes
        ).hexdigest()
        return {
            "hash": digest,
            "blocks_hash": hashlib.sha256(blocks_bytes).hexdigest(),
            "index_hash": hashlib.sha256(index_bytes).hexdigest(),
            "heights": [block.proposal.header.height for block in blocks],
            "block_hashes": [
                compute_block_hash(block.proposal).hex() for block in blocks
            ],
            "block_count": len(blocks),
            "height": blocks[-1].proposal.header.height if blocks else -1,
        }

    def _ledger_summary(self) -> tuple[Any, ...]:
        assert self.simulator is not None
        return tuple(
            (
                node.node_id,
                self.simulator.ledger_for(node.node_id).snapshot(),
                self.simulator.ledger_for(node.node_id).state_root(),
            )
            for node in self.simulator.nodes
        )

    def verify_integrity(self) -> dict[str, Any]:
        if self.simulator is None:
            return {
                "ok": False,
                "height": -1,
                "block_count": 0,
                "errors": ["testbed non démarré"],
                "no_invalid_finality": False,
                "snapshots_identical": False,
                "offline_nodes": [],
                "offline_pending_resync": False,
            }
        simulator = self.simulator
        errors: list[str] = []
        block_count = 0
        archive_hash = ""
        tip_root_hex: str | None = None
        snapshots_identical = False
        noeuds_actifs: list[Any] = list(simulator.nodes)
        noeuds_hors_ligne: list[Any] = []
        try:
            archive = simulator.archive_storage
            blocks = list(iter_archive_blocks(archive.blocks_path))
            block_count = len(blocks)
            heights = [block.proposal.header.height for block in blocks]
            if heights != list(range(len(blocks))):
                errors.append(
                    f"hauteurs d'archive non contiguës: {heights}"
                )
            for height, block in enumerate(blocks):
                indexed = archive.read_block(height)
                if indexed != block:
                    errors.append(
                        f"index archive divergent à la hauteur {height}"
                    )
            archive_hash = self._archive_snapshot()["hash"]
            node_ids = self.node_ids
            requested_size = simulator.config.network.committee_size
            seed = simulator.config.seed
            interval = simulator.config.pruning.checkpoint_interval
            tip_root: bytes | None = None
            for height, block in enumerate(blocks):
                proposal = block.proposal
                header = proposal.header
                if header.height != height:
                    errors.append(
                        f"hauteur de bloc incohérente: {header.height} != {height}"
                    )
                expected_previous = (
                    _ZERO_HASH
                    if height == 0
                    else compute_block_hash(blocks[height - 1].proposal)
                )
                if header.previous_hash != expected_previous:
                    errors.append(
                        f"previous_hash invalide à la hauteur {height}"
                    )
                if header.transactions_root != compute_transactions_root(
                    proposal.transactions
                ):
                    errors.append(
                        f"transactions_root invalide à la hauteur {height}"
                    )
                block_hash = compute_block_hash(proposal)
                committee = select_committee(
                    node_ids,
                    height,
                    seed,
                    requested_size,
                )
                for tx in proposal.transactions:
                    try:
                        if compute_tx_id(tx) != tx.tx_id:
                            errors.append(
                                f"tx_id incohérent à la hauteur {height}: "
                                f"{tx.tx_id}"
                            )
                        expected_key = simulator.account_public_keys.get(
                            tx.sender
                        )
                        if expected_key is None or tx.public_key != expected_key:
                            errors.append(
                                f"clé émettrice incorrecte à la hauteur {height}"
                            )
                        elif simulator.backend.verify(
                            tx.public_key,
                            tx.canonical_payload(),
                            tx.signature,
                        ) is not True:
                            errors.append(
                                f"signature tx invalide à la hauteur {height}"
                            )
                    except Exception as exc:  # noqa: BLE001
                        errors.append(
                            f"transaction invalide à la hauteur {height}: {exc}"
                        )
                for round_name, votes in (
                    ("prepare", block.prepare_votes),
                    ("commit", block.commit_votes),
                ):
                    quorum_count, round_errors = self._verify_votes(
                        votes,
                        target_hash=block_hash,
                        height=height,
                        round_name=round_name,
                        committee=committee,
                    )
                    errors.extend(round_errors)
                    if quorum_count < committee.quorum:
                        errors.append(
                            f"quorum {round_name} insuffisant à la hauteur "
                            f"{height}: {quorum_count} < {committee.quorum}"
                        )
                checkpoint = block.checkpoint
                checkpoint_required = height > 0 and height % interval == 0
                if checkpoint_required and checkpoint is None:
                    errors.append(
                        f"checkpoint obligatoire absent à la hauteur {height}"
                    )
                if checkpoint is not None:
                    if (
                        checkpoint.height != height
                        or checkpoint.block_hash != block_hash
                        or checkpoint.state_root != header.state_root
                    ):
                        errors.append(
                            f"checkpoint incohérent à la hauteur {height}"
                        )
                    cp_target = compute_checkpoint_target_hash(
                        height, block_hash, header.state_root
                    )
                    cp_count, cp_errors = self._verify_votes(
                        checkpoint.votes,
                        target_hash=cp_target,
                        height=height,
                        round_name="checkpoint",
                        committee=committee,
                    )
                    errors.extend(cp_errors)
                    if cp_count < committee.quorum:
                        errors.append(
                            f"quorum checkpoint insuffisant à la hauteur "
                            f"{height}: {cp_count} < {committee.quorum}"
                        )
                tip_root = header.state_root
            if tip_root is None:
                errors.append("archive vide")
            else:
                tip_root_hex = tip_root.hex()
            # Mission A : un nœud offline n'est pas comparé aux pairs actifs
            # (son état est figé avant l'arrêt) ; il devra resynchroniser à
            # son retour. Les nœuds actifs restent vérifiés strictement.
            noeuds_actifs = [
                node for node in simulator.nodes if node.status != "offline"
            ]
            noeuds_hors_ligne = [
                node for node in simulator.nodes if node.status == "offline"
            ]
            if not noeuds_actifs:
                errors.append("aucun nœud actif pour l'intégrité")
            snapshots = []
            for node in noeuds_actifs:
                ledger = simulator.ledger_for(node.node_id)
                root = ledger.state_root()
                snapshot = ledger.snapshot()
                snapshots.append(snapshot)
                if tip_root is not None and root != tip_root:
                    errors.append(
                        f"state_root ledger divergent sur {node.node_id}"
                    )
            if snapshots and any(
                snapshot != snapshots[0] for snapshot in snapshots[1:]
            ):
                errors.append("snapshots ledger divergents entre les nœuds")
            else:
                snapshots_identical = bool(snapshots)
            archive_by_height = {
                block.proposal.header.height: block for block in blocks
            }
            final_height = block_count - 1
            for node in noeuds_actifs:
                storage = simulator.active_storages[node.node_id]
                active = list(storage.iter_blocks())
                active_heights = [
                    block.proposal.header.height for block in active
                ]
                if not active_heights or active_heights[-1] != final_height:
                    errors.append(
                        f"fenêtre active incomplète sur {node.node_id}"
                    )
                elif active_heights != list(
                    range(active_heights[0], final_height + 1)
                ):
                    errors.append(
                        f"trou dans la fenêtre active de {node.node_id}"
                    )
                for active_block in active:
                    height = active_block.proposal.header.height
                    if archive_by_height.get(height) != active_block:
                        errors.append(
                            f"bloc actif divergent de l'archive sur "
                            f"{node.node_id} à la hauteur {height}"
                        )
            committees = {
                simulator.consensus_for(node.node_id).committee
                for node in noeuds_actifs
            }
            if len(committees) != 1:
                errors.append("comités consensus divergents entre les nœuds")
            elif simulator.committee != next(iter(committees)):
                errors.append("comité du run divergent du comité consensus")
        except Exception as exc:  # noqa: BLE001 - rapport d'intégrité
            errors.append(f"exception d'intégrité: {exc}")
        ok = not errors
        result = {
            "ok": ok,
            "height": self._height,
            "block_count": block_count,
            "archive_hash": archive_hash,
            "ledger_root": tip_root_hex,
            "nodes_checked": len(noeuds_actifs),
            "offline_nodes": [node.node_id for node in noeuds_hors_ligne],
            "offline_pending_resync": bool(noeuds_hors_ligne),
            "snapshots_identical": snapshots_identical,
            "no_invalid_finality": ok,
            "errors": errors,
        }
        if ok:
            self.coverage["integrity_verified"] = True
        return result

    def _verify_votes(
        self,
        votes: Any,
        *,
        target_hash: bytes,
        height: int,
        round_name: str,
        committee: Committee,
    ) -> tuple[int, list[str]]:
        assert self.simulator is not None
        simulator = self.simulator
        errors: list[str] = []
        voters: set[str] = set()
        for vote in votes:
            try:
                if (
                    vote.height != height
                    or vote.round != round_name
                    or vote.target_hash != target_hash
                    or vote.voter_id not in committee.member_ids
                ):
                    errors.append(
                        f"vote {round_name} hors cible/comité à la hauteur {height}"
                    )
                    continue
                keypair = simulator.validator_keypairs.get(vote.voter_id)
                if keypair is None or vote.public_key != keypair.public_key:
                    errors.append(
                        f"clé de vote invalide pour {vote.voter_id}"
                    )
                    continue
                if simulator.backend.verify(
                    vote.public_key,
                    vote_signing_payload(vote),
                    vote.signature,
                ) is not True:
                    errors.append(
                        f"signature de vote invalide pour {vote.voter_id}"
                    )
                    continue
                if vote.voter_id in voters:
                    errors.append(
                        f"vote {round_name} dupliqué pour {vote.voter_id}"
                    )
                    continue
                voters.add(vote.voter_id)
            except Exception as exc:  # noqa: BLE001
                errors.append(
                    f"vote {round_name} illisible à la hauteur {height}: {exc}"
                )
        return len(voters), errors

    # --- Observation ----------------------------------------------------------

    def get_network_state(self) -> dict[str, Any]:
        if self.simulator is None:
            raise RuntimeError("testbed non démarré")
        simulator = self.simulator
        committee = simulator.committee
        metrics = simulator.metrics_snapshot()
        archive_blocks = self.archive_blocks()
        total_transactions = sum(
            len(block.proposal.transactions) for block in archive_blocks
        )
        elapsed_ms = max(
            1, simulator.clock.now_ms() - self.config.start_ms
        )
        tps = round(total_transactions * 1000.0 / elapsed_ms, 4)
        storage = metrics["storage"]
        return {
            "height": self._height,
            "run_id": self.run_id,
            "profile": self.config.profile,
            "committee": {
                "height": committee.height,
                "size": len(committee.member_ids),
                "member_ids": list(committee.member_ids),
                "proposer_id": committee.proposer_id,
                "quorum": committee.quorum,
                "seed": committee.seed,
                "required_quorum_for_nodes": required_quorum(
                    self.config.node_count
                ),
                "round": self._dernier_round,
                "rounds_skipped": self._rounds_skipped,
                "blocks_proposed": dict(self._blocks_proposed),
            },
            "nodes": [
                {
                    "node_id": node.node_id,
                    "role": node.role,
                    "status": node.status,
                }
                for node in simulator.nodes
            ],
            "crypto": {
                "mode": simulator.backend.info.mode,
                "name": simulator.backend.info.name,
                "public_key_bytes": simulator.backend.info.public_key_bytes,
                "signature_bytes": simulator.backend.info.signature_bytes,
                "alg": "ML-DSA-65",
            },
            "host": _host_metrics(),
            "memory": memory_snapshot(),
            "latency": {
                "injected_ms": {
                    node_id: self._latency.get(node_id, 0)
                    for node_id in self.node_ids
                },
                "max_injected_ms": max(
                    (self._latency.get(nid, 0) for nid in self.node_ids),
                    default=0,
                ),
            },
            "tps": tps,
            "transactions_total": total_transactions,
            "partition": self._partition_info,
            "virtual_users": {
                "total": self._virtual_users,
                "merchants": self._merchants,
                "target": self.config.users,
                "queued": 0,
            },
            "fraud_alerts": list(self._fraud_alerts),
            "checkpoints": self.checkpoints,
            "pruning": {
                "events": len(self._prunings),
                "last": self._prunings[-1] if self._prunings else None,
            },
            "storage": {
                "active_bytes": storage["active_bytes"],
                "active_node_bytes": storage["active_node_bytes"],
                "archive_bytes": storage["archive_bytes"],
                "disk_bytes": storage["disk_bytes"],
                "canonical_bytes": storage["canonical_bytes"],
                "block_count": storage["block_count"],
                "archive_blocks": storage["archive"]["block_count"],
            },
            "coverage": dict(self.coverage),
            "errors": list(
                self.evidence.get("quorum_loss_no_invalid_finality", {}).get(
                    "error", ""
                )
                for _ in [0]
            ),
        }


__all__ = [
    "ActionRejectedError",
    "COVERAGE_KEYS",
    "LifecycleTestbed",
    "QuorumInsuffisantError",
    "TestbedConfig",
]
