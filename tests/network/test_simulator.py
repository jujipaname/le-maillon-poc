"""Tests TDD des nœuds virtuels, signatures et du cycle de vie des runs."""

from __future__ import annotations

import asyncio
import hashlib
import os
import sqlite3
import uuid
import warnings
from contextlib import asynccontextmanager
from dataclasses import replace
from pathlib import Path

import pytest

import le_maillon.network.simulator as simulator_module
from le_maillon.config import EconomyConfig, NetworkConfig, SimulatorConfig
from le_maillon.crypto.base import BackendUnavailableError, KeyPair
from le_maillon.crypto.fallback import SimulatedMLDSA65Backend
from le_maillon.crypto.mldsa import PQCryptoMLDSA65Backend
from le_maillon.domain.models import Transaction
from le_maillon.network.committee import select_committee
from le_maillon.network.simulator import NetworkSimulator
from le_maillon.util.clock import SimulatedClock
from le_maillon.util.ids import compute_tx_id


def make_config(**changes) -> SimulatorConfig:
    values = {
        "economy": EconomyConfig(),
        "network": NetworkConfig(),
        "crypto_backend": "simulated",
    }
    values.update(changes)
    return SimulatorConfig(**values)


def simulated_backend(seed: int = 11) -> SimulatedMLDSA65Backend:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return SimulatedMLDSA65Backend(seed=seed)


@asynccontextmanager
async def running_simulator(
    tmp_path: Path,
    config: SimulatorConfig | None = None,
    *,
    backend=None,
    clock: SimulatedClock | None = None,
):
    simulator = NetworkSimulator(
        var_root=tmp_path,
        backend=backend or simulated_backend(),
        clock=clock or SimulatedClock(),
    )
    await simulator.configure(config or make_config())
    try:
        yield simulator
    finally:
        await simulator.close()


def signed_tx(
    simulator: NetworkSimulator,
    *,
    sender: str = "association-demo",
    recipient: str = "citizen-demo",
    tx_type: str = "mint",
    amount: int = 100_000_000,
    nonce: int = 1,
) -> Transaction:
    keypair = simulator.account_keypairs[sender]
    unsigned = Transaction(
        tx_id="",
        type=tx_type,  # type: ignore[arg-type]
        sender=sender,
        recipient=recipient,
        amount=amount,
        memo="task-11",
        created_at_ms=simulator.clock.now_ms(),
        lock_duration_ms=0,
        nonce=nonce,
        public_key=keypair.public_key,
        signature=b"\x00" * 3309,
        fee_amount=0,
        net_amount=0,
    )
    with_tx_id = replace(unsigned, tx_id=compute_tx_id(unsigned))
    signature = simulator.backend.sign(keypair, with_tx_id.canonical_payload())
    return replace(with_tx_id, signature=signature)


def tree_hashes(root: Path) -> dict[str, str]:
    return {
        str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def run_task_names(run_id: str) -> set[str]:
    prefix = f"le-maillon:scenario:{run_id}:"
    return {
        task.get_name()
        for task in asyncio.all_tasks()
        if task.get_name().startswith(prefix)
    }


# --- Configuration, rôles, genèse et comité ---------------------------------


@pytest.mark.asyncio
async def test_default_config_has_four_healthy_nodes_and_real_pqcrypto_if_available(
    tmp_path,
):
    config = SimulatorConfig(economy=EconomyConfig(), network=NetworkConfig())
    try:
        backend = PQCryptoMLDSA65Backend()
    except BackendUnavailableError:
        backend = simulated_backend()

    async with running_simulator(tmp_path, config, backend=backend) as simulator:
        assert [node.node_id for node in simulator.nodes] == [
            "rpi-01",
            "rpi-02",
            "rpi-03",
            "rpi-04",
        ]
        assert all(node.status == "healthy" for node in simulator.nodes)
        assert all(node.healthy for node in simulator.nodes)
        assert simulator.committee_size_requested == 70
        assert simulator.committee_size_effective == 4
        assert simulator.committee == select_committee(
            [node.node_id for node in simulator.nodes],
            height=0,
            seed=config.seed,
            requested_size=70,
        )
        if backend.info.mode == "real":
            acceptance = await simulator.submit_transaction(signed_tx(simulator))
            assert acceptance.status == "accepted"


@pytest.mark.asyncio
async def test_fifty_nodes_are_bounded_and_use_explicit_simulated_backend(tmp_path):
    config = make_config(node_count=50)
    backend = simulated_backend(seed=50)
    async with running_simulator(tmp_path, config, backend=backend) as simulator:
        assert backend.info.mode == "simulated"
        assert len(simulator.nodes) == 50
        assert simulator.nodes[0].node_id == "rpi-01"
        assert simulator.nodes[-1].node_id == "rpi-50"
        assert len({node.node_id for node in simulator.nodes}) == 50
        assert all(node.status == "healthy" for node in simulator.nodes)
        assert simulator.committee_size_requested == 70
        assert simulator.committee_size_effective == 50


@pytest.mark.asyncio
async def test_root_node_count_and_deterministic_role_remainder(tmp_path):
    network = NetworkConfig(
        merchant_rpi=4,
        citizen_rpi=1,
        availability_pct=50,
        malicious_pct=45,
    )
    config = make_config(node_count=6, network=network)
    async with running_simulator(tmp_path, config) as simulator:
        assert [node.role for node in simulator.nodes] == [
            "merchant",
            "merchant",
            "merchant",
            "merchant",
            "citizen",
            "merchant",
        ]
        assert all(node.status == "healthy" for node in simulator.nodes)


@pytest.mark.asyncio
async def test_genesis_accounts_have_no_free_balance_and_keys_are_separate(tmp_path):
    async with running_simulator(tmp_path) as simulator:
        accounts = {
            account.account_id: account
            for account in simulator.ledger.snapshot().accounts
        }
        assert set(accounts) == {
            "association-demo",
            "citizen-demo",
            "merchant-demo",
            "supplier-demo",
        }
        assert accounts["association-demo"].role == "association"
        assert accounts["citizen-demo"].role == "citizen"
        assert accounts["merchant-demo"].role == "merchant"
        assert accounts["supplier-demo"].role == "merchant"
        assert all(account.balance == 0 for account in accounts.values())
        assert set(simulator.account_public_keys) == set(accounts)
        assert set(simulator.validator_keypairs) == {
            node.node_id for node in simulator.nodes
        }
        assert all(
            isinstance(keypair, KeyPair)
            for keypair in simulator.account_keypairs.values()
        )
        assert all(
            validator is not account
            for validator in simulator.validator_keypairs.values()
            for account in simulator.account_keypairs.values()
        )
        all_keypairs = (
            *simulator.account_keypairs.values(),
            *simulator.validator_keypairs.values(),
        )
        for keypair in all_keypairs:
            assert keypair.secret_key.hex() not in repr(simulator.account_keypairs)
            assert keypair.secret_key.hex() not in repr(
                simulator.validator_keypairs
            )
            assert keypair.secret_key.hex() not in repr(simulator.nodes)
        for path in tmp_path.rglob("*"):
            if path.is_file():
                content = path.read_bytes()
                assert all(
                    keypair.secret_key not in content
                    for keypair in all_keypairs
                )


# --- Identité expéditeur et signature avant Ledger.apply ---------------------


@pytest.mark.asyncio
async def test_valid_mint_then_b2c_use_real_ledger(tmp_path, monkeypatch):
    async with running_simulator(tmp_path) as simulator:
        original_apply = simulator.ledger.apply
        calls = []

        def apply_spy(tx, *, block_height):
            calls.append((tx.tx_id, block_height))
            return original_apply(tx, block_height=block_height)

        events = []
        original_verify = simulator.backend.verify

        def verify_spy(public_key, message, signature):
            events.append("verify")
            return original_verify(public_key, message, signature)

        def ordered_apply_spy(tx, *, block_height):
            events.append("apply")
            return apply_spy(tx, block_height=block_height)

        monkeypatch.setattr(simulator.backend, "verify", verify_spy)
        monkeypatch.setattr(simulator.ledger, "apply", ordered_apply_spy)
        mint = signed_tx(simulator)
        mint_acceptance = await simulator.submit_transaction(mint, block_height=0)
        assert mint_acceptance.status == "accepted"
        assert mint_acceptance.block_height == 0
        assert simulator.ledger.balance("citizen-demo") == 100_000_000

        b2c = signed_tx(
            simulator,
            sender="citizen-demo",
            recipient="merchant-demo",
            tx_type="B2C",
            amount=12_500_000,
        )
        b2c_acceptance = await simulator.submit_transaction(b2c, block_height=1)
        assert b2c_acceptance.status == "accepted"
        assert b2c_acceptance.block_height == 1
        assert simulator.ledger.balance("citizen-demo") == 87_500_000
        assert simulator.ledger.balance("merchant-demo") == 12_500_000
        assert calls == [(mint.tx_id, 0), (b2c.tx_id, 1)]
        assert events == ["verify", "apply", "verify", "apply"]


@pytest.mark.asyncio
async def test_foreign_key_altered_signature_bad_lengths_and_tx_id_never_reach_apply(
    tmp_path,
    monkeypatch,
):
    async with running_simulator(tmp_path) as simulator:
        valid = signed_tx(simulator)
        foreign_keypair = simulator.account_keypairs["merchant-demo"]
        foreign = replace(
            valid,
            public_key=foreign_keypair.public_key,
            signature=b"\x00" * 3309,
        )
        foreign = replace(foreign, tx_id=compute_tx_id(foreign))
        foreign = replace(
            foreign,
            signature=simulator.backend.sign(
                foreign_keypair, foreign.canonical_payload()
            ),
        )
        altered_signature = replace(
            valid,
            signature=bytes([valid.signature[0] ^ 1]) + valid.signature[1:],
        )
        invalid_transactions = [
            foreign,
            altered_signature,
            replace(valid, tx_id="0" * 64),
            replace(valid, public_key=b"short"),
            replace(valid, public_key=bytearray(valid.public_key)),
            replace(valid, signature=b"short"),
            replace(valid, signature=bytearray(valid.signature)),
            replace(valid, sender="unknown-demo"),
        ]
        original_apply = simulator.ledger.apply
        apply_calls = []

        def apply_spy(tx, *, block_height):
            apply_calls.append(tx.tx_id)
            return original_apply(tx, block_height=block_height)

        verify_calls = []
        original_verify = simulator.backend.verify

        def verify_spy(public_key, message, signature):
            verify_calls.append(message)
            return original_verify(public_key, message, signature)

        monkeypatch.setattr(simulator.ledger, "apply", apply_spy)
        monkeypatch.setattr(simulator.backend, "verify", verify_spy)
        for invalid in invalid_transactions:
            before = simulator.ledger.snapshot()
            acceptance = await simulator.submit_transaction(invalid)
            assert acceptance.status == "rejected"
            assert acceptance.reason
            assert simulator.ledger.snapshot() == before
        assert apply_calls == []
        assert verify_calls == [altered_signature.canonical_payload()]


@pytest.mark.asyncio
async def test_valid_signature_with_ledger_rejection_leaves_snapshot_unchanged(
    tmp_path,
):
    async with running_simulator(tmp_path) as simulator:
        unfunded = signed_tx(
            simulator,
            sender="citizen-demo",
            recipient="merchant-demo",
            tx_type="B2C",
            amount=1,
        )
        before = simulator.ledger.snapshot()
        acceptance = await simulator.submit_transaction(unfunded)
        assert acceptance.status == "rejected"
        assert "solde" in acceptance.reason
        assert simulator.ledger.snapshot() == before


# --- Runs, stockage atomique et annulation ----------------------------------


@pytest.mark.asyncio
async def test_reset_awaits_cancellation_preserves_old_run_and_switches_current(
    tmp_path,
):
    config = make_config()
    async with running_simulator(tmp_path, config) as simulator:
        old_run_id = simulator.run_id
        old_root = simulator.run_root
        old_hashes = tree_hashes(old_root)
        started = asyncio.Event()
        cleaned = asyncio.Event()

        async def blocking_scenario(sim, scenario_config):
            started.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                await asyncio.sleep(0)
                cleaned.set()
                raise

        task = await simulator.start_scenario(
            "blocking", config, runner=blocking_scenario
        )
        await started.wait()
        scenario_id = next(iter(simulator.scenario_tasks))
        assert simulator.scenario_tasks[scenario_id] is task
        assert run_task_names(old_run_id)

        await simulator.reset(config)
        new_run_id = simulator.run_id

        assert new_run_id != old_run_id
        assert uuid.UUID(new_run_id).version == 4
        assert config.run_id == old_run_id
        assert cleaned.is_set()
        assert task.done()
        assert task.cancelled()
        assert not run_task_names(old_run_id)
        assert not run_task_names(new_run_id)
        assert simulator.scenario_tasks == {}
        assert simulator.scenario_results == ()
        assert old_root.is_dir()
        assert tree_hashes(old_root) == old_hashes
        old_db = old_root / "nodes" / "rpi-01" / "node.db"
        connection = sqlite3.connect(
            f"{old_db.resolve().as_uri()}?mode=ro", uri=True
        )
        try:
            assert connection.execute("SELECT COUNT(*) FROM meta").fetchone() == (0,)
        finally:
            connection.close()
        with (old_root / "archive" / "blocks.bin").open("rb") as archive:
            assert archive.read() == b""
        assert tree_hashes(old_root) == old_hashes
        assert simulator.run_root != old_root
        assert simulator.run_root.parent == old_root.parent

        current = tmp_path / "current"
        assert current.is_file()
        assert not current.is_symlink()
        assert current.read_bytes() == f"{new_run_id}\n".encode("utf-8")
        assert not list(tmp_path.glob(".current-*"))
        for node in simulator.nodes:
            assert node.storage is not None
            assert node.storage_path == (
                simulator.run_root / "nodes" / node.node_id / "node.db"
            )
            assert node.storage_path.is_file()
        assert simulator.archive_storage.blocks_path.is_file()
        assert simulator.archive_storage.index_path.is_file()

        snapshot = simulator.metrics_snapshot()
        assert snapshot["run_id"] == new_run_id
        assert snapshot["run_root"] == str(simulator.run_root)
        assert old_run_id not in repr(snapshot)
        stale = await simulator.submit_transaction(
            signed_tx(simulator), run_id=old_run_id
        )
        assert stale.status == "rejected"
        with pytest.raises(ValueError, match="obsolète"):
            await simulator.start_scenario(
                "blocking", config, run_id=old_run_id, runner=blocking_scenario
            )


@pytest.mark.asyncio
async def test_reset_also_awaits_run_scenario_caller_without_orphan(tmp_path):
    async with running_simulator(tmp_path) as simulator:
        old_run_id = simulator.run_id
        started = asyncio.Event()
        cleaned = asyncio.Event()

        async def blocking_scenario(sim, config):
            started.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                await asyncio.sleep(0)
                cleaned.set()
                raise

        caller = asyncio.create_task(
            simulator.run_scenario(
                "blocking", simulator.config, runner=blocking_scenario
            )
        )
        await started.wait()
        await simulator.reset(simulator.config)

        assert cleaned.is_set()
        assert caller.done()
        assert caller.cancelled()
        assert caller not in asyncio.all_tasks()
        assert not run_task_names(old_run_id)
        assert not run_task_names(simulator.run_id)


@pytest.mark.asyncio
async def test_reset_tracks_finishing_scenario_and_its_waiter(
    tmp_path,
    monkeypatch,
):
    async with running_simulator(tmp_path) as simulator:
        old_run_id = simulator.run_id
        original_finish = simulator._finish_scenario
        finishing = asyncio.Event()
        release = asyncio.Event()

        async def paused_finish(run_id, scenario_id, result):
            await original_finish(run_id, scenario_id, result)
            finishing.set()
            await release.wait()

        async def quick_scenario(sim, config):
            return {"value": 42}

        monkeypatch.setattr(simulator, "_finish_scenario", paused_finish)
        caller = asyncio.create_task(
            simulator.run_scenario(
                "quick", simulator.config, runner=quick_scenario
            )
        )
        await finishing.wait()
        reset_task = asyncio.create_task(simulator.reset(simulator.config))
        for _ in range(5):
            await asyncio.sleep(0)
        orphan_during_reset = reset_task.done() and not caller.done()
        release.set()
        await asyncio.gather(reset_task, caller, return_exceptions=True)

        assert not orphan_during_reset
        assert not run_task_names(old_run_id)


@pytest.mark.asyncio
async def test_atomic_replace_failure_preserves_old_current_and_accepting_run(
    tmp_path,
    monkeypatch,
):
    async with running_simulator(tmp_path) as simulator:
        old_run_id = simulator.run_id
        old_root = simulator.run_root
        old_hashes = tree_hashes(old_root)

        def fail_replace(source, destination):
            raise OSError("remplacement injecté")

        monkeypatch.setattr(simulator_module.os, "replace", fail_replace)
        with pytest.raises(OSError, match="remplacement injecté"):
            await simulator.reset(simulator.config)

        assert simulator.run_id == old_run_id
        assert simulator.run_root == old_root
        assert (tmp_path / "current").read_bytes() == f"{old_run_id}\n".encode()
        assert tree_hashes(old_root) == old_hashes
        assert not list(tmp_path.glob(".current-*"))
        acceptance = await simulator.submit_transaction(signed_tx(simulator))
        assert acceptance.status == "accepted"


@pytest.mark.asyncio
async def test_failed_new_run_initialization_keeps_old_current_and_state(
    tmp_path,
    monkeypatch,
):
    async with running_simulator(tmp_path) as simulator:
        old_run_id = simulator.run_id
        old_root = simulator.run_root
        old_hashes = tree_hashes(old_root)

        def fail_storage(path):
            raise OSError("initialisation injectée")

        monkeypatch.setattr(simulator_module, "ActiveNodeStorage", fail_storage)
        with pytest.raises(OSError, match="initialisation injectée"):
            await simulator.reset(make_config())

        assert simulator.run_id == old_run_id
        assert simulator.run_root == old_root
        assert (tmp_path / "current").read_text(encoding="utf-8") == (
            f"{old_run_id}\n"
        )
        assert tree_hashes(old_root) == old_hashes
        assert simulator.metrics_snapshot()["run_id"] == old_run_id


@pytest.mark.asyncio
async def test_scenario_results_history_is_separate_from_active_tasks(tmp_path):
    async with running_simulator(tmp_path) as simulator:
        async def quick_scenario(sim, config):
            return {"value": 42}

        result = await simulator.run_scenario(
            "quick", simulator.config, runner=quick_scenario
        )
        assert result.status == "completed"
        assert result.result == {"value": 42}
        assert simulator.scenario_tasks == {}
        assert simulator.scenario_results == (result,)


@pytest.mark.asyncio
async def test_close_is_idempotent_terminal_and_awaits_scenario_cleanup(tmp_path):
    config = make_config()
    simulator = NetworkSimulator(
        var_root=tmp_path,
        backend=simulated_backend(),
        clock=SimulatedClock(),
    )
    await simulator.configure(config)
    run_id = simulator.run_id
    started = asyncio.Event()
    cleaned = asyncio.Event()

    async def blocking_scenario(sim, scenario_config):
        started.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            await asyncio.sleep(0)
            cleaned.set()
            raise

    task = await simulator.start_scenario(
        "blocking", config, runner=blocking_scenario
    )
    await started.wait()
    tx = signed_tx(simulator)
    await simulator.close()
    await simulator.close()

    assert cleaned.is_set()
    assert task.cancelled()
    assert not run_task_names(run_id)
    assert (await simulator.submit_transaction(tx)).status == "rejected"
    with pytest.raises(RuntimeError, match="fermé"):
        await simulator.start_scenario("blocking", config, runner=blocking_scenario)
    with pytest.raises(RuntimeError, match="fermé"):
        await simulator.reset(config)


@pytest.mark.asyncio
async def test_current_is_replaced_atomically_not_a_symlink(tmp_path):
    async with running_simulator(tmp_path) as simulator:
        current = tmp_path / "current"
        assert os.path.isfile(current)
        assert not os.path.islink(current)
        first = current.read_bytes()
        await simulator.reset(simulator.config)
        second = current.read_bytes()
        assert first != second
        assert second == f"{simulator.run_id}\n".encode()
