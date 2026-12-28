"""Routes REST HTML du simulateur Le Maillon."""

from __future__ import annotations

import asyncio
import time
from dataclasses import replace
from typing import Any

from fastapi import APIRouter, HTTPException, Request, status

from le_maillon.api.schemas import (
    ConfigRequest,
    ManualTxRequest,
    ResetRequest,
    ScenarioRequest,
)
from le_maillon.config import SimulatorConfig, percentage_to_bps
from le_maillon.crypto.reed_solomon import ProofError
from le_maillon.domain.ledger import LedgerError
from le_maillon.domain.models import SIGNATURE_BYTES, Transaction
from le_maillon.domain.money import mul_bps
from le_maillon.network.consensus import (
    ConsensusConflictError,
    EquivocationError,
)
from le_maillon.network.simulator import NetworkSimulator, RunStateError
from le_maillon.scenarios.first_payment import (
    finalize_proposal,
    synchronize_archive,
)
from le_maillon.scenarios.registry import PUBLIC_SCENARIO_NAMES
from le_maillon.storage.active_node import DuplicateBlockError
from le_maillon.storage.archive import ArchiveIntegrityError
from le_maillon.util.ids import compute_tx_id

router = APIRouter()

CONFLICT_ERRORS = (
    LedgerError,
    ArchiveIntegrityError,
    DuplicateBlockError,
    EquivocationError,
    ProofError,
    ConsensusConflictError,
    RunStateError,
)


def _telemetry(snapshot: Any) -> dict[str, Any]:
    return {"telemetry": snapshot.to_dict()}


def _conflict(exc: BaseException) -> HTTPException:
    return HTTPException(status_code=409, detail=str(exc))


async def _reset_and_wait(app: Any, config: SimulatorConfig) -> None:
    """Bascule le run et attend aussi les watchers applicatifs anciens."""
    simulator: NetworkSimulator = app.state.simulator
    old_run_id = simulator.run_id
    old_waiters = {
        task
        for task, (run_id, _) in app.state.waiter_runs.items()
        if run_id == old_run_id
    }
    await simulator.reset(config)
    if old_waiters:
        await asyncio.gather(*old_waiters, return_exceptions=True)
    for task in old_waiters:
        app.state.waiters.discard(task)
        app.state.waiter_runs.pop(task, None)
    run_id = simulator.run_id
    if run_id is None:  # pragma: no cover - guaranteed by reset
        raise RuntimeError("simulateur non configuré")
    await app.state.instrumentation.crypto_backend_changed(
        run_id, simulator.backend
    )


@router.post("/config")
async def configure(request: Request, payload: ConfigRequest) -> dict[str, Any]:
    app = request.app
    async with app.state.config_lock:
        # Tout appel HTTP /config suit le run initial du lifespan : il produit
        # donc toujours un UUID4 neuf, même si un run_id valide est fourni.
        config = payload.to_simulator_config()
        try:
            await _reset_and_wait(app, config)
        except CONFLICT_ERRORS as exc:
            raise _conflict(exc) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        snapshot = await app.state.snapshot_async()
        return _telemetry(snapshot)


@router.post("/reset")
async def reset(request: Request, payload: ResetRequest) -> dict[str, Any]:
    app = request.app
    async with app.state.config_lock:
        config = payload.config.to_simulator_config().model_copy(
            deep=True, update={"node_count": payload.node_count}
        )
        try:
            await _reset_and_wait(app, config)
        except CONFLICT_ERRORS as exc:
            raise _conflict(exc) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        snapshot = await app.state.snapshot_async()
        return _telemetry(snapshot)


@router.post("/scenario/{name}", status_code=status.HTTP_202_ACCEPTED)
async def start_scenario(
    request: Request, name: str, payload: ScenarioRequest
) -> dict[str, Any]:
    if name not in PUBLIC_SCENARIO_NAMES:
        raise HTTPException(status_code=404, detail=f"scénario inconnu: {name}")
    if payload.scenario != name:
        raise HTTPException(
            status_code=400,
            detail="le scenario du corps doit correspondre à la route",
        )

    app = request.app
    simulator: NetworkSimulator = app.state.simulator
    async with app.state.config_lock:
        run_id = simulator.run_id
        if run_id is None:
            raise HTTPException(status_code=409, detail="simulateur non configuré")
        config = payload.config.to_simulator_config()
        run_id_was_supplied = "run_id" in payload.config.model_fields_set
        if run_id_was_supplied and config.run_id != run_id:
            raise HTTPException(status_code=409, detail="run_id obsolète")
        if not run_id_was_supplied:
            config = config.model_copy(
                deep=True, update={"run_id": run_id}
            )
        # Capture avant le démarrage : le nouveau scénario ne peut ainsi pas
        # invalider son propre snapshot de réponse pendant la collecte worker.
        snapshot = await app.state.snapshot_async()
        try:
            handle = await simulator.start_scenario(
                name, config, run_id=run_id
            )
        except CONFLICT_ERRORS as exc:
            raise _conflict(exc) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        scenario_id = handle.scenario_id
        app.state.start_watcher(handle, run_id, scenario_id)
        return {
            "scenario_id": scenario_id,
            "name": name,
            "status": "running",
            "telemetry_capture": "pre_start",
            **_telemetry(snapshot),
        }


def _healthy_coherent_snapshot(simulator: NetworkSimulator):
    healthy = [node for node in simulator.nodes if node.healthy]
    if not healthy:
        raise HTTPException(status_code=409, detail="aucun nœud sain disponible")
    reference = simulator.ledger_for(healthy[0].node_id).snapshot()
    if any(
        simulator.ledger_for(node.node_id).snapshot() != reference
        for node in healthy[1:]
    ):
        raise HTTPException(
            status_code=409, detail="ledgers sains divergents"
        )
    return reference


def _infer_transaction_type(sender_role: str, recipient_role: str) -> str:
    if sender_role == "citizen" and recipient_role == "merchant":
        return "B2C"
    if sender_role == "merchant" and recipient_role == "merchant":
        return "B2B"
    if sender_role == "merchant" and recipient_role == "association":
        return "reconversion"
    raise HTTPException(
        status_code=400, detail="combinaison de rôles de paiement invalide"
    )


@router.post("/tx", status_code=status.HTTP_201_CREATED)
async def manual_transaction(
    request: Request, payload: ManualTxRequest
) -> dict[str, Any]:
    app = request.app
    simulator: NetworkSimulator = app.state.simulator
    async with app.state.config_lock:
        run = simulator._current
        if not run.accepting:
            raise HTTPException(status_code=409, detail="run en transition")
        run_id = run.run_id
        ledger_snapshot = _healthy_coherent_snapshot(simulator)
        accounts = {
            account.account_id: account
            for account in ledger_snapshot.accounts
        }
        sender = accounts.get(payload.from_)
        recipient = accounts.get(payload.to)
        if sender is None or recipient is None:
            raise HTTPException(status_code=400, detail="compte démo inconnu")
        tx_type = _infer_transaction_type(sender.role, recipient.role)
        keypair = simulator.account_keypairs.get(payload.from_)
        if keypair is None:
            raise HTTPException(
                status_code=409, detail="keypair démo de l'expéditeur absente"
            )

        amount = payload.amount_base_units
        fee_amount = 0
        net_amount = 0
        if tx_type == "reconversion":
            exit_fee_bps = percentage_to_bps(
                simulator.config.economy.exit_fee_pct, "exit_fee_pct"
            )
            fee_amount = mul_bps(amount, exit_fee_bps)
            net_amount = amount - fee_amount
        nonce = dict(ledger_snapshot.nonces).get(payload.from_, 0) + 1
        unsigned = Transaction(
            tx_id="",
            type=tx_type,  # type: ignore[arg-type]
            sender=payload.from_,
            recipient=payload.to,
            amount=amount,
            memo=payload.memo,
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

        proposition_ns = time.monotonic_ns()
        try:
            finalized = await finalize_proposal(
                simulator,
                (signed,),
                run_id=run_id,
                proposition_ns=proposition_ns,
            )
        except CONFLICT_ERRORS as exc:
            raise _conflict(exc) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        try:
            synchronize_archive(
                simulator, (finalized.block,), run_id=run_id
            )
        except CONFLICT_ERRORS as exc:
            raise _conflict(exc) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        # Les événements ne sont libérés qu'après la copie archive réussie.
        await app.state.instrumentation.flush_ready(run_id)
        snapshot = await app.state.snapshot_async()
        return {
            "tx_id": signed.tx_id,
            "status": "accepted",
            **_telemetry(snapshot),
        }


__all__ = ["router"]
