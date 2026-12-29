"""Scénario ``supply_chain_loop`` : boucle locale 10 habitants → 2 épiceries →
1 maraîcher → 1 fournisseur hors boucle, avec carence datée et reconversion
plafonnée, sur le grand livre réel (montants entiers, tranches datées).

Contrat du brief P0 :
- achat de monnaie locale par les habitants (tranches datées avec carence) ;
- paiement des épiceries puis des acteurs en amont, autorisé malgré la carence ;
- le fournisseur tente une reconversion en euros : refus réel avant la fin de
  la carence, refus réel au-delà du quota mensuel, acceptation ensuite ;
- conservation stricte ``sum(soldes) == émis - brûlé``.
"""

from __future__ import annotations

import time
from dataclasses import replace
from typing import Any

from le_maillon.config import SimulatorConfig, percentage_to_bps
from le_maillon.domain.ledger import LedgerError
from le_maillon.domain.models import (
    SIGNATURE_BYTES,
    ScenarioResult,
    Transaction,
)
from le_maillon.domain.money import mul_bps
from le_maillon.network.simulator import NetworkSimulator
from le_maillon.scenarios.first_payment import (
    finalize_proposal,
    synchronize_archive,
)
from le_maillon.util.ids import compute_tx_id, encode_block

_CANONICAL_NAME = "supply_chain_loop"

_HABITANT_COUNT = 10
_EPICERIE_COUNT = 2
_MARAICHER = "maraicher-01"
_FOURNISSEUR = "fournisseur-01"
_TREASURY = "association-demo"

_HABITANT_MINT = 1_000_000
_HABITANT_PAYMENT = 400_000
_EPICERIE_TO_MARAICHER = 1_800_000
_MARAICHER_TO_FOURNISSEUR = 3_600_000
_RECONVERSION_EXCESS = 2_000_000

_DAY_MS = 86_400_000
_MONTH_MS = 30 * _DAY_MS
_CLOCK_STEP_MS = 1_000
_LOCK_DAYS_MIN = 1
_QUOTA_PCT_MAX = 99
_RESYNC_DELAY_DAYS = 2
_RESYNC_MARGIN_MS = 3_600_000


def _actors() -> tuple[tuple[str, str], ...]:
    actors = [
        (f"habitant-{index:02d}", "citizen")
        for index in range(1, _HABITANT_COUNT + 1)
    ]
    actors.extend(
        (f"epicerie-{index:02d}", "merchant")
        for index in range(1, _EPICERIE_COUNT + 1)
    )
    actors.append((_MARAICHER, "merchant"))
    actors.append((_FOURNISSEUR, "merchant"))
    return tuple(actors)


def _signed_transaction(
    simulator: NetworkSimulator,
    *,
    tx_type: str,
    sender: str,
    recipient: str,
    amount: int,
    nonce: int,
    memo: str,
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
        memo=memo,
        created_at_ms=simulator.clock.now_ms(),
        lock_duration_ms=(
            simulator.config.economy.lock_duration_days * _DAY_MS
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
        signature=simulator.backend.sign(keypair, identified.canonical_payload()),
    )


def _validate_context(simulator: NetworkSimulator, config: SimulatorConfig):
    if config.run_id != simulator.run_id:
        raise ValueError("run_id obsolète")
    lock_days = config.economy.lock_duration_days
    if lock_days < _LOCK_DAYS_MIN:
        raise ValueError(
            "supply_chain_loop exige une carence datée : "
            f"lock_duration_days >= {_LOCK_DAYS_MIN}"
        )
    quota_pct = config.economy.monthly_reconversion_quota_pct
    if not 1 <= quota_pct <= _QUOTA_PCT_MAX:
        raise ValueError(
            "supply_chain_loop éprouve le plafond : "
            f"monthly_reconversion_quota_pct doit être entre 1 et "
            f"{_QUOTA_PCT_MAX}"
        )
    run = simulator._current
    if run.committee.height != 0:
        raise ValueError("supply_chain_loop exige un run neuf à la hauteur 0")
    if any(
        list(storage.iter_blocks())
        for storage in run.active_storages.values()
    ):
        raise ValueError("stockages actifs non vides")
    if list(run.archive_storage.iter_blocks()):
        raise ValueError("archive non vide")
    advance = getattr(simulator.clock, "advance_ms", None)
    if not callable(advance):
        raise RuntimeError("horloge simulée avec advance_ms requise")
    return run, advance


def _register_actors(simulator: NetworkSimulator, run, config) -> None:
    for account_id, _role in _actors():
        if account_id in simulator.account_keypairs:
            raise ValueError(f"compte déjà présent: {account_id}")
    for offset, (account_id, role) in enumerate(_actors(), start=1):
        keypair = simulator._generate_keypair(
            run.raw_backend, config, run.run_id, "account", 100 + offset
        )
        for ledger in run.ledgers.values():
            ledger.register_account(account_id, role)
        run.account_keypairs[account_id] = keypair
        run.account_public_keys[account_id] = keypair.public_key


async def _supply_chain_loop(
    simulator: NetworkSimulator, config: SimulatorConfig
) -> dict[str, Any]:
    run, advance = _validate_context(simulator, config)
    run_id = config.run_id
    started_ns = time.monotonic_ns()
    latencies_ns: list[int] = []
    flows: list[dict[str, Any]] = []
    fee_bps = percentage_to_bps(config.economy.exit_fee_pct, "exit_fee_pct")

    habitants = [
        f"habitant-{index:02d}" for index in range(1, _HABITANT_COUNT + 1)
    ]
    epiceries = [
        f"epicerie-{index:02d}" for index in range(1, _EPICERIE_COUNT + 1)
    ]

    async def finalize(transactions, *, height: int):
        start_ns = time.monotonic_ns()
        finalized = await finalize_proposal(
            simulator, tuple(transactions), height=height, run_id=run_id
        )
        latencies_ns.append(time.monotonic_ns() - start_ns)
        synchronize_archive(simulator, (finalized.block,), run_id=run_id)
        for transaction in finalized.block.proposal.transactions:
            flows.append(
                {
                    "height": height,
                    "tx_id": transaction.tx_id,
                    "type": transaction.type,
                    "sender": transaction.sender,
                    "recipient": transaction.recipient,
                    "amount": transaction.amount,
                    "created_at_ms": transaction.created_at_ms,
                }
            )
        return finalized

    async def attempt_reconversion(amount: int, *, memo: str) -> dict[str, Any]:
        """Tente une reconversion réelle via le chemin de finalisation."""
        fee = mul_bps(amount, fee_bps)
        transaction = _signed_transaction(
            simulator,
            tx_type="reconversion",
            sender=_FOURNISSEUR,
            recipient=_TREASURY,
            amount=amount,
            nonce=1,
            memo=memo,
            fee_amount=fee,
            net_amount=amount - fee,
        )
        reference_node = next(
            node.node_id for node in run.nodes if node.healthy
        )
        ledger = simulator.ledger_for(reference_node)
        state_before = ledger.snapshot()
        height_before = run.committee.height
        try:
            await finalize_proposal(simulator, (transaction,), run_id=run_id)
        except LedgerError as exc:
            state_after = ledger.snapshot()
            return {
                "amount": amount,
                "status": "refused",
                "reason": str(exc),
                "before_carence_end": (
                    simulator.clock.now_ms() < _carence_end_ms(flows, config)
                ),
                "state_unchanged": (
                    state_after == state_before
                    and run.accepting
                    and run.committee.height == height_before
                ),
            }
        raise RuntimeError("reconversion refusée attendue : tentative acceptée")

    def _carence_end_ms(records, config) -> int:
        if not records:
            return 0
        mint_ms = records[0]["created_at_ms"]
        return mint_ms + config.economy.lock_duration_days * _DAY_MS

    _register_actors(simulator, run, config)

    # Bloc 0 : achat de monnaie locale par les 10 habitants (tranches datées).
    advance(_CLOCK_STEP_MS)
    mints = [
        _signed_transaction(
            simulator,
            tx_type="mint",
            sender=_TREASURY,
            recipient=habitant,
            amount=_HABITANT_MINT,
            nonce=nonce,
            memo=f"supply_chain_loop:achat-monnaie-locale:{habitant}",
        )
        for nonce, habitant in enumerate(habitants, start=1)
    ]
    await finalize(mints, height=0)

    # Bloc 1 : les habitants paient les épiceries, malgré la carence.
    advance(_CLOCK_STEP_MS)
    payments_b2c = [
        _signed_transaction(
            simulator,
            tx_type="B2C",
            sender=habitant,
            recipient=epiceries[index % _EPICERIE_COUNT],
            amount=_HABITANT_PAYMENT,
            nonce=1,
            memo=f"supply_chain_loop:course:{habitant}",
        )
        for index, habitant in enumerate(habitants)
    ]
    await finalize(payments_b2c, height=1)

    # Bloc 2 : les épiceries paient le maraîcher, malgré la carence.
    advance(_CLOCK_STEP_MS)
    payments_b2b = [
        _signed_transaction(
            simulator,
            tx_type="B2B",
            sender=epicerie,
            recipient=_MARAICHER,
            amount=_EPICERIE_TO_MARAICHER,
            nonce=1,
            memo=f"supply_chain_loop:reapprovisionnement:{epicerie}",
        )
        for epicerie in epiceries
    ]
    await finalize(payments_b2b, height=2)

    # Bloc 3 : le maraîcher paie le fournisseur, malgré la carence.
    advance(_CLOCK_STEP_MS)
    await finalize(
        (
            _signed_transaction(
                simulator,
                tx_type="B2B",
                sender=_MARAICHER,
                recipient=_FOURNISSEUR,
                amount=_MARAICHER_TO_FOURNISSEUR,
                nonce=1,
                memo="supply_chain_loop:livraison:maraicher",
            ),
        ),
        height=3,
    )

    # Refus réel 1 : reconversion tentée avant la fin de la carence.
    refusal_before = await attempt_reconversion(
        _RECONVERSION_EXCESS, memo="supply_chain_loop:reconversion:trop-tot"
    )

    # Saut d'horloge au-delà de la carence, dans le mois d'éligibilité des
    # tranches (max(carence, mois de création) : le mois de déblocage).
    carence_end_ms = _carence_end_ms(flows, config)
    unlock_ms = flows[0]["created_at_ms"] + (
        config.economy.lock_duration_days * _DAY_MS
    )
    next_month_start = (unlock_ms // _MONTH_MS + 1) * _MONTH_MS
    delay_ms = min(
        _RESYNC_DELAY_DAYS * _DAY_MS,
        next_month_start - unlock_ms - _RESYNC_MARGIN_MS,
    )
    if delay_ms <= 0:
        raise RuntimeError("carence incompatible avec le mois d'éligibilité")
    target_ms = unlock_ms + delay_ms
    now_ms = simulator.clock.now_ms()
    if target_ms <= now_ms:
        raise RuntimeError("saut d'horloge incohérent avec la carence")
    advance(target_ms - now_ms)
    if simulator.clock.now_ms() // _MONTH_MS != unlock_ms // _MONTH_MS:
        raise RuntimeError("saut d'horloge hors mois d'éligibilité")

    # Refus réel 2 : reconversion au-delà du quota mensuel.
    refusal_over_quota = await attempt_reconversion(
        _RECONVERSION_EXCESS, memo="supply_chain_loop:reconversion:hors-quota"
    )

    # Acceptation : reconversion exactement à hauteur du quota mensuel.
    quota_pct = config.economy.monthly_reconversion_quota_pct
    quota_amount = mul_bps(_MARAICHER_TO_FOURNISSEUR, quota_pct * 100)
    quota_fee = mul_bps(quota_amount, fee_bps)
    advance(_CLOCK_STEP_MS)
    accepted_start_ns = time.monotonic_ns()
    accepted = await finalize_proposal(
        simulator,
        (
            _signed_transaction(
                simulator,
                tx_type="reconversion",
                sender=_FOURNISSEUR,
                recipient=_TREASURY,
                amount=quota_amount,
                nonce=1,
                memo="supply_chain_loop:reconversion:dans-quota",
                fee_amount=quota_fee,
                net_amount=quota_amount - quota_fee,
            ),
        ),
        height=run.committee.height,
        run_id=run_id,
    )
    latencies_ns.append(time.monotonic_ns() - accepted_start_ns)
    synchronize_archive(simulator, (accepted.block,), run_id=run_id)
    accepted_tx = accepted.block.proposal.transactions[0]
    accepted_height = accepted.block.proposal.header.height
    flows.append(
        {
            "height": accepted_height,
            "tx_id": accepted_tx.tx_id,
            "type": accepted_tx.type,
            "sender": accepted_tx.sender,
            "recipient": accepted_tx.recipient,
            "amount": accepted_tx.amount,
            "created_at_ms": accepted_tx.created_at_ms,
        }
    )

    reference_node = next(node.node_id for node in run.nodes if node.healthy)
    state = simulator.ledger_for(reference_node).snapshot()
    balances = {
        account.account_id: account.balance for account in state.accounts
    }
    sum_soldes = sum(balances.values())
    conservation_ok = sum_soldes == state.minted_total - state.burned_total
    if not conservation_ok:
        raise RuntimeError(
            "conservation stricte violée : sum(soldes) != émis - brûlé"
        )

    usage_rows = {
        (usage.account_id, usage.month_index): usage
        for usage in state.monthly_usage
    }
    current_month = simulator.clock.now_ms() // (30 * _DAY_MS)
    fournisseur_row = usage_rows.get((_FOURNISSEUR, current_month))
    eligible_revenue = (
        fournisseur_row.eligible_revenue if fournisseur_row is not None else 0
    )
    if eligible_revenue != _MARAICHER_TO_FOURNISSEUR:
        raise RuntimeError(
            "recettes éligibles du fournisseur incohérentes avec le flux B2B"
        )

    carence_end_ms = _carence_end_ms(flows, config)
    payments_during = [
        flow
        for flow in flows
        if flow["type"] in ("B2C", "B2B")
    ]
    if any(flow["created_at_ms"] >= carence_end_ms for flow in payments_during):
        raise RuntimeError("paiement local postérieur à la carence inattendu")

    archive_blocks = list(run.archive_storage.iter_blocks())
    heights = [block.proposal.header.height for block in archive_blocks]
    if heights != list(range(len(heights))):
        raise RuntimeError("hauteurs d'archive non contiguës")

    duration_ns = time.monotonic_ns() - started_ns
    duration_s = duration_ns / 1_000_000_000
    total_transactions = sum(
        len(block.proposal.transactions) for block in archive_blocks
    )
    tps = total_transactions / duration_s
    info = simulator.backend.info
    return {
        "node_count": config.node_count,
        "quorum": run.committee.quorum,
        "actors": {
            "habitants": _HABITANT_COUNT,
            "epiceries": _EPICERIE_COUNT,
            "maraicher": 1,
            "fournisseur": 1,
            "hors_boucle": _FOURNISSEUR,
            "accounts": [account_id for account_id, _role in _actors()],
        },
        "carence": {
            "lock_duration_days": config.economy.lock_duration_days,
            "carence_end_ms": carence_end_ms,
        },
        "quota": {
            "monthly_reconversion_quota_pct": (
                config.economy.monthly_reconversion_quota_pct
            ),
            "quota_bps": config.economy.monthly_reconversion_quota_pct * 100,
            "eligible_revenue": eligible_revenue,
            "quota_amount": quota_amount,
        },
        "payments_during_carence": {
            "count": len(payments_during),
            "total": sum(flow["amount"] for flow in payments_during),
            "all_accepted": True,
            "all_before_carence_end": True,
        },
        "reconversions": [
            refusal_before,
            refusal_over_quota,
            {
                "amount": accepted_tx.amount,
                "status": "accepted",
                "height": accepted_height,
                "tx_id": accepted_tx.tx_id,
                "fee_amount": accepted_tx.fee_amount,
                "net_amount": accepted_tx.net_amount,
            },
        ],
        "conservation": {
            "sum_soldes": sum_soldes,
            "emitted_total": state.minted_total,
            "burned_total": state.burned_total,
            "ok": conservation_ok,
            "balances": balances,
        },
        "flows": flows,
        "blocks": {
            "count": len(archive_blocks),
            "heights": heights,
            "sizes_bytes": [
                len(encode_block(block)) for block in archive_blocks
            ],
            "total_bytes": sum(
                len(encode_block(block)) for block in archive_blocks
            ),
        },
        "metrics": {
            "duration_ns": duration_ns,
            "duration_s": duration_s,
            "tps": tps,
            "transactions": total_transactions,
            "blocks": len(archive_blocks),
            "finalization_latencies_ns": latencies_ns,
        },
        "crypto_mode": info.mode,
        "crypto_backend": info.name,
        "crypto_public_key_bytes": info.public_key_bytes,
        "crypto_signature_bytes": info.signature_bytes,
    }


class SupplyChainLoopScenario:
    """Scénario public exact ``supply_chain_loop``."""

    name = _CANONICAL_NAME
    canonical_name = _CANONICAL_NAME

    async def run(
        self,
        simulator: NetworkSimulator,
        config: SimulatorConfig,
    ) -> ScenarioResult:
        result = await _supply_chain_loop(simulator, config)
        return ScenarioResult(
            scenario_id="",
            requested_name=_CANONICAL_NAME,
            canonical_name=_CANONICAL_NAME,
            status="completed",
            result=result,
        )


async def supply_chain_loop(
    simulator: NetworkSimulator,
    config: SimulatorConfig,
) -> ScenarioResult:
    return await SupplyChainLoopScenario().run(simulator, config)


__all__ = [
    "SupplyChainLoopScenario",
    "supply_chain_loop",
]
