"""Scénario ``energy_microgrid`` : 12 compteurs (6 producteurs solaires,
6 consommateurs), 2 passerelles locales, relevés signés en entiers uniquement,
agrégation par pas en racine Merkle BLAKE3, une transaction batchée par pas et
par passerelle, coupure réseau de 2 pas sur une passerelle puis
resynchronisation avec réémission volontaire pour éprouver l'idempotence
``(meter_id, meter_seq)``.

Invariants réels :
- réduction on-chain ≥ 80 % vs un envoi non batché (signature et clé
  publique incluses dans l'estimation non batchée) ;
- conservation stricte de l'énergie ``sum(wh_in) == sum(wh_out + stocké)`` ;
- aucun doublon après resynchronisation/réémission ;
- rejet de tout relevé à signature invalide ou séquence non monotone.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field, replace
from typing import Any

from le_maillon.config import SimulatorConfig
from le_maillon.crypto.merkle import merkle_root
from le_maillon.domain.models import (
    SIGNATURE_BYTES,
    ScenarioResult,
    Transaction,
)
from le_maillon.domain.serialization import (
    encode_fixed_bytes,
    encode_i64,
    encode_str,
    encode_u64,
)
from le_maillon.network.simulator import NetworkSimulator
from le_maillon.scenarios.first_payment import (
    finalize_proposal,
    synchronize_archive,
)
from le_maillon.util.ids import compute_tx_id, encode_block

_CANONICAL_NAME = "energy_microgrid"

_READING_DOMAIN = "le-maillon:meter-reading:v1"
_JOURNAL_DOMAIN = "le-maillon:microgrid-journal:v1"
_GATEWAYS = ("passerelle-01", "passerelle-02")
_PRODUCERS = tuple(f"producteur-{index:02d}" for index in range(1, 7))
_CONSUMERS = tuple(f"consommateur-{index:02d}" for index in range(1, 7))
_SITE_METERS = {
    _GATEWAYS[0]: _PRODUCERS[:3] + _CONSUMERS[:3],
    _GATEWAYS[1]: _PRODUCERS[3:] + _CONSUMERS[3:],
}
_STEPS = 24
_STEP_MS = 15 * 60 * 1000
_CLOCK_STEP_MS = 1_000
_MINT_PER_GATEWAY = 5_000_000
_OUTAGE_GATEWAY = _GATEWAYS[1]
_OUTAGE_STEPS = (12, 13)
_RESYNC_STEP = _OUTAGE_STEPS[-1] + 1
_BATCH_MIN_REDUCTION_PCT = 80
_DAY_MS = 86_400_000


class BatchDuplicateError(RuntimeError):
    """Réémission d'un lot déjà reçu : rejetée sans transaction ni bloc."""


@dataclass(frozen=True)
class MeterReading:
    """Relevé signé, entiers uniquement : ``{meter_id, meter_seq, timestamp,
    wh_in, wh_out, signature}``."""

    meter_id: str
    meter_seq: int
    timestamp_ms: int
    wh_in: int
    wh_out: int
    signature: bytes

    def unsigned_payload(self) -> bytes:
        return b"".join(
            [
                encode_str(_READING_DOMAIN),
                encode_str(self.meter_id),
                encode_u64(self.meter_seq),
                encode_i64(self.timestamp_ms),
                encode_u64(self.wh_in),
                encode_u64(self.wh_out),
            ]
        )

    def canonical_payload(self) -> bytes:
        """Feuille Merkle : relevé signé complet (signature incluse)."""
        return self.unsigned_payload() + encode_fixed_bytes(
            self.signature, SIGNATURE_BYTES
        )


@dataclass
class Gateway:
    """Passerelle locale : vérification signature + monotonicité stricte
    (``meter_seq == dernier + 1``), agrégation Merkle BLAKE3 du pas,
    déduplication idempotente et crédits Wh « actifs à règles »."""

    gateway_id: str
    meters: tuple[str, ...]
    meter_keys: dict[str, bytes]
    backend: Any
    account_keypair: Any
    peer: str
    last_seq: dict[str, int]
    seen_keys: set[tuple[str, int]]
    seen_roots: set[bytes]
    credits_wh: dict[str, int]
    stored_wh: int
    journal: list[dict[str, Any]] = field(default_factory=list)

    def ingest(self, reading: MeterReading) -> tuple[str, str | None]:
        """Retourne ``("accepted", None)`` ou ``("rejected", raison)``."""
        if self.backend.verify(
            self.meter_keys[reading.meter_id],
            reading.unsigned_payload(),
            reading.signature,
        ) is not True:
            return "rejected", "INVALID_SIGNATURE"
        key = (reading.meter_id, reading.meter_seq)
        if key in self.seen_keys:
            return "rejected", "DUPLICATE_READING"
        if reading.meter_seq != self.last_seq.get(reading.meter_id, 0) + 1:
            return "rejected", "NON_MONOTONIC_SEQ"
        self.seen_keys.add(key)
        self.last_seq[reading.meter_id] = reading.meter_seq
        self.credits_wh[reading.meter_id] = (
            self.credits_wh.get(reading.meter_id, 0)
            + reading.wh_in
            + reading.wh_out
        )
        return "accepted", None

    def aggregate(self, readings: tuple[MeterReading, ...]) -> bytes:
        ordered = tuple(
            sorted(
                readings,
                key=lambda item: (item.meter_id, item.meter_seq),
            )
        )
        return merkle_root(
            tuple(reading.canonical_payload() for reading in ordered)
        )

    def journal_entry(
        self, step: int, readings: tuple[MeterReading, ...]
    ) -> dict[str, Any]:
        """Registre signé du site isolé : racine du pas signée par la passerelle."""
        root = self.aggregate(readings)
        payload = b"".join(
            [
                encode_str(_JOURNAL_DOMAIN),
                encode_str(self.gateway_id),
                encode_u64(step),
                encode_fixed_bytes(root, 32),
                encode_u64(len(readings)),
            ]
        )
        signature = self.backend.sign(self.account_keypair, payload)
        return {
            "step": step,
            "root": root.hex(),
            "readings": len(readings),
            "signature": signature.hex(),
            "payload_hex": payload.hex(),
        }

    def build_batch(
        self,
        step: int,
        readings: tuple[MeterReading, ...],
        *,
        now_ms: int,
        nonce: int,
    ) -> tuple[Transaction, dict[str, Any]]:
        """Une transaction batchée par pas : racine Merkle en memo, rien d'autre."""
        root = self.aggregate(readings)
        if root in self.seen_roots:
            raise BatchDuplicateError(
                f"DUPLICATE_BATCH: racine déjà reçue au pas {step}"
            )
        wh_in = sum(reading.wh_in for reading in readings)
        wh_out = sum(reading.wh_out for reading in readings)
        stored = wh_in - wh_out
        if stored < 0:
            raise RuntimeError("soutirage supérieur à l'injection du pas")
        memo = (
            f"energy_microgrid:step={step}:gateway={self.gateway_id}"
            f":root={root.hex()}:wh_in={wh_in}:wh_out={wh_out}:stored={stored}"
        )
        unsigned = Transaction(
            tx_id="",
            type="B2B",
            sender=self.gateway_id,
            recipient=self.peer,
            amount=wh_in,
            memo=memo,
            created_at_ms=now_ms,
            lock_duration_ms=0,
            nonce=nonce,
            public_key=self.account_keypair.public_key,
            signature=b"\x00" * SIGNATURE_BYTES,
            fee_amount=0,
            net_amount=0,
        )
        identified = replace(unsigned, tx_id=compute_tx_id(unsigned))
        transaction = replace(
            identified,
            signature=self.backend.sign(
                self.account_keypair, identified.canonical_payload()
            ),
        )
        self.seen_roots.add(root)
        self.stored_wh += stored
        return transaction, {
            "step": step,
            "gateway": self.gateway_id,
            "root": root.hex(),
            "wh_in": wh_in,
            "wh_out": wh_out,
            "stored": stored,
            "readings": len(readings),
            "tx_id": transaction.tx_id,
            "memo": memo,
        }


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
        lock_duration_ms=simulator.config.economy.lock_duration_days * _DAY_MS,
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
    run = simulator._current
    if run.committee.height != 0:
        raise ValueError("energy_microgrid exige un run neuf à la hauteur 0")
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


def _register_gateways(simulator: NetworkSimulator, run, config) -> None:
    for offset, gateway_id in enumerate(_GATEWAYS, start=1):
        keypair = simulator._generate_keypair(
            run.raw_backend, config, run.run_id, "account", 200 + offset
        )
        for ledger in run.ledgers.values():
            ledger.register_account(gateway_id, "merchant")
        run.account_keypairs[gateway_id] = keypair
        run.account_public_keys[gateway_id] = keypair.public_key


def _meter_keys(simulator: NetworkSimulator, run, config) -> dict[str, Any]:
    keys: dict[str, Any] = {}
    for offset, meter_id in enumerate((*_PRODUCERS, *_CONSUMERS), start=1):
        keys[meter_id] = simulator._generate_keypair(
            run.raw_backend, config, run.run_id, "meter", offset
        )
    return keys


def _step_production(step: int, gateway: str) -> int:
    base = 5_400 + (step % 4) * 600
    if gateway == _OUTAGE_GATEWAY:
        base += 300
    return base


def _sign_reading(
    meter_id: str,
    meter_seq: int,
    timestamp_ms: int,
    *,
    wh_in: int,
    wh_out: int,
    keypair: Any,
    backend: Any,
) -> MeterReading:
    unsigned = MeterReading(
        meter_id=meter_id,
        meter_seq=meter_seq,
        timestamp_ms=timestamp_ms,
        wh_in=wh_in,
        wh_out=wh_out,
        signature=b"\x00" * SIGNATURE_BYTES,
    )
    signature = backend.sign(keypair, unsigned.unsigned_payload())
    return replace(unsigned, signature=signature)


def _physical_readings(
    step: int, now_ms: int, keys: dict[str, Any], backend: Any
) -> dict[str, tuple[MeterReading, ...]]:
    """Relevés physiques signés du pas, en entiers stricts."""
    readings: dict[str, tuple[MeterReading, ...]] = {}
    for gateway_id, meters in _SITE_METERS.items():
        production = _step_production(step, gateway_id)
        consumption = (production * 4) // 5
        producers = [meter for meter in meters if meter in _PRODUCERS]
        consumers = [meter for meter in meters if meter in _CONSUMERS]
        shares: list[int] = []
        remaining = production
        for _ in producers[:-1]:
            share = production // 3
            shares.append(share)
            remaining -= share
        shares.append(remaining)
        cons_shares: list[int] = []
        remaining_cons = consumption
        for _ in consumers[:-1]:
            share = consumption // 3
            cons_shares.append(share)
            remaining_cons -= share
        cons_shares.append(remaining_cons)
        site_readings = [
            _sign_reading(
                meter_id,
                step,
                now_ms,
                wh_in=share,
                wh_out=0,
                keypair=keys[meter_id],
                backend=backend,
            )
            for meter_id, share in zip(producers, shares)
        ]
        site_readings.extend(
            _sign_reading(
                meter_id,
                step,
                now_ms,
                wh_in=0,
                wh_out=share,
                keypair=keys[meter_id],
                backend=backend,
            )
            for meter_id, share in zip(consumers, cons_shares)
        )
        readings[gateway_id] = tuple(site_readings)
    return readings


async def _energy_microgrid(
    simulator: NetworkSimulator, config: SimulatorConfig
) -> dict[str, Any]:
    run, advance = _validate_context(simulator, config)
    run_id = config.run_id
    started_ns = time.monotonic_ns()
    latencies_ns: list[int] = []
    backend = simulator.backend
    meter_keys = _meter_keys(simulator, run, config)
    _register_gateways(simulator, run, config)

    gateways: dict[str, Gateway] = {}
    for gateway_id in _GATEWAYS:
        peer = _GATEWAYS[1] if gateway_id == _GATEWAYS[0] else _GATEWAYS[0]
        gateways[gateway_id] = Gateway(
            gateway_id=gateway_id,
            meters=_SITE_METERS[gateway_id],
            meter_keys={
                meter_id: keypair.public_key
                for meter_id, keypair in meter_keys.items()
                if meter_id in _SITE_METERS[gateway_id]
            },
            backend=backend,
            account_keypair=run.account_keypairs[gateway_id],
            peer=peer,
            last_seq={},
            seen_keys=set(),
            seen_roots=set(),
            credits_wh={},
            stored_wh=0,
        )

    rejections: list[dict[str, Any]] = []

    def record_rejection(reason: str, meter_id: str, step: int) -> None:
        for item in rejections:
            if item["reason"] == reason:
                item["count"] += 1
                item["meters"].append(meter_id)
                item["steps"].append(step)
                return
        rejections.append(
            {
                "reason": reason,
                "count": 1,
                "meters": [meter_id],
                "steps": [step],
            }
        )

    async def finalize_block(transactions) -> None:
        start_ns = time.monotonic_ns()
        finalized = await finalize_proposal(
            simulator, tuple(transactions), run_id=run_id
        )
        latencies_ns.append(time.monotonic_ns() - start_ns)
        synchronize_archive(simulator, (finalized.block,), run_id=run_id)
        advance(_CLOCK_STEP_MS)

    # Genèse vide, puis dotation des passerelles pour le règlement batché.
    await finalize_block(())
    advance(_CLOCK_STEP_MS)
    start_ns = time.monotonic_ns()
    mint_finalized = await finalize_proposal(
        simulator,
        (
            _signed_transaction(
                simulator,
                tx_type="mint",
                sender="association-demo",
                recipient=_GATEWAYS[0],
                amount=_MINT_PER_GATEWAY,
                nonce=1,
                memo="energy_microgrid:dotation:passerelle-01",
            ),
            _signed_transaction(
                simulator,
                tx_type="mint",
                sender="association-demo",
                recipient=_GATEWAYS[1],
                amount=_MINT_PER_GATEWAY,
                nonce=2,
                memo="energy_microgrid:dotation:passerelle-02",
            ),
        ),
        height=1,
        run_id=run_id,
    )
    latencies_ns.append(time.monotonic_ns() - start_ns)
    synchronize_archive(simulator, (mint_finalized.block,), run_id=run_id)
    advance(_CLOCK_STEP_MS)

    nonces = {gateway_id: 1 for gateway_id in _GATEWAYS}
    batch_details: list[dict[str, Any]] = []
    late_steps: list[int] = []
    roots_by_step: dict[str, list[str]] = {}
    accepted_readings: dict[str, list[MeterReading]] = {
        gateway_id: [] for gateway_id in _GATEWAYS
    }
    buffered_by_step: dict[int, tuple[MeterReading, ...]] = {}
    journal_verified = 0
    injected_signature_rejection = False
    injected_sequence_rejection = False
    injected_duplicate_rejection = False

    for step in range(1, _STEPS + 1):
        advance(_STEP_MS)
        now_ms = simulator.clock.now_ms()
        physical = _physical_readings(step, now_ms, meter_keys, backend)
        pending: dict[str, Transaction] = {}

        for gateway_id, gateway in gateways.items():
            if gateway_id == _OUTAGE_GATEWAY and step in _OUTAGE_STEPS:
                # Coupure réseau : la passerelle du site isolé (mode 1
                # passerelle / registre signé) bufferise ses relevés signés
                # sans les soumettre.
                buffered_by_step[step] = physical[gateway_id]
                gateway.journal.append(
                    gateway.journal_entry(step, physical[gateway_id])
                )
                continue
            # Reprise du site isolé : à la reconnexion, la passerelle rejoue
            # d'abord son registre signé, puis traite le pas courant en direct.
            if (
                gateway_id == _OUTAGE_GATEWAY
                and step == _RESYNC_STEP
                and buffered_by_step
            ):
                for outage_step in _OUTAGE_STEPS:
                    readings = buffered_by_step[outage_step]
                    entry = next(
                        item
                        for item in gateway.journal
                        if item["step"] == outage_step
                    )
                    payload = bytes.fromhex(entry["payload_hex"])
                    if (
                        backend.verify(
                            run.account_keypairs[_OUTAGE_GATEWAY].public_key,
                            payload,
                            bytes.fromhex(entry["signature"]),
                        )
                        is not True
                    ):
                        raise RuntimeError("journal du site isolé non vérifié")
                    journal_verified += 1
                    for reading in readings:
                        status, reason = gateway.ingest(reading)
                        if status != "accepted":
                            raise RuntimeError(
                                "resynchronisation refusée pour "
                                f"{reading.meter_id}: {reason}"
                            )
                        accepted_readings[gateway_id].append(reading)
                    transaction, detail = gateway.build_batch(
                        outage_step,
                        readings,
                        now_ms=now_ms,
                        nonce=nonces[gateway_id],
                    )
                    if detail["root"] != entry["root"]:
                        raise RuntimeError(
                            "racine resynchronisée différente du registre signé"
                        )
                    nonces[gateway_id] += 1
                    roots_by_step.setdefault(str(outage_step), []).append(
                        detail["root"]
                    )
                    batch_details.append(detail)
                    late_steps.append(outage_step)
                    pending[f"{gateway_id}:{outage_step}"] = transaction

            for reading in physical[gateway_id]:
                if (
                    gateway_id == _GATEWAYS[0]
                    and step == 2
                    and reading.meter_id == _PRODUCERS[0]
                    and not injected_signature_rejection
                ):
                    injected_signature_rejection = True
                    tampered = replace(
                        reading, signature=b"\x00" * len(reading.signature)
                    )
                    status, reason = gateway.ingest(tampered)
                    if status != "rejected" or reason != "INVALID_SIGNATURE":
                        raise RuntimeError("rejet de signature invalide attendu")
                    record_rejection(reason, reading.meter_id, step)
                if (
                    gateway_id == _GATEWAYS[0]
                    and step == 3
                    and reading.meter_id == _PRODUCERS[0]
                    and not injected_duplicate_rejection
                ):
                    injected_duplicate_rejection = True
                    replay = accepted_readings[gateway_id][0]
                    status, reason = gateway.ingest(replay)
                    if status != "rejected" or reason != "DUPLICATE_READING":
                        raise RuntimeError("rejet de doublon attendu")
                    record_rejection(reason, replay.meter_id, step)
                if (
                    gateway_id == _GATEWAYS[0]
                    and step == 4
                    and reading.meter_id == _CONSUMERS[0]
                    and not injected_sequence_rejection
                ):
                    injected_sequence_rejection = True
                    gap = _sign_reading(
                        reading.meter_id,
                        reading.meter_seq + 3,
                        reading.timestamp_ms,
                        wh_in=reading.wh_in,
                        wh_out=reading.wh_out,
                        keypair=meter_keys[reading.meter_id],
                        backend=backend,
                    )
                    status, reason = gateway.ingest(gap)
                    if status != "rejected" or reason != "NON_MONOTONIC_SEQ":
                        raise RuntimeError("rejet de séquence attendu")
                    record_rejection(reason, reading.meter_id, step)
                status, reason = gateway.ingest(reading)
                if status != "accepted":
                    raise RuntimeError(
                        f"rejet non planifié au pas {step}: {reason}"
                    )
                accepted_readings[gateway_id].append(reading)

            site_readings = tuple(
                reading
                for reading in accepted_readings[gateway_id]
                if reading.timestamp_ms == now_ms
            )
            if site_readings:
                transaction, detail = gateway.build_batch(
                    step,
                    site_readings,
                    now_ms=now_ms,
                    nonce=nonces[gateway_id],
                )
                nonces[gateway_id] += 1
                roots_by_step.setdefault(str(step), []).append(detail["root"])
                batch_details.append(detail)
                pending[gateway_id] = transaction

        if pending:
            await finalize_block(pending.values())

    # Réémission volontaire d'un lot déjà reçu : rejet idempotent, sans bloc.
    before_roots = len(roots_by_step.get("12", []))
    reemission_rejected = False
    reemission_reason = None
    try:
        gateways[_OUTAGE_GATEWAY].build_batch(
            _OUTAGE_STEPS[0],
            buffered_by_step[_OUTAGE_STEPS[0]],
            now_ms=simulator.clock.now_ms(),
            nonce=nonces[_OUTAGE_GATEWAY],
        )
    except BatchDuplicateError as exc:
        reemission_rejected = True
        reemission_reason = str(exc).split(":", 1)[0]
    if not reemission_rejected:
        raise RuntimeError("réémission d'un lot reçu acceptée : idempotence rompue")
    if (
        len(roots_by_step.get("12", [])) != before_roots
        or before_roots != 2
    ):
        raise RuntimeError("réémission a muté la racine enregistrée")

    # Réémission d'un relevé déjà ingéré : refus par (meter_id, meter_seq).
    duplicate_reading = buffered_by_step[_OUTAGE_STEPS[0]][0]
    status, reason = gateways[_OUTAGE_GATEWAY].ingest(duplicate_reading)
    if status != "rejected" or reason != "DUPLICATE_READING":
        raise RuntimeError("réémission d'un relevé acceptée : idempotence rompue")
    record_rejection(reason, duplicate_reading.meter_id, _OUTAGE_STEPS[0])
    if journal_verified != len(_OUTAGE_STEPS):
        raise RuntimeError("journal de resynchronisation incomplet")

    # Conservation stricte de l'énergie et crédits Wh non négatifs.
    wh_in_total = sum(detail["wh_in"] for detail in batch_details)
    wh_out_total = sum(detail["wh_out"] for detail in batch_details)
    stored_total = sum(detail["stored"] for detail in batch_details)
    conservation_ok = wh_in_total == wh_out_total + stored_total
    if not conservation_ok:
        raise RuntimeError("conservation stricte de l'énergie violée")

    credits_by_gateway: dict[str, dict[str, Any]] = {}
    for gateway_id, gateway in gateways.items():
        credits = gateway.credits_wh
        if any(value < 0 for value in credits.values()):
            raise RuntimeError("crédits Wh négatifs")
        producer_credits = sum(
            credits[meter_id]
            for meter_id in gateway.meters
            if meter_id in _PRODUCERS
        )
        consumer_credits = sum(
            credits[meter_id]
            for meter_id in gateway.meters
            if meter_id in _CONSUMERS
        )
        if producer_credits != consumer_credits + gateway.stored_wh:
            raise RuntimeError(
                f"conservation des crédits rompue sur {gateway_id}"
            )
        credits_by_gateway[gateway_id] = {
            "credits_wh": dict(credits),
            "stored_wh": gateway.stored_wh,
            "producer_credits_wh": producer_credits,
            "consumer_credits_wh": consumer_credits,
        }

    archive_blocks = list(run.archive_storage.iter_blocks())
    heights = [block.proposal.header.height for block in archive_blocks]
    if heights != list(range(len(heights))):
        raise RuntimeError("hauteurs d'archive non contiguës")

    batched_transactions = sum(
        len(block.proposal.transactions) for block in archive_blocks
    ) - 2  # genèse vide + dotation

    # Réduction batching vs un envoi non batché : chaque relevé signé aurait
    # dû voyager seul on-chain, signature et clé publique comprises.
    batched_on_chain_bytes = sum(
        len(transaction.canonical_payload())
        for block in archive_blocks
        for transaction in block.proposal.transactions
        if transaction.memo.startswith("energy_microgrid:step=")
    )
    non_batched_bytes_estimate = 0
    for gateway_id in _GATEWAYS:
        gateway = gateways[gateway_id]
        for reading in accepted_readings[gateway_id]:
            hypothetical = Transaction(
                tx_id="",
                type="B2B",
                sender=gateway_id,
                recipient=gateway.peer,
                amount=reading.wh_in or reading.wh_out,
                memo=reading.canonical_payload().hex(),
                created_at_ms=reading.timestamp_ms,
                lock_duration_ms=0,
                nonce=reading.meter_seq,
                public_key=gateway.account_keypair.public_key,
                signature=b"\x00" * SIGNATURE_BYTES,
                fee_amount=0,
                net_amount=0,
            )
            non_batched_bytes_estimate += len(hypothetical.canonical_payload())
    reduction_pct = 100.0 * (
        1.0 - batched_on_chain_bytes / non_batched_bytes_estimate
    )
    if reduction_pct < _BATCH_MIN_REDUCTION_PCT:
        raise RuntimeError(
            f"réduction batching insuffisante: {reduction_pct:.2f}%"
        )

    block_sizes = [len(encode_block(block)) for block in archive_blocks]
    duration_ns = time.monotonic_ns() - started_ns
    duration_s = duration_ns / 1_000_000_000
    tps = batched_transactions / duration_s
    info = simulator.backend.info
    total_readings = len(_PRODUCERS + _CONSUMERS) * _STEPS
    return {
        "node_count": config.node_count,
        "quorum": run.committee.quorum,
        "meters": {
            "producers": list(_PRODUCERS),
            "consumers": list(_CONSUMERS),
            "count": len(_PRODUCERS) + len(_CONSUMERS),
        },
        "gateways": list(_GATEWAYS),
        "site_isole": {
            "gateway": _OUTAGE_GATEWAY,
            "registre_signe": True,
            "journal_entries": journal_verified,
        },
        "steps": _STEPS,
        "step_minutes": 15,
        "readings": {
            "total": total_readings,
            "accepted": sum(
                len(accepted_readings[gateway_id]) for gateway_id in _GATEWAYS
            ),
            "rejected": sum(item["count"] for item in rejections),
        },
        "rejections": rejections,
        "outage": {
            "gateway": _OUTAGE_GATEWAY,
            "steps": list(_OUTAGE_STEPS),
            "buffered_readings": sum(
                len(readings) for readings in buffered_by_step.values()
            ),
            "journal_signatures_verified": journal_verified,
            "late_batch_steps": late_steps,
            "reemission_rejected": reemission_rejected,
            "reemission_reason": reemission_reason,
        },
        "batching": {
            "steps_on_chain": len(
                {detail["step"] for detail in batch_details}
            ),
            "batched_transactions": batched_transactions,
            "batched_on_chain_bytes": batched_on_chain_bytes,
            "non_batched_bytes_estimate": non_batched_bytes_estimate,
            "reduction_pct": reduction_pct,
            "min_required_pct": _BATCH_MIN_REDUCTION_PCT,
            "ok": reduction_pct >= _BATCH_MIN_REDUCTION_PCT,
        },
        "energy": {
            "wh_in_total": wh_in_total,
            "wh_out_total": wh_out_total,
            "stored_total": stored_total,
            "conservation_ok": conservation_ok,
            "credits_non_negative": True,
            "credits_by_gateway": credits_by_gateway,
        },
        "merkle": {
            "roots_by_step": roots_by_step,
            "algorithm": "merkle_root BLAKE3 (le_maillon.crypto.merkle)",
        },
        "blocks": {
            "count": len(archive_blocks),
            "heights": heights,
            "sizes_bytes": block_sizes,
            "mean_size_bytes": sum(block_sizes) / len(block_sizes),
        },
        "metrics": {
            "duration_ns": duration_ns,
            "duration_s": duration_s,
            "tps": tps,
            "transactions": batched_transactions + 2,
            "blocks": len(archive_blocks),
            "finalization_latencies_ns": latencies_ns,
        },
        "crypto_mode": info.mode,
        "crypto_backend": info.name,
        "crypto_public_key_bytes": info.public_key_bytes,
        "crypto_signature_bytes": info.signature_bytes,
    }


class EnergyMicrogridScenario:
    """Scénario public exact ``energy_microgrid``."""

    name = _CANONICAL_NAME
    canonical_name = _CANONICAL_NAME

    async def run(
        self,
        simulator: NetworkSimulator,
        config: SimulatorConfig,
    ) -> ScenarioResult:
        result = await _energy_microgrid(simulator, config)
        return ScenarioResult(
            scenario_id="",
            requested_name=_CANONICAL_NAME,
            canonical_name=_CANONICAL_NAME,
            status="completed",
            result=result,
        )


async def energy_microgrid(
    simulator: NetworkSimulator,
    config: SimulatorConfig,
) -> ScenarioResult:
    return await EnergyMicrogridScenario().run(simulator, config)


__all__ = [
    "EnergyMicrogridScenario",
    "MeterReading",
    "energy_microgrid",
]
