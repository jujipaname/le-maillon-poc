"""Scénarios d'attaques byzantines : corruption RS, sybil et quorum perdu."""

from __future__ import annotations

import hashlib
from dataclasses import replace
from typing import Any

from le_maillon.config import SimulatorConfig
from le_maillon.crypto.reed_solomon import decode_proof
from le_maillon.domain.ledger import LedgerError
from le_maillon.domain.models import (
    SIGNATURE_BYTES,
    BlockHeader,
    BlockProposal,
    ScenarioResult,
    Transaction,
)
from le_maillon.network.consensus import ConsensusEngine, sign_vote
from le_maillon.network.light_client import LightClient
from le_maillon.network.simulator import NetworkSimulator
from le_maillon.scenarios.first_payment import (
    ensure_demo_funds,
    finalize_proposal,
)
from le_maillon.util.ids import (
    compute_block_hash,
    compute_transactions_root,
    compute_tx_id,
)

_CANONICAL_CORRUPT = "attack_corrupt_node"
_CANONICAL_SYBIL = "attack_sybil_flood"
_CANONICAL_BYZANTINE = "byzantine_attack"
SPAM_COUNT = 20
PROOF_K = 3
PROOF_M = 4
_FRAGMENT_COUNT = 4
_SPAM_AMOUNT = 1_000_000
_HASH_BYTES = 32


def _validate_run(simulator: NetworkSimulator, config: SimulatorConfig) -> str:
    if config.run_id != simulator.run_id:
        raise ValueError("run_id obsolète")
    return config.run_id


def _archive_summary(simulator: NetworkSimulator) -> dict[str, Any]:
    """Relit toutes les trames, l'index et les fichiers sans muter l'archive."""
    archive = simulator.archive_storage
    blocks = list(archive.iter_blocks())
    heights = tuple(block.proposal.header.height for block in blocks)
    expected = tuple(range(len(blocks)))
    if heights != expected:
        raise RuntimeError(
            f"hauteurs d'archive non contiguës: {heights!r} != {expected!r}"
        )
    if len(set(heights)) != len(heights):
        raise RuntimeError("hauteur dupliquée dans l'archive")
    block_hashes: list[str] = []
    for height, block in enumerate(blocks):
        indexed = archive.read_block(height)
        if indexed != block:
            raise RuntimeError(
                f"bloc d'archive indexé divergent à la hauteur {height}"
            )
        block_hashes.append(compute_block_hash(block.proposal).hex())
    blocks_bytes = archive.blocks_path.read_bytes()
    index_bytes = archive.index_path.read_bytes()
    digest = hashlib.sha256(
        blocks_bytes + b"\x00" + index_bytes
    ).hexdigest()
    return {
        "hash": digest,
        "blocks_hash": hashlib.sha256(blocks_bytes).hexdigest(),
        "index_hash": hashlib.sha256(index_bytes).hexdigest(),
        "heights": list(heights),
        "block_hashes": block_hashes,
        "block_count": len(blocks),
        "height": heights[-1] if heights else -1,
        "blocks": blocks,
    }


def _ledger_summary(simulator: NetworkSimulator) -> tuple[tuple[Any, ...], ...]:
    return tuple(
        (
            node.node_id,
            simulator.ledger_for(node.node_id).snapshot(),
            simulator.ledger_for(node.node_id).state_root(),
        )
        for node in simulator.nodes
    )


def _compromised_nodes(simulator: NetworkSimulator) -> list[str]:
    return [
        node.node_id
        for node in simulator.nodes
        if node.status == "compromised"
    ]


def _healthy_nodes(simulator: NetworkSimulator) -> list[str]:
    return [
        node.node_id for node in simulator.nodes if node.status == "healthy"
    ]


def _node_ids(simulator: NetworkSimulator) -> list[str]:
    return sorted(node.node_id for node in simulator.nodes)


def _non_proposer_nodes(simulator: NetworkSimulator) -> list[str]:
    proposer_id = simulator.committee.proposer_id
    candidates = [
        node_id
        for node_id in _node_ids(simulator)
        if node_id != proposer_id
    ]
    if not candidates:
        raise RuntimeError("aucun nœud non proposeur disponible")
    return candidates


def _node_for_fragment(simulator: NetworkSimulator, index: int) -> str:
    candidates = _non_proposer_nodes(simulator)
    return candidates[index % len(candidates)]


def _compromise_for_quorum(simulator: NetworkSimulator) -> list[str]:
    already = set(_compromised_nodes(simulator))
    statuses = {node.node_id: node.status for node in simulator.nodes}
    candidates = [
        node_id
        for node_id in _non_proposer_nodes(simulator)
        if node_id not in already and statuses[node_id] == "healthy"
    ]
    node_count = len(_node_ids(simulator))
    quorum = simulator.committee.quorum
    # Il faut assez de nœuds compromis pour que les votants sains restants
    # passent strictement sous le quorum effectif du comité.
    needed_total = max(0, node_count - quorum + 1)
    needed = max(0, needed_total - len(already))
    if len(candidates) < needed:
        raise RuntimeError(
            f"nœuds non proposeurs sains insuffisants : "
            f"{len(candidates)} disponibles pour {needed} requis"
        )
    chosen = candidates[:needed]
    for node_id in chosen:
        simulator.set_node_status(node_id, "compromised")
    if len(_compromised_nodes(simulator)) != needed_total:
        raise RuntimeError(
            f"le scénario exige exactement {needed_total} nœuds compromis"
        )
    return chosen


def _signed_attack_transaction(
    simulator: NetworkSimulator,
    *,
    sender: str,
    recipient: str,
    tx_type: str,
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
            simulator.config.economy.lock_duration_days * 86_400_000
        ),
        nonce=nonce,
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
    if (
        simulator.backend.verify(
            signed.public_key,
            signed.canonical_payload(),
            signed.signature,
        )
        is not True
    ):
        raise RuntimeError("signature d'attaque invalide")
    return signed


def _invalid_spam_transaction(
    simulator: NetworkSimulator,
    *,
    index: int,
    nonce: int,
) -> Transaction:
    keypair = simulator.account_keypairs["citizen-demo"]
    unsigned = Transaction(
        tx_id="",
        type="B2C",
        sender="citizen-demo",
        recipient="merchant-demo",
        amount=_SPAM_AMOUNT,
        memo=f"sybil_spam:{index}",
        created_at_ms=simulator.clock.now_ms(),
        lock_duration_ms=(
            simulator.config.economy.lock_duration_days * 86_400_000
        ),
        nonce=nonce,
        public_key=keypair.public_key,
        signature=b"\x00" * SIGNATURE_BYTES,
        fee_amount=0,
        net_amount=0,
    )
    return replace(unsigned, tx_id=compute_tx_id(unsigned))


def _assert_unchanged_before_after(
    *,
    before_archive: dict[str, Any],
    after_archive: dict[str, Any],
    before_ledgers: tuple[tuple[Any, ...], ...],
    after_ledgers: tuple[tuple[Any, ...], ...],
) -> None:
    if before_archive["hash"] != after_archive["hash"]:
        raise RuntimeError("archive mutée par une preuve ou transaction invalide")
    if before_archive["block_hashes"] != after_archive["block_hashes"]:
        raise RuntimeError("hashes de blocs d'archive modifiés")
    if before_archive["heights"] != after_archive["heights"]:
        raise RuntimeError("hauteurs d'archive modifiées")
    if before_ledgers != after_ledgers:
        raise RuntimeError("état ledger muté par une attaque refusée")


def _archive_fields(
    before: dict[str, Any], after: dict[str, Any]
) -> dict[str, Any]:
    return {
        "height_before": before["height"],
        "height_after": after["height"],
        "archive_block_count_before": before["block_count"],
        "archive_block_count_after": after["block_count"],
        "archive_hash_before": before["hash"],
        "archive_hash_after": after["hash"],
        "archive_blocks_hash_before": before["blocks_hash"],
        "archive_blocks_hash_after": after["blocks_hash"],
        "archive_index_hash_before": before["index_hash"],
        "archive_index_hash_after": after["index_hash"],
        "archive_block_hashes_before": list(before["block_hashes"]),
        "archive_block_hashes_after": list(after["block_hashes"]),
        "archive_heights_before": list(before["heights"]),
        "archive_heights_after": list(after["heights"]),
        "archive_intact": (
            before["hash"] == after["hash"]
            and before["block_hashes"] == after["block_hashes"]
            and before["heights"] == after["heights"]
        ),
    }


def _crypto_fields(simulator: NetworkSimulator) -> dict[str, Any]:
    info = simulator.backend.info
    return {
        "crypto_mode": info.mode,
        "crypto_backend": info.name,
        "crypto_public_key_bytes": info.public_key_bytes,
        "crypto_secret_key_bytes": info.secret_key_bytes,
        "crypto_signature_bytes": info.signature_bytes,
    }


def _alter_fragment(fragment, *, index: int):
    if not fragment.payload:
        raise RuntimeError(f"fragment {index} vide")
    altered_payload = (
        bytes([fragment.payload[0] ^ 0x01]) + fragment.payload[1:]
    )
    return replace(fragment, payload=altered_payload)


async def _corrupt_attack(
    simulator: NetworkSimulator, config: SimulatorConfig
) -> dict[str, Any]:
    run_id = _validate_run(simulator, config)
    demo = await ensure_demo_funds(simulator, run_id=run_id)
    before_archive = _archive_summary(simulator)
    before_ledgers = _ledger_summary(simulator)
    bundle = demo.proof_bundle
    manifest = bundle.manifest
    fragments = tuple(bundle.fragments)
    block = demo.blocks[2]
    if manifest.k != PROOF_K or manifest.m != PROOF_M:
        raise RuntimeError("preuve de référence RS(k=3,m=4) attendue")
    if len(fragments) != _FRAGMENT_COUNT:
        raise RuntimeError("nombre de fragments de référence inattendu")
    reference_fragments = tuple(
        (fragment.payload, fragment.fragment_hash) for fragment in fragments
    )
    baseline = LightClient.verify(block, manifest, fragments)
    if not baseline.accepted or baseline.event != "PAYMENT_ACCEPTED":
        raise RuntimeError("preuve de référence invalide avant corruption")
    original_proof_bytes = decode_proof(fragments, manifest)

    fraud_events: list[dict[str, Any]] = []
    events: list[str] = list(demo.events)

    first_index = 0
    first_tampered = _alter_fragment(fragments[first_index], index=first_index)
    first_node = _node_for_fragment(simulator, first_index)
    simulator.set_node_status(first_node, "compromised")
    altered_result = LightClient.verify(
        block,
        manifest,
        (
            first_tampered,
            fragments[1],
            fragments[2],
            fragments[3],
        ),
    )
    if altered_result.accepted or altered_result.event != "FRAUD_DETECTED":
        raise RuntimeError("fragment altéré non détecté par le LightClient")
    fraud_events.append(
        {
            "kind": "fragment_altéré",
            "fragment_index": first_index,
            "node_id": first_node,
            "event": altered_result.event,
            "reason": altered_result.reason,
        }
    )
    events.append("FRAUD_DETECTED")

    remaining_indices = [1, 2, 3]
    remaining_fragments = tuple(fragments[index] for index in remaining_indices)
    reconstructed = LightClient.verify(block, manifest, remaining_fragments)
    if not reconstructed.accepted or reconstructed.event != "PAYMENT_ACCEPTED":
        raise RuntimeError("les trois fragments restants ne suffisent pas")
    reconstructed_proof = decode_proof(remaining_fragments, manifest)
    if reconstructed_proof != original_proof_bytes:
        raise RuntimeError("preuve reconstruite différente de la référence")

    second_index = 1
    second_tampered = _alter_fragment(fragments[second_index], index=second_index)
    two_invalid_result = LightClient.verify(
        block,
        manifest,
        (
            first_tampered,
            second_tampered,
            fragments[2],
            fragments[3],
        ),
    )
    if (
        two_invalid_result.accepted
        or two_invalid_result.event != "FRAUD_DETECTED"
    ):
        raise RuntimeError("preuve à deux fragments invalides non refusée")
    fraud_events.append(
        {
            "kind": "deux_fragments_invalides",
            "fragment_index": second_index,
            "event": two_invalid_result.event,
            "reason": two_invalid_result.reason,
        }
    )
    events.append("FRAUD_DETECTED")

    two_valid_result = LightClient.verify(
        block, manifest, (fragments[2], fragments[3])
    )
    if (
        two_valid_result.accepted
        or two_valid_result.reason != "INSUFFICIENT_FRAGMENTS"
    ):
        raise RuntimeError("deux fragments valides ne doivent pas suffire")

    after_archive = _archive_summary(simulator)
    after_ledgers = _ledger_summary(simulator)
    _assert_unchanged_before_after(
        before_archive=before_archive,
        after_archive=after_archive,
        before_ledgers=before_ledgers,
        after_ledgers=after_ledgers,
    )
    reference_now = tuple(
        (fragment.payload, fragment.fragment_hash)
        for fragment in fragments
    )
    reference_unchanged = reference_now == reference_fragments
    if not reference_unchanged:
        raise RuntimeError("fragments de référence altérés en place")

    result: dict[str, Any] = {
        "fraud_alerts": len(fraud_events),
        "fraud_events": fraud_events,
        "compromised_nodes": _compromised_nodes(simulator),
        "healthy_nodes": _healthy_nodes(simulator),
        "rejected_transactions": 0,
        "events": events,
        "proof_manifest_k": manifest.k,
        "proof_manifest_m": manifest.m,
        "fragments_total": len(fragments),
        "tampered_fragments": 2,
        "tampered_fragment_indices": [first_index, second_index],
        "remaining_fragment_indices": remaining_indices,
        "altered_fragment_rejected": not altered_result.accepted,
        "altered_fragment_event": altered_result.event,
        "altered_fragment_reason": altered_result.reason,
        "reconstructed_with_three_fragments": reconstructed.accepted,
        "reconstructed_proof_preserved": (
            reconstructed_proof == original_proof_bytes
        ),
        "two_invalid_fragments_rejected": not two_invalid_result.accepted,
        "two_invalid_fragments_event": two_invalid_result.event,
        "two_invalid_fragments_reason": two_invalid_result.reason,
        "remaining_two_fragments_accepted": two_valid_result.accepted,
        "remaining_two_fragments_reason": two_valid_result.reason,
        "reference_fragments_unchanged": reference_unchanged,
        "ledger_unchanged": before_ledgers == after_ledgers,
        **_archive_fields(before_archive, after_archive),
        **_crypto_fields(simulator),
    }
    return result


def _equivocation_attack(
    simulator: NetworkSimulator,
    *,
    tip_block,
    state_root: bytes,
) -> tuple[dict[str, Any], BlockProposal, bytes]:
    node_ids = tuple(_node_ids(simulator))
    committee = simulator.committee
    height = committee.height
    previous_hash = compute_block_hash(tip_block.proposal)
    now_seconds = simulator.clock.now_ms() // 1000
    if not 0 <= now_seconds <= 2**32 - 2:
        raise RuntimeError("timestamp hors plage u32 pour l'équivocation")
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
        raise RuntimeError("les deux propositions concurrentes ont le même hash")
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
    concurrent_proposal_rejected = False
    try:
        engine.propose(committee.proposer_id, proposal_b)
    except ValueError as exc:
        if "concurrente" not in str(exc):
            raise RuntimeError(
                f"refus de proposition concurrente inattendu: {exc}"
            ) from exc
        concurrent_proposal_rejected = True
    else:
        raise RuntimeError("seconde proposition concurrente acceptée")
    voter_id = committee.member_ids[0]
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
        raise RuntimeError("premier vote prepare valide refusé")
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
        raise RuntimeError("équivocation prepare non détectée")
    commit_attempts = []
    for target, proposal in (
        (hash_a, None),
        (hash_b, proposal_b),
    ):
        commit = engine.submit_vote(
            sign_vote(
                simulator.backend,
                keypair,
                height,
                "commit",
                target,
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
                "target": target.hex(),
                "event": commit.event,
                "reason": commit.reason,
            }
        )
    advance_height_rejected = False
    try:
        engine.advance_height()
    except ValueError as exc:
        if "aucun bloc finalisé" not in str(exc):
            raise RuntimeError(
                f"refus d'avance de hauteur inattendu: {exc}"
            ) from exc
        advance_height_rejected = True
    else:
        raise RuntimeError("hauteur avancée malgré l'équivocation")
    engine_events = engine.drain_events()
    if engine_events != ["FRAUD_DETECTED"]:
        raise RuntimeError("événement d'équivocation inattendu")
    prepare_a = engine.state(height, "prepare", hash_a)
    prepare_b = engine.state(height, "prepare", hash_b)
    commit_a = engine.state(height, "commit", hash_a)
    commit_b = engine.state(height, "commit", hash_b)
    finalized = [commit_a.finalized, commit_b.finalized]
    if any(finalized) or prepare_a.finalized or prepare_b.finalized:
        raise RuntimeError("hash concurrent finalisé malgré l'équivocation")
    if prepare_b.valid_votes != 0:
        raise RuntimeError("vote d'équivocation compté à tort")
    details = {
        "equivocation_detected": True,
        "equivocation_event": fraud.event,
        "equivocation_reason": fraud.reason,
        "equivocators": list(fraud.state.equivocators),
        "concurrent_hashes": [hash_a.hex(), hash_b.hex()],
        "concurrent_proposal_rejected": concurrent_proposal_rejected,
        "hashes_finalized": finalized,
        "concurrent_hashes_finalized": any(finalized),
        "commit_attempts": commit_attempts,
        "advance_height_rejected": advance_height_rejected,
        "prepare_valid_votes": [
            prepare_a.valid_votes,
            prepare_b.valid_votes,
        ],
        "events": engine_events,
        "fraud_event": {
            "kind": "équivocation_prepare",
            "voter_id": voter_id,
            "height": height,
            "event": fraud.event,
            "reason": fraud.reason,
            "targets": [hash_a.hex(), hash_b.hex()],
        },
    }
    return details, proposal_a, hash_a


async def _sybil_attack(
    simulator: NetworkSimulator, config: SimulatorConfig
) -> dict[str, Any]:
    run_id = _validate_run(simulator, config)
    demo = await ensure_demo_funds(simulator, run_id=run_id)
    before_archive = _archive_summary(simulator)
    before_ledgers = _ledger_summary(simulator)
    committee_before = simulator.committee
    tip = before_archive["height"]
    next_height = tip + 1

    fraud_events: list[dict[str, Any]] = []
    events: list[str] = list(demo.events)

    # 20 enveloppes invalides : signature de longueur fixe mais invalide,
    # tx_id cohérent, rejet avant toute application ledger.
    rejection_reasons: list[str] = []
    spam_rejected = 0
    for index in range(SPAM_COUNT):
        healthy = _healthy_nodes(simulator)
        node_id = healthy[0] if healthy else _node_ids(simulator)[0]
        tx = _invalid_spam_transaction(
            simulator,
            index=index,
            nonce=10_000 + index,
        )
        acceptance = await simulator.submit_transaction(
            tx,
            node_id=node_id,
            run_id=run_id,
            block_height=next_height,
        )
        if acceptance.status != "rejected":
            raise RuntimeError(
                f"transaction spam {index} acceptée à tort: {acceptance}"
            )
        spam_rejected += 1
        if acceptance.reason:
            rejection_reasons.append(acceptance.reason)
    if spam_rejected != SPAM_COUNT:
        raise RuntimeError("compteur de rejets spam incohérent")
    unique_reasons = sorted(set(rejection_reasons))

    # Double dépense au même nonce sur un fork réel du ledger, sans mutation
    # du ledger du run.
    healthy = _healthy_nodes(simulator)
    ledger_node = healthy[0] if healthy else _node_ids(simulator)[0]
    ledger = simulator.ledger_for(ledger_node)
    actual_before = ledger.snapshot()
    actual_state_root = ledger.state_root()
    fork = ledger.fork(clock=simulator.clock)
    last_nonce = dict(fork.snapshot().nonces).get("citizen-demo", 0)
    double_nonce = last_nonce + 1
    first_spend = _signed_attack_transaction(
        simulator,
        sender="citizen-demo",
        recipient="merchant-demo",
        tx_type="B2C",
        amount=_SPAM_AMOUNT,
        nonce=double_nonce,
        memo="double_depense:premiere",
    )
    second_spend = _signed_attack_transaction(
        simulator,
        sender="citizen-demo",
        recipient="merchant-demo",
        tx_type="B2C",
        amount=_SPAM_AMOUNT,
        nonce=double_nonce,
        memo="double_depense:seconde",
    )
    if first_spend.tx_id == second_spend.tx_id:
        raise RuntimeError("transactions de double dépense identiques")
    fork.apply(first_spend, block_height=next_height)
    snapshot_after_first = fork.snapshot()
    balances_after_first = (
        fork.balance("citizen-demo"),
        fork.balance("merchant-demo"),
    )
    double_spend_reason: str | None = None
    try:
        fork.apply(second_spend, block_height=next_height)
    except LedgerError as exc:
        double_spend_reason = str(exc)
    else:
        raise RuntimeError("double dépense au même nonce acceptée")
    if (
        fork.snapshot() != snapshot_after_first
        or (
            fork.balance("citizen-demo"),
            fork.balance("merchant-demo"),
        )
        != balances_after_first
    ):
        raise RuntimeError("double dépense refusée mais soldes mutés")
    if (
        ledger.snapshot() != actual_before
        or ledger.state_root() != actual_state_root
    ):
        raise RuntimeError("fork de double dépense a muté le ledger du run")
    fraud_events.append(
        {
            "kind": "double_dépense_nonce",
            "sender": "citizen-demo",
            "nonce": double_nonce,
            "first_tx_id": first_spend.tx_id,
            "second_tx_id": second_spend.tx_id,
            "reason": double_spend_reason,
        }
    )
    events.append("FRAUD_DETECTED")

    # Deux votes prepare signés du même votant vers deux cibles distinctes.
    equivocation, proposal_a, hash_a = _equivocation_attack(
        simulator,
        tip_block=before_archive["blocks"][-1],
        state_root=actual_state_root,
    )
    fraud_events.append(equivocation["fraud_event"])
    events.extend(equivocation["events"])

    # Assez de nœuds compromis pour passer strictement sous le quorum effectif
    # du comité (2 compromis / 2 sains / quorum 3 pour le défaut à 4 nœuds).
    compromised_chosen = _compromise_for_quorum(simulator)
    healthy_nodes = _healthy_nodes(simulator)
    compromised_nodes = _compromised_nodes(simulator)
    if len(healthy_nodes) >= committee_before.quorum:
        raise RuntimeError("le quorum reste atteignable après compromission")
    quorum_required = simulator.committee.quorum
    if len(healthy_nodes) != quorum_required - 1:
        raise RuntimeError(
            "scénario quorum attendu : "
            f"{quorum_required - 1} sains pour un quorum {quorum_required}"
        )
    if len(compromised_nodes) != len(_node_ids(simulator)) - quorum_required + 1:
        raise RuntimeError(
            "nombre de nœuds compromis incohérent avec le quorum effectif"
        )

    for node_id in healthy_nodes:
        simulator.consensus_for(node_id).propose(
            simulator.committee.proposer_id, proposal_a
        )
    for voter_id in healthy_nodes:
        vote = sign_vote(
            simulator.backend,
            simulator.validator_keypairs[voter_id],
            simulator.committee.height,
            "prepare",
            hash_a,
            voter_id,
        )
        results = simulator.broadcast_vote(vote, sender_node_id=voter_id)
        if set(results) != set(healthy_nodes):
            raise RuntimeError("diffusion prepare hors nœuds sains")
        if any(not result.accepted for result in results.values()):
            raise RuntimeError("vote prepare sain refusé")
    for voter_id in healthy_nodes:
        commit = sign_vote(
            simulator.backend,
            simulator.validator_keypairs[voter_id],
            simulator.committee.height,
            "commit",
            hash_a,
            voter_id,
        )
        results = simulator.broadcast_vote(commit, sender_node_id=voter_id)
        if any(result.counted for result in results.values()):
            raise RuntimeError("vote commit compté sans prepare quorum")
    quorum_states = {}
    for node_id in healthy_nodes:
        state = simulator.consensus_for(node_id).state(
            simulator.committee.height, "prepare", hash_a
        )
        if state.prepared or state.finalized:
            raise RuntimeError("finalité atteinte malgré quorum perdu")
        commit_state = simulator.consensus_for(node_id).state(
            simulator.committee.height, "commit", hash_a
        )
        if commit_state.finalized:
            raise RuntimeError("commit finalisé malgré quorum perdu")
        quorum_states[node_id] = {
            "prepare_valid_votes": state.valid_votes,
            "prepared": state.prepared,
            "finalized": state.finalized,
            "commit_valid_votes": commit_state.valid_votes,
            "commit_finalized": commit_state.finalized,
        }
    quorum_valid_votes = max(
        item["prepare_valid_votes"] for item in quorum_states.values()
    )
    if quorum_valid_votes != len(healthy_nodes):
        raise RuntimeError("compteur de votes sains incohérent")
    for node_id in compromised_nodes:
        state = simulator.consensus_for(node_id).state(
            simulator.committee.height, "prepare", hash_a
        )
        if state.valid_votes or state.prepared or state.finalized:
            raise RuntimeError("nœud compromis a participé au consensus")

    advance_attempts_rejected = {}
    for node_id in _node_ids(simulator):
        try:
            simulator.consensus_for(node_id).advance_height()
        except ValueError as exc:
            if "aucun bloc finalisé" not in str(exc):
                raise RuntimeError(
                    f"refus d'avance de hauteur inattendu sur {node_id}: {exc}"
                ) from exc
            advance_attempts_rejected[node_id] = str(exc)
        else:
            raise RuntimeError(f"hauteur avancée malgré quorum perdu sur {node_id}")

    quorum_error: str | None = None
    try:
        await finalize_proposal(
            simulator,
            (),
            height=simulator.committee.height,
            run_id=run_id,
        )
    except ValueError as exc:
        quorum_error = str(exc)
    else:
        raise RuntimeError("tentative de finalisation acceptée malgré quorum perdu")
    if "quorum impossible" not in quorum_error:
        raise RuntimeError(
            f"refus de quorum inattendu: {quorum_error!r}"
        )

    after_archive = _archive_summary(simulator)
    after_ledgers = _ledger_summary(simulator)
    _assert_unchanged_before_after(
        before_archive=before_archive,
        after_archive=after_archive,
        before_ledgers=before_ledgers,
        after_ledgers=after_ledgers,
    )
    committee_after = simulator.committee
    committee_rotated = committee_after != committee_before
    if committee_rotated:
        raise RuntimeError("comité tourné malgré hauteur non finalisée")

    result: dict[str, Any] = {
        "fraud_alerts": len(fraud_events),
        "fraud_events": fraud_events,
        "compromised_nodes": compromised_nodes,
        "newly_compromised_nodes": compromised_chosen,
        "healthy_nodes": healthy_nodes,
        "rejected_transactions": spam_rejected,
        "spam_attempts": SPAM_COUNT,
        "spam_rejected": spam_rejected,
        "spam_rejection_reasons": unique_reasons,
        "double_spend_rejected": True,
        "double_spend_attempts": 1,
        "double_spend_reason": double_spend_reason,
        "double_spend_balances_unchanged": True,
        "double_spend_balances_after_first": {
            "citizen-demo": balances_after_first[0],
            "merchant-demo": balances_after_first[1],
        },
        "equivocation_detected": equivocation["equivocation_detected"],
        "equivocation_event": equivocation["equivocation_event"],
        "equivocation_reason": equivocation["equivocation_reason"],
        "equivocators": equivocation["equivocators"],
        "concurrent_hashes": equivocation["concurrent_hashes"],
        "concurrent_proposal_rejected": equivocation[
            "concurrent_proposal_rejected"
        ],
        "hashes_finalized": equivocation["hashes_finalized"],
        "concurrent_hashes_finalized": equivocation[
            "concurrent_hashes_finalized"
        ],
        "commit_attempts": equivocation["commit_attempts"],
        "equivocation_advance_height_rejected": equivocation[
            "advance_height_rejected"
        ],
        "prepare_valid_votes": equivocation["prepare_valid_votes"],
        "quorum_required": quorum_required,
        "quorum_valid_votes": quorum_valid_votes,
        "quorum_lost": True,
        "quorum_error": quorum_error,
        "advance_attempts_rejected": advance_attempts_rejected,
        "quorum_states": quorum_states,
        "committee_height_before": committee_before.height,
        "committee_height_after": committee_after.height,
        "committee_rotated": committee_rotated,
        "committee_member_ids_before": list(committee_before.member_ids),
        "committee_member_ids_after": list(committee_after.member_ids),
        "events": events,
        "ledger_unchanged": before_ledgers == after_ledgers,
        **_archive_fields(before_archive, after_archive),
        **_crypto_fields(simulator),
    }
    return result


async def _byzantine_attack(
    simulator: NetworkSimulator, config: SimulatorConfig
) -> dict[str, Any]:
    _validate_run(simulator, config)
    corruption = await _corrupt_attack(simulator, config)
    sybil = await _sybil_attack(simulator, config)
    after_archive = _archive_summary(simulator)
    archive_hash_before = corruption["archive_hash_before"]
    archive_hash_after = after_archive["hash"]
    if archive_hash_before != archive_hash_after:
        raise RuntimeError("archive modifiée pendant l'attaque composite")
    if (
        corruption["archive_block_hashes_before"]
        != after_archive["block_hashes"]
    ):
        raise RuntimeError("hashes de blocs modifiés pendant l'attaque composite")
    if after_archive["heights"] != list(range(after_archive["block_count"])):
        raise RuntimeError("trous ou doublons dans l'archive composite")
    compromised_nodes = _compromised_nodes(simulator)
    healthy_nodes = _healthy_nodes(simulator)
    events = list(corruption["events"]) + list(sybil["events"])
    fraud_alerts = corruption["fraud_alerts"] + sybil["fraud_alerts"]
    if fraud_alerts < 2:
        raise RuntimeError("attaque composite avec moins de deux alertes")
    result: dict[str, Any] = {
        "fraud_alerts": fraud_alerts,
        "fraud_events": [
            *corruption["fraud_events"],
            *sybil["fraud_events"],
        ],
        "compromised_nodes": compromised_nodes,
        "healthy_nodes": healthy_nodes,
        "rejected_transactions": sybil["rejected_transactions"],
        "attacks": [_CANONICAL_CORRUPT, _CANONICAL_SYBIL],
        "corruption": corruption,
        "sybil": sybil,
        "events": events,
        "ledger_unchanged": (
            corruption["ledger_unchanged"] and sybil["ledger_unchanged"]
        ),
        "height_before": corruption["height_before"],
        "height_after": sybil["height_after"],
        "archive_block_count_before": corruption[
            "archive_block_count_before"
        ],
        "archive_block_count_after": sybil["archive_block_count_after"],
        "archive_hash_before": archive_hash_before,
        "archive_hash_after": archive_hash_after,
        "archive_blocks_hash_before": corruption[
            "archive_blocks_hash_before"
        ],
        "archive_blocks_hash_after": after_archive["blocks_hash"],
        "archive_index_hash_before": corruption["archive_index_hash_before"],
        "archive_index_hash_after": after_archive["index_hash"],
        "archive_block_hashes_before": corruption[
            "archive_block_hashes_before"
        ],
        "archive_block_hashes_after": list(after_archive["block_hashes"]),
        "archive_heights_before": corruption["archive_heights_before"],
        "archive_heights_after": list(after_archive["heights"]),
        "archive_intact": True,
        **_crypto_fields(simulator),
    }
    return result


class AttackCorruptNodeScenario:
    """Scénario public exact ``attack_corrupt_node``."""

    name = _CANONICAL_CORRUPT
    canonical_name = _CANONICAL_CORRUPT

    async def run(
        self,
        simulator: NetworkSimulator,
        config: SimulatorConfig,
    ) -> ScenarioResult:
        result = await _corrupt_attack(simulator, config)
        return ScenarioResult(
            scenario_id="",
            requested_name=_CANONICAL_CORRUPT,
            canonical_name=_CANONICAL_CORRUPT,
            status="completed",
            result=result,
        )


class AttackSybilFloodScenario:
    """Scénario public exact ``attack_sybil_flood``."""

    name = _CANONICAL_SYBIL
    canonical_name = _CANONICAL_SYBIL

    async def run(
        self,
        simulator: NetworkSimulator,
        config: SimulatorConfig,
    ) -> ScenarioResult:
        result = await _sybil_attack(simulator, config)
        return ScenarioResult(
            scenario_id="",
            requested_name=_CANONICAL_SYBIL,
            canonical_name=_CANONICAL_SYBIL,
            status="completed",
            result=result,
        )


class ByzantineAttackScenario:
    """Scénario public exact ``byzantine_attack``."""

    name = _CANONICAL_BYZANTINE
    canonical_name = _CANONICAL_BYZANTINE

    async def run(
        self,
        simulator: NetworkSimulator,
        config: SimulatorConfig,
    ) -> ScenarioResult:
        result = await _byzantine_attack(simulator, config)
        return ScenarioResult(
            scenario_id="",
            requested_name=_CANONICAL_BYZANTINE,
            canonical_name=_CANONICAL_BYZANTINE,
            status="completed",
            result=result,
        )


async def attack_corrupt_node(
    simulator: NetworkSimulator,
    config: SimulatorConfig,
) -> ScenarioResult:
    return await AttackCorruptNodeScenario().run(simulator, config)


async def attack_sybil_flood(
    simulator: NetworkSimulator,
    config: SimulatorConfig,
) -> ScenarioResult:
    return await AttackSybilFloodScenario().run(simulator, config)


async def byzantine_attack(
    simulator: NetworkSimulator,
    config: SimulatorConfig,
) -> ScenarioResult:
    return await ByzantineAttackScenario().run(simulator, config)


__all__ = [
    "AttackCorruptNodeScenario",
    "AttackSybilFloodScenario",
    "ByzantineAttackScenario",
    "SPAM_COUNT",
    "attack_corrupt_node",
    "attack_sybil_flood",
    "byzantine_attack",
]
