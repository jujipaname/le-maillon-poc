"""Tests des formats canoniques LightProof/MerkleProof et du client léger."""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, replace

import pytest

from le_maillon.crypto.hashing import blake3_digest
from le_maillon.crypto.merkle import (
    MerkleProof,
    MerkleStep,
    merkle_proof,
    merkle_root,
    verify_merkle_proof,
)
from le_maillon.crypto.reed_solomon import encode_proof
from le_maillon.domain.models import (
    Account,
    Block,
    BlockHeader,
    BlockProposal,
    Checkpoint,
    LedgerState,
    LightProof,
    LockTranche,
    ProofBundle,
    ProofFragment,
    ProofManifest,
    Transaction,
)
from le_maillon.domain.serialization import (
    encode_array,
    encode_bytes,
    encode_fixed_bytes,
    encode_str,
    encode_u32,
    encode_u8,
)
from le_maillon.network.light_client import (
    LightClient,
    LightVerificationResult,
)
from le_maillon.util.ids import (
    compute_block_hash,
    compute_state_root,
    compute_transactions_root,
    compute_tx_id,
    decode_account_leaf,
    decode_light_proof,
    decode_merkle_proof,
    encode_account_leaf,
    encode_light_proof,
    encode_merkle_proof,
    state_leaves,
)

STATE_ACCOUNT_DOMAIN = b"le-maillon:state-account:v1\x00"
PUBLIC_KEY = b"\x11" * 1952
SIGNATURE = b"\x22" * 3309


def _flip(data: bytes, index: int = 0) -> bytes:
    return data[:index] + bytes((data[index] ^ 0xFF,)) + data[index + 1 :]


def _step_bytes(step: MerkleStep) -> bytes:
    codes = {"left": 0, "right": 1, "promoted": 2}
    encoded = encode_u8(codes[step.position])
    if step.sibling is not None:
        encoded += encode_fixed_bytes(step.sibling, 32)
    return encoded


def _raw_merkle_proof(
    proof: MerkleProof,
    *,
    domain: str = "le-maillon:merkle-proof:v1",
    leaf: bytes | None = None,
    index: int | None = None,
    leaf_count: int | None = None,
    root: bytes | None = None,
    steps: tuple[bytes, ...] | None = None,
) -> bytes:
    return b"".join(
        [
            encode_str(domain),
            encode_bytes(proof.canonical_leaf if leaf is None else leaf),
            encode_u32(proof.index if index is None else index),
            encode_u32(proof.leaf_count if leaf_count is None else leaf_count),
            encode_fixed_bytes(proof.root if root is None else root, 32),
            encode_array(
                tuple(_step_bytes(step) for step in proof.steps)
                if steps is None
                else steps
            ),
        ]
    )


@pytest.mark.parametrize("count", [1, 2, 3, 4, 5, 8])
def test_merkle_proof_canonical_roundtrip_for_every_index(count):
    leaves = tuple(f"feuille-{index}".encode() for index in range(count))
    for index in range(count):
        proof = merkle_proof(leaves, index)
        encoded = encode_merkle_proof(proof)
        assert encoded == _raw_merkle_proof(proof)
        assert decode_merkle_proof(encoded) == proof


def test_merkle_proof_canonical_explicit_layout_and_promotion():
    leaves = (b"a", b"b", b"c", b"d", b"e")
    proof = merkle_proof(leaves, 4)
    assert [step.position for step in proof.steps] == [
        "promoted",
        "promoted",
        "left",
    ]
    expected_steps = (
        encode_u8(2),
        encode_u8(2),
        encode_u8(0) + encode_fixed_bytes(proof.steps[2].sibling, 32),
    )
    assert encode_merkle_proof(proof) == b"".join(
        [
            encode_str("le-maillon:merkle-proof:v1"),
            encode_bytes(leaves[4]),
            encode_u32(4),
            encode_u32(5),
            encode_fixed_bytes(proof.root, 32),
            encode_array(expected_steps),
        ]
    )


def test_decode_merkle_proof_rejects_structural_and_cryptographic_tampering():
    proof = merkle_proof((b"a", b"b", b"c"), 1)
    encoded = encode_merkle_proof(proof)

    with pytest.raises(ValueError):
        decode_merkle_proof(encoded + b"\x00")
    with pytest.raises(ValueError):
        decode_merkle_proof(encoded[:-1])
    with pytest.raises(ValueError):
        decode_merkle_proof(b"\x00" + encoded)
    with pytest.raises(ValueError):
        decode_merkle_proof(b"")
    with pytest.raises(ValueError):
        decode_merkle_proof(bytearray(encoded))
    with pytest.raises(ValueError):
        decode_merkle_proof(_raw_merkle_proof(proof, domain="le-maillon:merkle-proof:v2"))

    bad_direction = _raw_merkle_proof(
        proof,
        steps=(encode_u8(3) + b"\x00" * 32, *(_step_bytes(s) for s in proof.steps[1:])),
    )
    with pytest.raises(ValueError):
        decode_merkle_proof(bad_direction)
    with pytest.raises(ValueError):
        decode_merkle_proof(_raw_merkle_proof(proof, leaf=_flip(proof.canonical_leaf)))
    with pytest.raises(ValueError):
        decode_merkle_proof(_raw_merkle_proof(proof, root=_flip(proof.root)))
    with pytest.raises(ValueError):
        decode_merkle_proof(_raw_merkle_proof(proof, index=proof.index + 1))
    with pytest.raises(ValueError):
        decode_merkle_proof(_raw_merkle_proof(proof, leaf_count=2))


def test_encode_merkle_proof_rejects_invalid_steps():
    proof = merkle_proof((b"a", b"b"), 0)
    with pytest.raises(ValueError):
        encode_merkle_proof(
            replace(proof, steps=(MerkleStep("up", b"\x00" * 32),))
        )
    with pytest.raises(ValueError):
        encode_merkle_proof(
            replace(proof, steps=(MerkleStep("right", b"\x00" * 31),))
        )


def make_tx(
    *,
    tx_id: str = "tx-1",
    tx_type: str = "B2C",
    sender: str = "alice",
    recipient: str = "bob",
    amount: int = 100,
    memo: str = "paiement",
    created_at_ms: int = 1_000,
    lock_duration_ms: int = 0,
    nonce: int = 1,
    public_key: bytes = PUBLIC_KEY,
    signature: bytes = SIGNATURE,
    fee_amount: int = 0,
    net_amount: int = 100,
) -> Transaction:
    return Transaction(
        tx_id=tx_id,
        type=tx_type,
        sender=sender,
        recipient=recipient,
        amount=amount,
        memo=memo,
        created_at_ms=created_at_ms,
        lock_duration_ms=lock_duration_ms,
        nonce=nonce,
        public_key=public_key,
        signature=signature,
        fee_amount=fee_amount,
        net_amount=net_amount,
    )


def make_valid_tx(**overrides) -> Transaction:
    overrides.pop("tx_id", None)
    base = make_tx(**overrides)
    return replace(base, tx_id=compute_tx_id(base))


def make_account(
    account_id: str = "alice",
    role: str = "citizen",
    tranches: tuple[LockTranche, ...] | None = None,
) -> Account:
    if tranches is None:
        tranches = (LockTranche("tranche-1", 1_000, 10, 100, "tx-origin"),)
    return Account(account_id=account_id, role=role, tranches=tuple(tranches))


@dataclass(frozen=True)
class LightFixture:
    state: LedgerState
    transactions: tuple[Transaction, ...]
    target_tx: Transaction
    target_index: int
    header: BlockHeader
    light_proof: LightProof
    proof_bytes: bytes
    bundle: ProofBundle
    block: Block


def make_fixture(
    *,
    state_account_id: str = "alice",
    state_role: str = "citizen",
    tranches: tuple[LockTranche, ...] | None = None,
    target_tx_options: dict | None = None,
    target_index: int = 1,
    k: int = 3,
    m: int = 4,
    header_options: dict | None = None,
) -> LightFixture:
    account = make_account(state_account_id, state_role, tranches)
    state = LedgerState(accounts=(account,))
    leaves = state_leaves(state)
    state_root = compute_state_root(state)
    account_leaf = STATE_ACCOUNT_DOMAIN + account.canonical_payload()
    state_proof = merkle_proof(leaves, leaves.index(account_leaf))

    target = make_valid_tx(**(target_tx_options or {}))
    other = make_valid_tx(
        tx_type="mint",
        sender="treasury",
        recipient="alice",
        amount=500,
        memo="mint",
        created_at_ms=900,
        nonce=2,
        fee_amount=0,
        net_amount=500,
    )
    if target_index == 0:
        transactions = (target, other)
    elif target_index == 1:
        transactions = (other, target)
    else:
        raise ValueError("target_index doit valoir 0 ou 1")
    transactions_root = compute_transactions_root(transactions)
    header_values = {
        "version": 1,
        "height": 42,
        "timestamp": 1_700_000_000,
        "previous_hash": b"\x01" * 32,
        "state_root": state_root,
        "transactions_root": transactions_root,
    }
    if header_options:
        header_values.update(header_options)
    header = BlockHeader(**header_values)
    tx_proof = merkle_proof(
        tuple(tx.canonical_payload() for tx in transactions),
        target_index,
    )
    light_proof = LightProof(
        header=header,
        target_tx=target,
        tx_merkle_proof=tx_proof,
        state_merkle_proof=state_proof,
    )
    proof_bytes = encode_light_proof(light_proof)
    bundle = encode_proof(proof_bytes, k, m)
    proposal = BlockProposal(
        header=header,
        transactions=transactions,
        treasury_entries=(),
        proof_manifest=bundle.manifest,
    )
    block = Block(
        proposal=proposal,
        prepare_votes=(),
        commit_votes=(),
        checkpoint=None,
    )
    return LightFixture(
        state=state,
        transactions=transactions,
        target_tx=target,
        target_index=target_index,
        header=header,
        light_proof=light_proof,
        proof_bytes=proof_bytes,
        bundle=bundle,
        block=block,
    )


def rebuild_fixture(
    fixture: LightFixture,
    *,
    light_proof: LightProof | None = None,
    proposal_header: BlockHeader | None = None,
    transactions: tuple[Transaction, ...] | None = None,
    checkpoint: Checkpoint | None = None,
) -> LightFixture:
    if light_proof is None:
        proof_bytes = fixture.proof_bytes
        bundle = fixture.bundle
        current_proof = fixture.light_proof
    else:
        proof_bytes = encode_light_proof(light_proof)
        old_manifest = fixture.bundle.manifest
        bundle = encode_proof(proof_bytes, old_manifest.k, old_manifest.m)
        current_proof = light_proof
    header = (
        fixture.block.proposal.header
        if proposal_header is None
        else proposal_header
    )
    txs = fixture.transactions if transactions is None else transactions
    proposal = BlockProposal(
        header=header,
        transactions=txs,
        treasury_entries=(),
        proof_manifest=bundle.manifest,
    )
    block = Block(
        proposal=proposal,
        prepare_votes=(),
        commit_votes=(),
        checkpoint=checkpoint,
    )
    return LightFixture(
        state=fixture.state,
        transactions=txs,
        target_tx=current_proof.target_tx,
        target_index=fixture.target_index,
        header=header,
        light_proof=current_proof,
        proof_bytes=proof_bytes,
        bundle=bundle,
        block=block,
    )


def test_light_proof_canonical_roundtrip_and_explicit_layout():
    fixture = make_fixture()
    encoded = encode_light_proof(fixture.light_proof)
    target = fixture.target_tx
    assert len(fixture.header.canonical_payload()) == 105
    assert encoded == b"".join(
        [
            encode_str("le-maillon:light-proof:v1"),
            fixture.header.canonical_payload(),
            encode_str(target.tx_id),
            encode_fixed_bytes(target.signature, 3309),
            target.canonical_payload(),
            encode_merkle_proof(fixture.light_proof.tx_merkle_proof),
            encode_merkle_proof(fixture.light_proof.state_merkle_proof),
        ]
    )
    assert decode_light_proof(encoded) == fixture.light_proof


def test_decode_light_proof_rejects_trailing_truncation_and_bad_domain():
    encoded = encode_light_proof(make_fixture().light_proof)
    bad_payloads = [
        encoded + b"\x00",
        encoded[:-1],
        b"\x00" + encoded,
        encoded[:10],
        b"",
        bytearray(encoded),
        encode_str("le-maillon:light-proof:v2")
        + encoded[len(encode_str("le-maillon:light-proof:v1")) :],
    ]
    for bad in bad_payloads:
        with pytest.raises(ValueError):
            decode_light_proof(bad)


def test_decode_light_proof_rejects_tampered_merkle_proofs():
    fixture = make_fixture()
    tx_proof = fixture.light_proof.tx_merkle_proof
    state_proof = fixture.light_proof.state_merkle_proof
    bad_proofs = [
        replace(fixture.light_proof, tx_merkle_proof=replace(tx_proof, root=_flip(tx_proof.root))),
        replace(
            fixture.light_proof,
            tx_merkle_proof=replace(
                tx_proof, canonical_leaf=_flip(tx_proof.canonical_leaf)
            ),
        ),
        replace(
            fixture.light_proof,
            tx_merkle_proof=replace(
                tx_proof,
                steps=(replace(tx_proof.steps[0], position="left" if tx_proof.steps[0].position == "right" else "right"), *tx_proof.steps[1:]),
            ),
        ),
        replace(
            fixture.light_proof,
            state_merkle_proof=replace(state_proof, root=_flip(state_proof.root)),
        ),
    ]
    for bad_proof in bad_proofs:
        with pytest.raises(ValueError):
            decode_light_proof(encode_light_proof(bad_proof))


@pytest.mark.parametrize("role", ["citizen", "merchant", "association"])
def test_account_leaf_canonical_roundtrip_and_sorted_tranches(role):
    tranches = (
        LockTranche("t-2", 200, 5, 50, "origin-2"),
        LockTranche("t-1", 100, 1, 10, "origin-1"),
    )
    account = make_account("alice", role, tranches)
    leaf = encode_account_leaf(account)
    assert leaf == STATE_ACCOUNT_DOMAIN + account.canonical_payload()
    decoded = decode_account_leaf(leaf)
    expected = replace(
        account,
        tranches=tuple(
            sorted(
                tranches,
                key=lambda item: (
                    item.unlock_at_ms,
                    item.minted_at_ms,
                    item.tranche_id,
                ),
            )
        ),
    )
    assert decoded == expected
    assert encode_account_leaf(decoded) == leaf


def test_decode_account_leaf_rejects_domain_role_length_trailing_and_order():
    account = make_account(
        "alice",
        "citizen",
        (
            LockTranche("t-1", 100, 1, 10, "origin-1"),
            LockTranche("t-2", 200, 5, 50, "origin-2"),
        ),
    )
    leaf = encode_account_leaf(account)
    bad_leaves = [
        b"",
        b"le-maillon:state-usage:v1\x00" + leaf[len(STATE_ACCOUNT_DOMAIN) :],
        leaf + b"\x00",
        leaf[:-1],
        leaf[: len(STATE_ACCOUNT_DOMAIN)],
        bytearray(leaf),
        STATE_ACCOUNT_DOMAIN
        + encode_str("alice")
        + encode_str("unknown")
        + encode_array([]),
        STATE_ACCOUNT_DOMAIN
        + encode_bytes(b"\xff")
        + encode_str("citizen")
        + encode_array([]),
        STATE_ACCOUNT_DOMAIN
        + encode_str("alice")
        + encode_str("citizen")
        + encode_array(
            [
                account.tranches[1].canonical_payload(),
                account.tranches[0].canonical_payload(),
            ]
        ),
    ]
    for bad in bad_leaves:
        with pytest.raises(ValueError):
            decode_account_leaf(bad)


@pytest.mark.parametrize("target_index", [0, 1])
def test_verify_accepts_valid_proof_without_checkpoint(target_index):
    fixture = make_fixture(target_index=target_index)
    result = LightClient.verify(
        fixture.block, fixture.bundle.manifest, fixture.bundle.fragments
    )
    assert isinstance(result, LightVerificationResult)
    assert result.accepted is True
    assert result.block_hash == compute_block_hash(fixture.block.proposal)
    assert result.tx_id == fixture.target_tx.tx_id
    assert result.state_root == fixture.header.state_root
    assert result.event == "PAYMENT_ACCEPTED"
    assert result.reason is None


def test_verify_accepts_valid_proof_with_matching_checkpoint():
    fixture = make_fixture()
    checkpoint = Checkpoint(
        height=fixture.header.height,
        block_hash=compute_block_hash(fixture.block.proposal),
        state_root=fixture.header.state_root,
        votes=(),
    )
    block = replace(fixture.block, checkpoint=checkpoint)
    result = LightClient.verify(
        block, fixture.bundle.manifest, fixture.bundle.fragments
    )
    assert result.accepted is True
    assert result.event == "PAYMENT_ACCEPTED"
    assert result.block_hash == checkpoint.block_hash
    assert result.tx_id == fixture.target_tx.tx_id
    assert result.state_root == checkpoint.state_root


def test_light_client_is_stateless_and_result_is_frozen():
    client = LightClient()
    assert client.__dict__ == {}
    fixture = make_fixture()
    result = client.verify(
        fixture.block, fixture.bundle.manifest, fixture.bundle.fragments
    )
    assert client.__dict__ == {}
    assert result.accepted is True
    with pytest.raises(dataclasses.FrozenInstanceError):
        result.accepted = False
    bad_fragments = (
        replace(
            fixture.bundle.fragments[0],
            payload=_flip(fixture.bundle.fragments[0].payload),
        ),
        *fixture.bundle.fragments[1:],
    )
    failure = client.verify(
        fixture.block, fixture.bundle.manifest, bad_fragments
    )
    assert failure.accepted is False
    assert client.__dict__ == {}
    assert not hasattr(client, "chain")
    assert not hasattr(client, "archive")
    assert not hasattr(client, "storage")
    assert not hasattr(client, "connection")


def test_verify_rejects_altered_fragment_without_accepting_payment():
    fixture = make_fixture()
    bad_fragments = (
        replace(
            fixture.bundle.fragments[0],
            payload=_flip(fixture.bundle.fragments[0].payload),
        ),
        *fixture.bundle.fragments[1:],
    )
    result = LightClient.verify(
        fixture.block, fixture.bundle.manifest, bad_fragments
    )
    assert result.accepted is False
    assert result.event == "FRAUD_DETECTED"
    assert result.reason
    assert result.block_hash is None
    assert result.tx_id is None
    assert result.state_root is None


def test_verify_rejects_two_invalid_fragments_or_insufficient_remaining():
    fixture = make_fixture()
    invalid_fragments = (
        replace(
            fixture.bundle.fragments[0],
            payload=_flip(fixture.bundle.fragments[0].payload),
        ),
        replace(
            fixture.bundle.fragments[1],
            payload=_flip(fixture.bundle.fragments[1].payload),
        ),
        fixture.bundle.fragments[2],
        fixture.bundle.fragments[3],
    )
    fraud = LightClient.verify(
        fixture.block, fixture.bundle.manifest, invalid_fragments
    )
    assert fraud.accepted is False
    assert fraud.event == "FRAUD_DETECTED"
    assert fraud.reason
    insufficient = LightClient.verify(
        fixture.block, fixture.bundle.manifest, fixture.bundle.fragments[:2]
    )
    assert insufficient.accepted is False
    assert insufficient.event is None
    assert insufficient.reason == "INSUFFICIENT_FRAGMENTS"
    assert insufficient.block_hash is None
    assert insufficient.tx_id is None
    assert insufficient.state_root is None


def test_verify_rejects_manifest_mismatch_and_invalid_manifest_root():
    fixture = make_fixture()
    other_manifest = replace(
        fixture.bundle.manifest,
        original_length=fixture.bundle.manifest.original_length + 1,
    )
    mismatch = LightClient.verify(
        fixture.block, other_manifest, fixture.bundle.fragments
    )
    assert mismatch.accepted is False
    assert mismatch.event == "FRAUD_DETECTED"
    assert mismatch.reason

    bad_manifest = replace(
        fixture.bundle.manifest,
        merkle_root=_flip(fixture.bundle.manifest.merkle_root),
    )
    bad_block = replace(
        fixture.block,
        proposal=replace(fixture.block.proposal, proof_manifest=bad_manifest),
    )
    bad_root = LightClient.verify(
        bad_block, bad_manifest, fixture.bundle.fragments
    )
    assert bad_root.accepted is False
    assert bad_root.event == "FRAUD_DETECTED"
    assert bad_root.reason


def test_verify_rejects_altered_transactions_root_and_tx_id():
    fixture = make_fixture()
    bad_header = replace(
        fixture.header,
        transactions_root=_flip(fixture.header.transactions_root),
    )
    bad_root_block = replace(
        fixture.block,
        proposal=replace(fixture.block.proposal, header=bad_header),
    )
    root_result = LightClient.verify(
        bad_root_block, fixture.bundle.manifest, fixture.bundle.fragments
    )
    assert root_result.accepted is False
    assert root_result.event == "FRAUD_DETECTED"
    assert root_result.reason

    transactions = list(fixture.transactions)
    transactions[0] = replace(transactions[0], tx_id="tx-id-incoherent")
    bad_tx_block = replace(
        fixture.block,
        proposal=replace(
            fixture.block.proposal, transactions=tuple(transactions)
        ),
    )
    tx_result = LightClient.verify(
        bad_tx_block, fixture.bundle.manifest, fixture.bundle.fragments
    )
    assert tx_result.accepted is False
    assert tx_result.event == "FRAUD_DETECTED"
    assert tx_result.reason


@pytest.mark.parametrize("field", ["height", "block_hash", "state_root"])
def test_verify_rejects_incoherent_checkpoint(field):
    fixture = make_fixture()
    checkpoint = Checkpoint(
        height=fixture.header.height,
        block_hash=compute_block_hash(fixture.block.proposal),
        state_root=fixture.header.state_root,
        votes=(),
    )
    if field == "height":
        checkpoint = replace(checkpoint, height=checkpoint.height + 1)
    elif field == "block_hash":
        checkpoint = replace(
            checkpoint, block_hash=_flip(checkpoint.block_hash)
        )
    else:
        checkpoint = replace(
            checkpoint, state_root=_flip(checkpoint.state_root)
        )
    block = replace(fixture.block, checkpoint=checkpoint)
    result = LightClient.verify(
        block, fixture.bundle.manifest, fixture.bundle.fragments
    )
    assert result.accepted is False
    assert result.event == "FRAUD_DETECTED"
    assert result.reason


def test_verify_rejects_header_mismatch_between_proof_and_block():
    fixture = make_fixture()
    tampered_header = replace(
        fixture.header, height=fixture.header.height + 1
    )
    light_proof = replace(fixture.light_proof, header=tampered_header)
    rebuilt = rebuild_fixture(fixture, light_proof=light_proof)
    result = LightClient.verify(
        rebuilt.block, rebuilt.bundle.manifest, rebuilt.bundle.fragments
    )
    assert result.accepted is False
    assert result.event == "FRAUD_DETECTED"
    assert result.reason


def test_verify_rejects_target_transaction_absent_from_block():
    fixture = make_fixture(target_index=1)
    remaining = (fixture.transactions[0],)
    new_header = replace(
        fixture.header,
        transactions_root=compute_transactions_root(remaining),
    )
    light_proof = replace(fixture.light_proof, header=new_header)
    rebuilt = rebuild_fixture(
        fixture,
        light_proof=light_proof,
        proposal_header=new_header,
        transactions=remaining,
    )
    result = LightClient.verify(
        rebuilt.block, rebuilt.bundle.manifest, rebuilt.bundle.fragments
    )
    assert result.accepted is False
    assert result.event == "FRAUD_DETECTED"
    assert result.reason


def test_verify_rejects_state_account_not_matching_sender():
    fixture = make_fixture(state_account_id="bob")
    result = LightClient.verify(
        fixture.block, fixture.bundle.manifest, fixture.bundle.fragments
    )
    assert result.accepted is False
    assert result.event == "FRAUD_DETECTED"
    assert result.reason


def test_verify_rejects_state_root_mismatch_between_header_and_proof():
    fixture = make_fixture()
    new_header = replace(
        fixture.header, state_root=_flip(fixture.header.state_root)
    )
    light_proof = replace(fixture.light_proof, header=new_header)
    rebuilt = rebuild_fixture(
        fixture, light_proof=light_proof, proposal_header=new_header
    )
    result = LightClient.verify(
        rebuilt.block, rebuilt.bundle.manifest, rebuilt.bundle.fragments
    )
    assert result.accepted is False
    assert result.event == "FRAUD_DETECTED"
    assert result.reason


def test_verify_rejects_state_proof_with_wrong_domain_or_invalid_account():
    fixture = make_fixture()
    bad_leaves = (
        b"le-maillon:state-usage:v1\x00donnees",
        STATE_ACCOUNT_DOMAIN
        + encode_str("alice")
        + encode_str("inconnu")
        + encode_array([]),
    )
    for leaf in bad_leaves:
        state_proof = merkle_proof((leaf,), 0)
        new_header = replace(
            fixture.header, state_root=merkle_root((leaf,))
        )
        light_proof = replace(
            fixture.light_proof,
            header=new_header,
            state_merkle_proof=state_proof,
        )
        rebuilt = rebuild_fixture(
            fixture, light_proof=light_proof, proposal_header=new_header
        )
        result = LightClient.verify(
            rebuilt.block, rebuilt.bundle.manifest, rebuilt.bundle.fragments
        )
        assert result.accepted is False
        assert result.event == "FRAUD_DETECTED"
        assert result.reason


@pytest.mark.parametrize("field", ["tx", "state"])
def test_verify_rejects_tampered_merkle_proof(field):
    fixture = make_fixture()
    if field == "tx":
        bad_proof = replace(
            fixture.light_proof.tx_merkle_proof,
            root=_flip(fixture.light_proof.tx_merkle_proof.root),
        )
        light_proof = replace(
            fixture.light_proof, tx_merkle_proof=bad_proof
        )
    else:
        bad_proof = replace(
            fixture.light_proof.state_merkle_proof,
            root=_flip(fixture.light_proof.state_merkle_proof.root),
        )
        light_proof = replace(
            fixture.light_proof, state_merkle_proof=bad_proof
        )
    rebuilt = rebuild_fixture(fixture, light_proof=light_proof)
    result = LightClient.verify(
        rebuilt.block, rebuilt.bundle.manifest, rebuilt.bundle.fragments
    )
    assert result.accepted is False
    assert result.event == "FRAUD_DETECTED"
    assert result.reason


def test_verify_rejects_valid_tx_proof_for_another_transactions_root():
    fixture = make_fixture(target_index=1)
    leaves = tuple(tx.canonical_payload() for tx in fixture.transactions)
    tampered_leaves = (leaves[0] + b"\x00", leaves[1])
    bad_tx_proof = merkle_proof(tampered_leaves, fixture.target_index)
    assert verify_merkle_proof(bad_tx_proof)
    assert bad_tx_proof.root != fixture.header.transactions_root
    light_proof = replace(
        fixture.light_proof, tx_merkle_proof=bad_tx_proof
    )
    rebuilt = rebuild_fixture(fixture, light_proof=light_proof)
    result = LightClient.verify(
        rebuilt.block, rebuilt.bundle.manifest, rebuilt.bundle.fragments
    )
    assert result.accepted is False
    assert result.event == "FRAUD_DETECTED"
    assert result.reason


def test_block_hash_recomputed_without_circle_from_manifest_and_fragments():
    fixture = make_fixture()
    manifest = fixture.bundle.manifest
    expected_payload = b"".join(
        [
            encode_str("le-maillon:block-proposal:v1"),
            fixture.header.canonical_payload(),
            encode_array(
                [tx.canonical_payload() for tx in fixture.transactions]
            ),
            encode_array([]),
            encode_u8(1),
            encode_str("le-maillon:proof-manifest:v1"),
            encode_fixed_bytes(manifest.original_proof_hash, 32),
            encode_u32(manifest.original_length),
            encode_u32(manifest.k),
            encode_u32(manifest.m),
            encode_u32(manifest.chunk_size),
            encode_array(
                [
                    encode_fixed_bytes(fragment_hash, 32)
                    for fragment_hash in manifest.fragment_hashes
                ]
            ),
            encode_fixed_bytes(manifest.merkle_root, 32),
        ]
    )
    base_hash = compute_block_hash(fixture.block.proposal)
    assert base_hash == blake3_digest(expected_payload)

    changed_fragments = tuple(
        replace(fragment, payload=_flip(fragment.payload))
        for fragment in fixture.bundle.fragments
    )
    assert changed_fragments != fixture.bundle.fragments
    assert compute_block_hash(fixture.block.proposal) == base_hash
    rejected = LightClient.verify(
        fixture.block, manifest, changed_fragments
    )
    assert rejected.accepted is False

    changed_manifest = replace(
        manifest, original_length=manifest.original_length + 1
    )
    changed_block = replace(
        fixture.block,
        proposal=replace(
            fixture.block.proposal, proof_manifest=changed_manifest
        ),
    )
    assert compute_block_hash(changed_block.proposal) != base_hash
    assert compute_block_hash(fixture.block.proposal) == base_hash