"""Tests BLAKE3, Merkle, identifiants canoniques et racine d'état réelle."""

from __future__ import annotations

import dataclasses

import blake3
import pytest

from le_maillon.crypto.hashing import (
    blake3_digest,
    empty_merkle_root,
    hash_leaf,
    hash_node,
)
from le_maillon.crypto.merkle import (
    MerkleProof,
    MerkleStep,
    merkle_proof,
    merkle_root,
    verify_merkle_proof,
)
from le_maillon.domain.models import (
    Account,
    Block,
    BlockHeader,
    BlockProposal,
    Checkpoint,
    LedgerState,
    LockTranche,
    MonthlyUsage,
    ProofManifest,
    Transaction,
    TreasuryEntry,
    Vote,
)
from le_maillon.domain.serialization import (
    encode_array,
    encode_fixed_bytes,
    encode_i64,
    encode_str,
    encode_u32,
    encode_u64,
    encode_u8,
)
from le_maillon.util.ids import (
    compute_block_hash,
    compute_checkpoint_target_hash,
    compute_state_root,
    compute_transactions_root,
    compute_tx_id,
    state_leaves,
)

EMPTY_VECTOR = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
ABC_VECTOR = "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
EMPTY_ROOT_VECTOR = (
    "d12304c9b0f107f25a2f5bb8dc6c0b602e93532d066628398ee2078ac22e4ac0"
)


def make_tx(**overrides) -> Transaction:
    values = {
        "tx_id": "tx-1",
        "type": "mint",
        "sender": "treasury",
        "recipient": "alice",
        "amount": 1_000,
        "memo": "",
        "created_at_ms": 0,
        "lock_duration_ms": 0,
        "nonce": 1,
        "public_key": b"\x11" * 1952,
        "signature": b"\x22" * 3309,
        "fee_amount": 0,
        "net_amount": 0,
    }
    values.update(overrides)
    return Transaction(**values)


def make_header(**overrides) -> BlockHeader:
    values = {
        "version": 1,
        "height": 42,
        "timestamp": 1_700_000_000,
        "previous_hash": b"\x01" * 32,
        "state_root": b"\x02" * 32,
        "transactions_root": b"\x03" * 32,
    }
    values.update(overrides)
    return BlockHeader(**values)


def make_entry(**overrides) -> TreasuryEntry:
    values = {
        "entry_id": "e-1",
        "block_height": 1,
        "month_index": 0,
        "kind": "exit_fee",
        "amount": 10,
        "related_tx_id": "tx-1",
        "created_at_ms": 100,
    }
    values.update(overrides)
    return TreasuryEntry(**values)


def make_manifest(**overrides) -> ProofManifest:
    values = {
        "original_proof_hash": b"\x10" * 32,
        "original_length": 1_000,
        "k": 3,
        "m": 4,
        "chunk_size": 334,
        "fragment_hashes": tuple(
            bytes((0x20 + index,)) * 32 for index in range(4)
        ),
        "merkle_root": b"\x30" * 32,
    }
    values.update(overrides)
    return ProofManifest(**values)


def make_proposal(**overrides) -> BlockProposal:
    values = {
        "header": make_header(),
        "transactions": (
            make_tx(tx_id="tx-b", amount=200, nonce=2, memo="deuxieme"),
            make_tx(
                tx_id="tx-a",
                type="B2C",
                sender="alice",
                recipient="bob",
                amount=100,
                nonce=1,
            ),
        ),
        "treasury_entries": (
            make_entry(
                entry_id="e-2",
                block_height=1,
                month_index=1,
                kind="exit_fee",
                amount=20,
            ),
            make_entry(
                entry_id="e-1",
                block_height=1,
                month_index=0,
                kind="exit_fee",
                amount=10,
            ),
            make_entry(
                entry_id="e-0",
                block_height=1,
                month_index=0,
                kind="b2b_bonus",
                amount=5,
            ),
        ),
        "proof_manifest": None,
    }
    values.update(overrides)
    return BlockProposal(**values)


def make_state() -> LedgerState:
    account_b = Account(
        "bob",
        "merchant",
        (LockTranche("t-b", 200, 2, 10, "origin-b"),),
    )
    account_a = Account(
        "alice",
        "citizen",
        (LockTranche("t-a", 100, 1, 20, "origin-a"),),
    )
    entry_z = TreasuryEntry("e-z", 1, 1, "exit_fee", 40, "tx-z", 400)
    entry_b = TreasuryEntry("e-b", 1, 0, "exit_fee", 30, "tx-b", 300)
    entry_a = TreasuryEntry("e-a", 1, 0, "b2b_bonus", 20, "tx-a", 200)
    usage_b1 = MonthlyUsage("bob", 1, 9, 2, 3, 4)
    usage_b0 = MonthlyUsage("bob", 0, 8, 0, 1, 0)
    usage_a0 = MonthlyUsage("alice", 0, 5, 1, 2, 0)
    return LedgerState(
        accounts=(account_b, account_a),
        treasury_entries=(entry_z, entry_b, entry_a),
        monthly_usage=(usage_b1, usage_b0, usage_a0),
        nonces=(("bob", 5), ("alice", 2)),
        minted_total=1_000,
        burned_total=400,
    )


# --- Hachage BLAKE3 ---------------------------------------------------------


def test_blake3_official_vectors_and_digest_length():
    assert blake3_digest(b"") == bytes.fromhex(EMPTY_VECTOR)
    assert blake3_digest(b"abc") == bytes.fromhex(ABC_VECTOR)
    assert len(blake3_digest(b"")) == 32
    assert len(blake3_digest(b"abc")) == 32
    assert blake3_digest(b"") != blake3_digest(b"abc")


@pytest.mark.parametrize(
    "bad",
    [bytearray(b"abc"), memoryview(b"abc"), "abc", 123, None, True],
)
def test_blake3_digest_requires_exact_bytes(bad):
    with pytest.raises((TypeError, ValueError)):
        blake3_digest(bad)


def test_hash_leaf_uses_zero_separator():
    payload = b"canonical-leaf"
    expected = blake3.blake3(b"\x00" + payload).digest()
    assert hash_leaf(payload) == expected
    assert hash_leaf(payload) != blake3.blake3(payload).digest()
    assert len(hash_leaf(b"")) == 32
    assert hash_leaf(b"") == blake3.blake3(b"\x00").digest()


@pytest.mark.parametrize("bad", [bytearray(b"x"), "x", 1, None])
def test_hash_leaf_requires_exact_bytes(bad):
    with pytest.raises((TypeError, ValueError)):
        hash_leaf(bad)


def test_hash_node_uses_one_separator_and_requires_32_byte_children():
    left = b"\x01" * 32
    right = b"\x02" * 32
    expected = blake3.blake3(b"\x01" + left + right).digest()
    assert hash_node(left, right) == expected
    assert hash_node(left, right) != blake3.blake3(left + right).digest()
    assert len(hash_node(left, right)) == 32
    assert hash_node(left, right) != hash_node(right, left)


@pytest.mark.parametrize(
    ("left", "right"),
    [
        (b"\x00" * 31, b"\x00" * 32),
        (b"\x00" * 32, b"\x00" * 31),
        (b"\x00" * 33, b"\x00" * 32),
        (b"", b"\x00" * 32),
        (bytearray(32), b"\x00" * 32),
        (b"\x00" * 32, bytearray(32)),
        ("x" * 32, b"\x00" * 32),
    ],
)
def test_hash_node_rejects_bad_child_types_or_lengths(left, right):
    with pytest.raises((TypeError, ValueError)):
        hash_node(left, right)


def test_empty_merkle_root_official_vector_and_domain():
    assert empty_merkle_root() == bytes.fromhex(EMPTY_ROOT_VECTOR)
    assert empty_merkle_root() == blake3.blake3(b"le-maillon:empty:v1").digest()
    assert merkle_root(()) == empty_merkle_root()
    assert merkle_root([]) == empty_merkle_root()


# --- Arbres et preuves de Merkle -------------------------------------------


def test_merkle_root_single_leaf_is_hash_leaf():
    assert merkle_root((b"seule",)) == hash_leaf(b"seule")


def test_merkle_root_two_and_four_leaves_pair_left_right():
    leaves = (b"a", b"b", b"c", b"d")
    h = [hash_leaf(leaf) for leaf in leaves]
    assert merkle_root(leaves[:2]) == hash_node(h[0], h[1])
    level_one = [hash_node(h[0], h[1]), hash_node(h[2], h[3])]
    assert merkle_root(leaves) == hash_node(level_one[0], level_one[1])


def test_merkle_root_three_leaves_promotes_last_without_duplication():
    leaves = (b"a", b"b", b"c")
    h = [hash_leaf(leaf) for leaf in leaves]
    expected = hash_node(hash_node(h[0], h[1]), h[2])
    duplicated = hash_node(
        hash_node(h[0], h[1]), hash_node(h[2], h[2])
    )
    assert merkle_root(leaves) == expected
    assert merkle_root(leaves) != duplicated
    assert merkle_root(leaves) != merkle_root(leaves + (b"c",))


def test_merkle_root_five_leaves_promotes_twice_then_pairs():
    leaves = tuple(f"feuille-{index}".encode() for index in range(5))
    h = [hash_leaf(leaf) for leaf in leaves]
    level_one = [hash_node(h[0], h[1]), hash_node(h[2], h[3]), h[4]]
    level_two = [hash_node(level_one[0], level_one[1]), level_one[2]]
    expected = hash_node(level_two[0], level_two[1])
    assert merkle_root(leaves) == expected
    duplicated = hash_node(
        level_two[0],
        hash_node(level_two[1], level_two[1]),
    )
    assert merkle_root(leaves) != duplicated


def test_merkle_root_eight_leaves_is_balanced():
    leaves = tuple(f"l{index}".encode() for index in range(8))
    level_one = [
        hash_node(hash_leaf(leaves[index]), hash_leaf(leaves[index + 1]))
        for index in range(0, 8, 2)
    ]
    level_two = [
        hash_node(level_one[index], level_one[index + 1])
        for index in range(0, 4, 2)
    ]
    expected = hash_node(level_two[0], level_two[1])
    assert merkle_root(leaves) == expected


def test_merkle_root_depends_on_leaf_order():
    assert merkle_root((b"a", b"b")) != merkle_root((b"b", b"a"))
    assert merkle_root((b"a", b"b", b"c")) != merkle_root(
        (b"c", b"b", b"a")
    )
    assert merkle_root((b"a", b"b", b"c", b"d")) != merkle_root(
        (b"d", b"c", b"b", b"a")
    )


@pytest.mark.parametrize("count", [1, 2, 3, 4, 5, 8])
def test_merkle_proof_roundtrip_for_every_index(count):
    leaves = tuple(f"feuille-{index}".encode() for index in range(count))
    root = merkle_root(leaves)
    for index in range(count):
        proof = merkle_proof(leaves, index)
        assert isinstance(proof, MerkleProof)
        assert proof.canonical_leaf == leaves[index]
        assert proof.index == index
        assert proof.leaf_count == count
        assert proof.root == root
        assert len(proof.root) == 32
        assert isinstance(proof.steps, tuple)
        assert all(isinstance(step, MerkleStep) for step in proof.steps)
        assert verify_merkle_proof(proof) is True


def test_merkle_proof_single_leaf_has_no_steps():
    leaves = (b"unique",)
    proof = merkle_proof(leaves, 0)
    assert proof.steps == ()
    assert proof.root == hash_leaf(b"unique")
    assert verify_merkle_proof(proof) is True


@pytest.mark.parametrize("index", [0, 1, 2, 3, 4])
def test_merkle_proof_five_leaves_exact_steps(index):
    leaves = tuple(f"f{position}".encode() for position in range(5))
    proof = merkle_proof(leaves, index)
    assert len(proof.steps) == 3
    if index == 4:
        # La dernière feuille est promue aux deux premiers niveaux, puis
        # devient le fils droit au niveau racine (sibling à gauche).
        sibling = hash_node(hash_leaf(leaves[0]), hash_leaf(leaves[1]))
        sibling = hash_node(
            sibling, hash_node(hash_leaf(leaves[2]), hash_leaf(leaves[3]))
        )
        assert proof.steps[0] == MerkleStep("promoted", None)
        assert proof.steps[1] == MerkleStep("promoted", None)
        assert proof.steps[2] == MerkleStep("left", sibling)
    for step in proof.steps:
        if step.position == "promoted":
            assert step.sibling is None
        else:
            assert len(step.sibling) == 32
    assert verify_merkle_proof(proof) is True


def test_merkle_proof_frozen_dataclasses():
    proof = merkle_proof((b"a", b"b"), 0)
    with pytest.raises(dataclasses.FrozenInstanceError):
        proof.index = 1  # type: ignore[misc]
    with pytest.raises(dataclasses.FrozenInstanceError):
        proof.steps[0].position = "left"  # type: ignore[misc]


def test_merkle_proof_index_out_of_range_raises_index_error():
    leaves = (b"a", b"b", b"c")
    for index in (-1, 3, 4, 100):
        with pytest.raises(IndexError):
            merkle_proof(leaves, index)
    with pytest.raises(IndexError):
        merkle_proof((), 0)
    with pytest.raises(IndexError):
        merkle_proof([], 0)


def test_verify_rejects_tampered_leaf():
    leaves = tuple(f"f{position}".encode() for position in range(5))
    proof = merkle_proof(leaves, 2)
    tampered = dataclasses.replace(proof, canonical_leaf=b"autre")
    assert verify_merkle_proof(tampered) is False
    other_real_leaf = dataclasses.replace(
        proof, canonical_leaf=leaves[1]
    )
    assert verify_merkle_proof(other_real_leaf) is False


def test_verify_rejects_tampered_sibling():
    leaves = tuple(f"f{position}".encode() for position in range(5))
    proof = merkle_proof(leaves, 2)
    first = proof.steps[0]
    assert first.position == "right"
    bad_sibling = bytes((first.sibling[0] ^ 0xFF,)) + first.sibling[1:]
    tampered = dataclasses.replace(
        proof,
        steps=(
            dataclasses.replace(first, sibling=bad_sibling),
            *proof.steps[1:],
        ),
    )
    assert verify_merkle_proof(tampered) is False


def test_verify_rejects_tampered_root():
    proof = merkle_proof((b"a", b"b", b"c"), 1)
    bad_root = bytes((proof.root[0] ^ 0xFF,)) + proof.root[1:]
    assert verify_merkle_proof(dataclasses.replace(proof, root=bad_root)) is False
    assert (
        verify_merkle_proof(dataclasses.replace(proof, root=proof.root[:-1]))
        is False
    )
    assert (
        verify_merkle_proof(
            dataclasses.replace(proof, root=proof.root + b"\x00")
        )
        is False
    )


def test_verify_rejects_tampered_direction():
    leaves = (b"a", b"b", b"c", b"d")
    proof = merkle_proof(leaves, 0)
    assert proof.steps[0].position == "right"
    swapped = dataclasses.replace(proof.steps[0], position="left")
    tampered = dataclasses.replace(proof, steps=(swapped, *proof.steps[1:]))
    assert verify_merkle_proof(tampered) is False

    proof_right = merkle_proof(leaves, 1)
    assert proof_right.steps[0].position == "left"
    swapped_right = dataclasses.replace(
        proof_right.steps[0], position="right"
    )
    tampered_right = dataclasses.replace(
        proof_right, steps=(swapped_right, *proof_right.steps[1:])
    )
    assert verify_merkle_proof(tampered_right) is False


def test_verify_rejects_tampered_promotion():
    leaves = tuple(f"f{position}".encode() for position in range(5))
    proof_four = merkle_proof(leaves, 4)
    assert proof_four.steps[0].position == "promoted"
    fake_pair = dataclasses.replace(
        proof_four.steps[0], position="left", sibling=b"\x00" * 32
    )
    assert (
        verify_merkle_proof(
            dataclasses.replace(
                proof_four, steps=(fake_pair, *proof_four.steps[1:])
            )
        )
        is False
    )

    proof_zero = merkle_proof(leaves, 0)
    assert proof_zero.steps[0].position == "right"
    fake_promotion = MerkleStep("promoted", None)
    assert (
        verify_merkle_proof(
            dataclasses.replace(
                proof_zero, steps=(fake_promotion, *proof_zero.steps[1:])
            )
        )
        is False
    )
    promoted_with_sibling = dataclasses.replace(
        proof_four.steps[0], sibling=b"\x00" * 32
    )
    assert (
        verify_merkle_proof(
            dataclasses.replace(
                proof_four,
                steps=(promoted_with_sibling, *proof_four.steps[1:]),
            )
        )
        is False
    )


def test_verify_rejects_tampered_index_count_and_steps_structure():
    leaves = tuple(f"f{position}".encode() for position in range(5))
    proof = merkle_proof(leaves, 1)
    assert verify_merkle_proof(dataclasses.replace(proof, index=0)) is False
    assert verify_merkle_proof(dataclasses.replace(proof, index=-1)) is False
    assert verify_merkle_proof(dataclasses.replace(proof, index=5)) is False
    assert verify_merkle_proof(dataclasses.replace(proof, index=True)) is False
    assert verify_merkle_proof(dataclasses.replace(proof, leaf_count=4)) is False
    assert verify_merkle_proof(dataclasses.replace(proof, leaf_count=0)) is False
    assert verify_merkle_proof(dataclasses.replace(proof, leaf_count=True)) is False
    assert verify_merkle_proof(dataclasses.replace(proof, steps=())) is False
    extra = MerkleStep("right", b"\x00" * 32)
    assert (
        verify_merkle_proof(
            dataclasses.replace(proof, steps=proof.steps + (extra,))
        )
        is False
    )
    assert (
        verify_merkle_proof(
            dataclasses.replace(proof, steps=proof.steps[:-1])
        )
        is False
    )


def test_verify_returns_false_for_hostile_structures_without_raising():
    proof = merkle_proof((b"a", b"b", b"c"), 0)
    assert verify_merkle_proof(None) is False  # type: ignore[arg-type]
    assert verify_merkle_proof(object()) is False  # type: ignore[arg-type]
    assert (
        verify_merkle_proof(
            dataclasses.replace(proof, canonical_leaf=bytearray(b"a"))  # type: ignore[arg-type]
        )
        is False
    )
    assert (
        verify_merkle_proof(
            dataclasses.replace(proof, root=bytearray(proof.root))  # type: ignore[arg-type]
        )
        is False
    )
    assert (
        verify_merkle_proof(
            dataclasses.replace(proof, steps=list(proof.steps))  # type: ignore[arg-type]
        )
        is False
    )
    assert (
        verify_merkle_proof(
            dataclasses.replace(proof, steps=(object(),) + proof.steps[1:])  # type: ignore[arg-type]
        )
        is False
    )
    bad_sibling = dataclasses.replace(
        proof.steps[0], sibling=bytearray(32)  # type: ignore[arg-type]
    )
    assert (
        verify_merkle_proof(
            dataclasses.replace(proof, steps=(bad_sibling, *proof.steps[1:]))
        )
        is False
    )
    short_sibling = dataclasses.replace(proof.steps[0], sibling=b"\x00" * 31)
    assert (
        verify_merkle_proof(
            dataclasses.replace(proof, steps=(short_sibling, *proof.steps[1:]))
        )
        is False
    )


# --- Identifiants de transactions -------------------------------------------


def test_compute_tx_id_is_hex_of_blake3_canonical_payload():
    tx = make_tx(tx_id="tx-1", amount=12_500_000, memo="memo", nonce=7)
    expected = blake3.blake3(tx.canonical_payload()).hexdigest()
    tx_id = compute_tx_id(tx)
    assert tx_id == expected
    assert len(tx_id) == 64
    assert tx_id == tx_id.lower()
    assert tx_id == compute_tx_id(make_tx(tx_id="tx-1", amount=12_500_000, memo="memo", nonce=7))


def test_compute_tx_id_ignores_tx_id_and_signature_only():
    base = make_tx(tx_id="tx-a", signature=b"\x01" * 3309)
    other = make_tx(tx_id="tx-b", signature=b"\x02" * 3309)
    assert compute_tx_id(base) == compute_tx_id(other)


@pytest.mark.parametrize(
    "changes",
    [
        {"type": "B2C"},
        {"sender": "alice"},
        {"recipient": "bob"},
        {"amount": 1_001},
        {"memo": "change"},
        {"created_at_ms": 1},
        {"lock_duration_ms": 1},
        {"nonce": 2},
        {"public_key": b"\x33" * 1952},
        {"fee_amount": 1},
        {"net_amount": 1},
    ],
)
def test_compute_tx_id_changes_with_canonical_fields(changes):
    base = make_tx()
    changed = make_tx(**changes)
    assert compute_tx_id(changed) != compute_tx_id(base)


def test_compute_transactions_root_uses_canonical_payloads_in_block_order():
    txs = (
        make_tx(tx_id="tx-2", amount=200, nonce=2),
        make_tx(
            tx_id="tx-1",
            type="B2C",
            sender="alice",
            recipient="bob",
            amount=100,
            nonce=1,
        ),
    )
    expected = merkle_root(tuple(tx.canonical_payload() for tx in txs))
    assert compute_transactions_root(txs) == expected
    assert compute_transactions_root(tuple(reversed(txs))) != expected
    assert compute_transactions_root(()) == empty_merkle_root()
    changed_signatures = tuple(
        dataclasses.replace(tx, signature=b"\x44" * 3309) for tx in txs
    )
    changed_ids = tuple(
        dataclasses.replace(tx, tx_id=f"other-{i}")
        for i, tx in enumerate(txs)
    )
    assert compute_transactions_root(changed_signatures) == expected
    assert compute_transactions_root(changed_ids) == expected


# --- Canonicalisation et hash de BlockProposal ------------------------------


def test_block_proposal_hash_matches_explicit_canonical_encoding_without_manifest():
    proposal = make_proposal()
    header = proposal.header
    assert len(header.canonical_payload()) == 105
    sorted_entries = (
        proposal.treasury_entries[2],
        proposal.treasury_entries[1],
        proposal.treasury_entries[0],
    )
    expected_payload = b"".join(
        [
            encode_str("le-maillon:block-proposal:v1"),
            header.canonical_payload(),
            encode_array(
                [tx.canonical_payload() for tx in proposal.transactions]
            ),
            encode_array(
                [entry.canonical_payload() for entry in sorted_entries]
            ),
            encode_u8(0),
        ]
    )
    expected_hash = blake3.blake3(expected_payload).digest()
    assert compute_block_hash(proposal) == expected_hash
    assert len(expected_hash) == 32


def test_block_proposal_hash_matches_explicit_manifest_encoding():
    manifest = make_manifest()
    proposal = make_proposal(proof_manifest=manifest)
    header = proposal.header
    sorted_entries = tuple(
        sorted(
            proposal.treasury_entries,
            key=lambda entry: (
                entry.block_height,
                entry.month_index,
                entry.kind,
                entry.entry_id,
            ),
        )
    )
    manifest_payload = b"".join(
        [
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
    expected_payload = b"".join(
        [
            encode_str("le-maillon:block-proposal:v1"),
            header.canonical_payload(),
            encode_array(
                [tx.canonical_payload() for tx in proposal.transactions]
            ),
            encode_array(
                [entry.canonical_payload() for entry in sorted_entries]
            ),
            encode_u8(1),
            manifest_payload,
        ]
    )
    assert compute_block_hash(proposal) == blake3.blake3(expected_payload).digest()
    assert compute_block_hash(proposal) != compute_block_hash(make_proposal())


@pytest.mark.parametrize(
    "header_changes",
    [
        {"version": 2},
        {"height": 43},
        {"timestamp": 1_700_000_001},
        {"previous_hash": b"\x04" * 32},
        {"state_root": b"\x05" * 32},
        {"transactions_root": b"\x06" * 32},
    ],
)
def test_block_hash_changes_with_every_covered_header_field(header_changes):
    base = make_proposal()
    changed = dataclasses.replace(
        base, header=dataclasses.replace(base.header, **header_changes)
    )
    assert compute_block_hash(changed) != compute_block_hash(base)


@pytest.mark.parametrize(
    "tx_changes",
    [
        {"type": "B2C"},
        {"sender": "alice"},
        {"recipient": "bob"},
        {"amount": 201},
        {"memo": "modifie"},
        {"created_at_ms": 1},
        {"lock_duration_ms": 1},
        {"nonce": 9},
        {"public_key": b"\x55" * 1952},
        {"fee_amount": 1},
        {"net_amount": 1},
    ],
)
def test_block_hash_changes_with_each_transaction_canonical_field(tx_changes):
    base = make_proposal()
    first = base.transactions[0]
    changed = dataclasses.replace(
        base,
        transactions=(dataclasses.replace(first, **tx_changes), *base.transactions[1:]),
    )
    assert compute_block_hash(changed) != compute_block_hash(base)


def test_block_hash_preserves_transaction_order_and_includes_membership():
    base = make_proposal()
    reordered = dataclasses.replace(
        base, transactions=tuple(reversed(base.transactions))
    )
    assert compute_block_hash(reordered) != compute_block_hash(base)
    removed = dataclasses.replace(base, transactions=base.transactions[:1])
    added = dataclasses.replace(
        base,
        transactions=(
            *base.transactions,
            make_tx(tx_id="tx-3", amount=300, nonce=3),
        ),
    )
    assert compute_block_hash(removed) != compute_block_hash(base)
    assert compute_block_hash(added) != compute_block_hash(base)


def test_block_hash_changes_with_treasury_entry_and_sorts_input_entries():
    base = make_proposal()
    base_hash = compute_block_hash(base)
    reordered = dataclasses.replace(
        base, treasury_entries=tuple(reversed(base.treasury_entries))
    )
    assert compute_block_hash(reordered) == base_hash
    changed_entry = dataclasses.replace(
        base.treasury_entries[0], amount=21
    )
    changed = dataclasses.replace(
        base,
        treasury_entries=(changed_entry, *base.treasury_entries[1:]),
    )
    assert compute_block_hash(changed) != base_hash
    added = dataclasses.replace(
        base,
        treasury_entries=(
            *base.treasury_entries,
            make_entry(entry_id="e-new", amount=99),
        ),
    )
    assert compute_block_hash(added) != base_hash


@pytest.mark.parametrize(
    "manifest_changes",
    [
        {"original_proof_hash": b"\x11" * 32},
        {"original_length": 1_001},
        {"k": 2},
        {"m": 5},
        {"chunk_size": 335},
        {
            "fragment_hashes": tuple(
                bytes((0x20 + index,)) * 32 for index in range(1, 5)
            )
        },
        {"merkle_root": b"\x31" * 32},
        {
            "fragment_hashes": tuple(
                reversed(
                    tuple(
                        bytes((0x20 + index,)) * 32 for index in range(4)
                    )
                )
            )
        },
    ],
)
def test_block_hash_changes_with_every_covered_manifest_field(manifest_changes):
    manifest = make_manifest()
    base = make_proposal(proof_manifest=manifest)
    changed_manifest = dataclasses.replace(manifest, **manifest_changes)
    changed = dataclasses.replace(base, proof_manifest=changed_manifest)
    assert compute_block_hash(changed) != compute_block_hash(base)


def test_block_hash_ignores_votes_and_checkpoint_stored_on_block():
    proposal = make_proposal()
    vote = Vote(
        height=42,
        round="prepare",
        target_hash=compute_block_hash(proposal),
        voter_id="node-1",
        public_key=b"\x77" * 1952,
        signature=b"\x88" * 3309,
    )
    checkpoint = Checkpoint(
        height=42,
        block_hash=compute_block_hash(proposal),
        state_root=b"\x02" * 32,
        votes=(vote,),
    )
    block_without = Block(
        proposal=proposal,
        prepare_votes=(),
        commit_votes=(),
        checkpoint=None,
    )
    block_with = Block(
        proposal=proposal,
        prepare_votes=(vote,),
        commit_votes=(vote,),
        checkpoint=checkpoint,
    )
    assert compute_block_hash(block_without.proposal) == compute_block_hash(
        block_with.proposal
    )


def test_compute_checkpoint_target_hash_exact_encoding_and_sensitivity():
    height = 42
    block_hash = b"\xab" * 32
    state_root = b"\xcd" * 32
    expected = blake3.blake3(
        encode_u32(height)
        + encode_fixed_bytes(block_hash, 32)
        + encode_fixed_bytes(state_root, 32)
    ).digest()
    target = compute_checkpoint_target_hash(height, block_hash, state_root)
    assert target == expected
    assert len(target) == 32
    assert compute_checkpoint_target_hash(height + 1, block_hash, state_root) != target
    assert (
        compute_checkpoint_target_hash(height, b"\xac" * 32, state_root) != target
    )
    assert (
        compute_checkpoint_target_hash(height, block_hash, b"\xce" * 32) != target
    )


@pytest.mark.parametrize(
    ("height", "block_hash", "state_root"),
    [
        (-1, b"\x00" * 32, b"\x00" * 32),
        (2**32, b"\x00" * 32, b"\x00" * 32),
        (True, b"\x00" * 32, b"\x00" * 32),
        (1, b"\x00" * 31, b"\x00" * 32),
        (1, b"\x00" * 32, b"\x00" * 33),
        (1, bytearray(32), b"\x00" * 32),
    ],
)
def test_compute_checkpoint_target_hash_rejects_invalid_inputs(
    height, block_hash, state_root
):
    with pytest.raises((TypeError, ValueError)):
        compute_checkpoint_target_hash(height, block_hash, state_root)


# --- Feuilles et racine d'état réelle ---------------------------------------


def test_state_leaves_exact_domains_payloads_and_order():
    state = make_state()
    account_a, account_b = state.accounts[1], state.accounts[0]
    entry_a, entry_b, entry_z = (
        state.treasury_entries[2],
        state.treasury_entries[1],
        state.treasury_entries[0],
    )
    usage_b1, usage_b0, usage_a0 = (
        state.monthly_usage[0],
        state.monthly_usage[1],
        state.monthly_usage[2],
    )
    expected = (
        b"le-maillon:state-account:v1\x00" + account_a.canonical_payload(),
        b"le-maillon:state-account:v1\x00" + account_b.canonical_payload(),
        b"le-maillon:state-treasury:v1\x00" + entry_a.canonical_payload(),
        b"le-maillon:state-treasury:v1\x00" + entry_b.canonical_payload(),
        b"le-maillon:state-treasury:v1\x00" + entry_z.canonical_payload(),
        b"le-maillon:state-usage:v1\x00" + usage_a0.canonical_payload(),
        b"le-maillon:state-usage:v1\x00" + usage_b0.canonical_payload(),
        b"le-maillon:state-usage:v1\x00" + usage_b1.canonical_payload(),
        b"le-maillon:state-nonce:v1\x00" + encode_str("alice") + encode_u64(2),
        b"le-maillon:state-nonce:v1\x00" + encode_str("bob") + encode_u64(5),
        b"le-maillon:state-totals:v1\x00"
        + encode_i64(1_000)
        + encode_i64(400),
    )
    assert state_leaves(state) == expected
    assert compute_state_root(state) == merkle_root(expected)
    assert len(compute_state_root(state)) == 32


def test_state_root_empty_state_has_only_totals_leaf():
    state = LedgerState()
    totals_leaf = (
        b"le-maillon:state-totals:v1\x00" + encode_i64(0) + encode_i64(0)
    )
    assert state_leaves(state) == (totals_leaf,)
    assert compute_state_root(state) == merkle_root((totals_leaf,))


def test_state_root_is_independent_of_insertion_order():
    state = make_state()
    reordered = LedgerState(
        accounts=tuple(reversed(state.accounts)),
        treasury_entries=tuple(reversed(state.treasury_entries)),
        monthly_usage=tuple(reversed(state.monthly_usage)),
        nonces=tuple(reversed(state.nonces)),
        minted_total=state.minted_total,
        burned_total=state.burned_total,
    )
    assert state_leaves(reordered) == state_leaves(state)
    assert compute_state_root(reordered) == compute_state_root(state)


def test_state_root_changes_when_any_component_changes():
    state = make_state()
    base_root = compute_state_root(state)

    account = state.accounts[0]
    changed_role = (dataclasses.replace(account, role="association"), *state.accounts[1:])
    changed_tranche = (
        dataclasses.replace(
            account,
            tranches=(
                dataclasses.replace(
                    account.tranches[0],
                    amount=account.tranches[0].amount + 1,
                ),
            ),
        ),
        *state.accounts[1:],
    )
    added_account = (*state.accounts, Account("carol", "merchant", ()))

    changed_entry = (
        dataclasses.replace(state.treasury_entries[0], amount=41),
        *state.treasury_entries[1:],
    )
    added_entry = (
        *state.treasury_entries,
        TreasuryEntry("e-new", 9, 0, "exit_fee", 1, "tx-new", 999),
    )

    changed_usage = (
        dataclasses.replace(state.monthly_usage[0], eligible_revenue=10),
        *state.monthly_usage[1:],
    )
    added_usage = (*state.monthly_usage, MonthlyUsage("carol", 0, 1, 0, 0, 0))

    changed_nonce = (("bob", 6), state.nonces[1])
    added_nonce = (*state.nonces, ("carol", 1))

    modifications = [
        dataclasses.replace(state, accounts=changed_role),
        dataclasses.replace(state, accounts=changed_tranche),
        dataclasses.replace(state, accounts=added_account),
        dataclasses.replace(state, treasury_entries=changed_entry),
        dataclasses.replace(state, treasury_entries=added_entry),
        dataclasses.replace(state, monthly_usage=changed_usage),
        dataclasses.replace(state, monthly_usage=added_usage),
        dataclasses.replace(state, nonces=changed_nonce),
        dataclasses.replace(state, nonces=added_nonce),
        dataclasses.replace(state, minted_total=state.minted_total + 1),
        dataclasses.replace(state, burned_total=state.burned_total + 1),
    ]
    for modified in modifications:
        assert compute_state_root(modified) != base_root
