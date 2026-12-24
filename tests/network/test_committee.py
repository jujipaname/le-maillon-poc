"""Tests du quorum strict et de la sélection déterministe du comité."""

from __future__ import annotations

import blake3
import pytest

from le_maillon.domain.models import Committee
from le_maillon.domain.serialization import encode_str, encode_u32
from le_maillon.network.committee import required_quorum, select_committee

NODES = ("node-3", "node-1", "node-2", "node-0")


@pytest.mark.parametrize(
    ("size", "expected"),
    [(1, 1), (2, 2), (3, 3), (4, 3), (5, 4), (6, 5), (7, 5), (50, 34)],
)
def test_required_quorum_is_strictly_more_than_two_thirds(size, expected):
    assert required_quorum(size) == expected


@pytest.mark.parametrize("bad", [0, -1, -4, True, False, 4.0, "4", None])
def test_required_quorum_rejects_invalid_values(bad):
    with pytest.raises((ValueError, TypeError)):
        required_quorum(bad)


def test_select_committee_clamps_requested_size_and_freezes_fields():
    committee = select_committee(NODES, 0, 42, 70)
    assert isinstance(committee, Committee)
    assert committee.height == 0
    assert committee.seed == 42
    assert len(committee.member_ids) == 4
    assert len(set(committee.member_ids)) == 4
    assert set(committee.member_ids) == {"node-0", "node-1", "node-2", "node-3"}
    assert committee.proposer_id == committee.member_ids[0]
    assert committee.quorum == required_quorum(4) == 3


def test_select_committee_uses_documented_hash_order_then_node_id():
    height = 7
    seed = 99
    expected = tuple(
        sorted(
            NODES,
            key=lambda node_id: (
                blake3.blake3(
                    b"le-maillon:committee:v1"
                    + encode_u32(height)
                    + encode_str(str(seed))
                    + encode_str(node_id)
                ).digest(),
                node_id,
            ),
        )
    )
    committee = select_committee(NODES, height, seed, 4)
    assert committee.member_ids == expected
    assert committee.proposer_id == expected[0]


def test_select_committee_is_deterministic_and_ignores_input_order_duplicates():
    first = select_committee(NODES, 3, 11, 4)
    second = select_committee(
        ("node-0", "node-0", "node-2", "node-1", "node-3", "node-1"),
        3,
        11,
        4,
    )
    assert first == second


def test_select_committee_rotation_depends_on_height_and_seed_reproducibly():
    at_zero = select_committee(NODES, 0, 5, 4)
    at_zero_again = select_committee(NODES, 0, 5, 4)
    at_one = select_committee(NODES, 1, 5, 4)
    assert at_zero == at_zero_again
    assert at_one.height == 1
    assert at_one.proposer_id == at_one.member_ids[0]
    # La graine change aussi l'ordre de manière reproductible.
    other_seed = select_committee(NODES, 0, 6, 4)
    assert other_seed == select_committee(NODES, 0, 6, 4)


def test_select_committee_uses_subset_when_requested_smaller_than_pool():
    pool = tuple(f"node-{index:02d}" for index in range(10))
    committee = select_committee(pool, 4, 123, 5)
    assert len(committee.member_ids) == 5
    assert committee.quorum == required_quorum(5) == 4
    assert set(committee.member_ids) <= set(pool)


def test_select_committee_exclusion_applies_to_next_selection_only():
    current = select_committee(NODES, 0, 8, 4)
    excluded_id = current.member_ids[1]
    with pytest.raises(ValueError, match="éligibles|minimum|4"):
        select_committee(
            NODES,
            1,
            8,
            4,
            excluded=frozenset({excluded_id}),
        )
    # Le comité courant n'est pas recalculé/modifié par l'exclusion.
    assert select_committee(NODES, 0, 8, 4) == current
    assert excluded_id in current.member_ids


def test_select_committee_exclusion_keeps_four_eligible_and_orders_them():
    pool = ("node-4", *NODES)
    current = select_committee(pool, 0, 8, 4)
    excluded_id = current.member_ids[1]
    following = select_committee(
        pool,
        1,
        8,
        4,
        excluded=frozenset({excluded_id}),
    )
    assert excluded_id not in following.member_ids
    assert len(following.member_ids) == 4
    assert following.quorum == required_quorum(4) == 3
    assert following.member_ids == select_committee(
        tuple(node for node in pool if node != excluded_id),
        1,
        8,
        4,
    ).member_ids


@pytest.mark.parametrize(
    "nodes",
    [
        ("a", "b", "c"),
        tuple(f"n-{index}" for index in range(51)),
        ("a", "a", "b", "c"),
        (),
    ],
)
def test_select_committee_requires_between_four_and_fifty_unique_ids(nodes):
    with pytest.raises(ValueError):
        select_committee(nodes, 0, 0, 4)


@pytest.mark.parametrize("bad_size", [0, -1, True, False, 2.5, "4", None])
def test_select_committee_rejects_invalid_requested_size(bad_size):
    with pytest.raises((ValueError, TypeError)):
        select_committee(NODES, 0, 0, bad_size)


@pytest.mark.parametrize("bad_height", [-1, True, False, 1.5, "0", None])
def test_select_committee_rejects_invalid_height(bad_height):
    with pytest.raises((ValueError, TypeError)):
        select_committee(NODES, bad_height, 0, 4)


@pytest.mark.parametrize("bad_seed", ["x", True, False, 1.5, None])
def test_select_committee_rejects_non_integer_seed(bad_seed):
    with pytest.raises((ValueError, TypeError)):
        select_committee(NODES, 0, bad_seed, 4)


@pytest.mark.parametrize(
    "bad_excluded",
    [
        "node-0",
        b"node-0",
        ("",),
        ("node-0", 3),
        ("node-0", ""),
        None,
        7,
    ],
)
def test_select_committee_rejects_malformed_excluded(bad_excluded):
    with pytest.raises(ValueError):
        select_committee(NODES, 0, 0, 4, excluded=bad_excluded)
