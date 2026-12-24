"""Arbres de Merkle binaires déterministes et preuves autoportantes."""

from __future__ import annotations

import hmac
from dataclasses import dataclass
from typing import Literal, Sequence

from .hashing import (
    HASH_BYTES,
    empty_merkle_root,
    hash_leaf,
    hash_node,
)


@dataclass(frozen=True)
class MerkleStep:
    position: Literal["left", "right", "promoted"]
    sibling: bytes | None


@dataclass(frozen=True)
class MerkleProof:
    canonical_leaf: bytes
    index: int
    leaf_count: int
    steps: tuple[MerkleStep, ...]
    root: bytes


def _build_levels(leaves: tuple[bytes, ...]) -> list[list[bytes]]:
    if not leaves:
        return []
    levels: list[list[bytes]] = [
        [hash_leaf(leaf) for leaf in leaves]
    ]
    while len(levels[-1]) > 1:
        current = levels[-1]
        next_level = [
            hash_node(current[index], current[index + 1])
            if index + 1 < len(current)
            else current[index]
            for index in range(0, len(current), 2)
        ]
        levels.append(next_level)
    return levels


def merkle_root(leaves: Sequence[bytes] | tuple[bytes, ...]) -> bytes:
    """Calcule la racine d'un arbre dont les entrées sont des feuilles brutes."""
    materialized = tuple(leaves)
    if not materialized:
        return empty_merkle_root()
    if len(materialized) == 1:
        return hash_leaf(materialized[0])
    levels = _build_levels(materialized)
    return levels[-1][0]


def merkle_proof(
    leaves: Sequence[bytes] | tuple[bytes, ...],
    index: int,
) -> MerkleProof:
    """Construit une preuve Merkle autonome pour la feuille ``index``."""
    materialized = tuple(leaves)
    if isinstance(index, bool) or not isinstance(index, int):
        raise TypeError("index doit être un entier")
    if index < 0 or index >= len(materialized):
        raise IndexError("index de feuille hors plage")
    levels = _build_levels(materialized)
    steps: list[MerkleStep] = []
    position = index
    for level in levels[:-1]:
        count = len(level)
        if count % 2 == 1 and position == count - 1:
            steps.append(MerkleStep("promoted", None))
        elif position % 2 == 0:
            steps.append(MerkleStep("right", level[position + 1]))
        else:
            steps.append(MerkleStep("left", level[position - 1]))
        position //= 2
    return MerkleProof(
        canonical_leaf=materialized[index],
        index=index,
        leaf_count=len(materialized),
        steps=tuple(steps),
        root=levels[-1][0],
    )


def _is_valid_bytes32(value: object) -> bool:
    return type(value) is bytes and len(value) == HASH_BYTES


def verify_merkle_proof(proof: MerkleProof) -> bool:
    """Vérifie une preuve ; retourne False pour toute structure hostile."""
    if not isinstance(proof, MerkleProof):
        return False
    if type(proof.canonical_leaf) is not bytes:
        return False
    if type(proof.index) is not int or type(proof.leaf_count) is not int:
        return False
    if proof.index < 0 or proof.leaf_count <= 0 or proof.index >= proof.leaf_count:
        return False
    if not _is_valid_bytes32(proof.root):
        return False
    if type(proof.steps) is not tuple:
        return False
    try:
        current = hash_leaf(proof.canonical_leaf)
    except (TypeError, ValueError):
        return False
    position = proof.index
    count = proof.leaf_count
    step_index = 0
    while count > 1:
        if step_index >= len(proof.steps):
            return False
        step = proof.steps[step_index]
        if not isinstance(step, MerkleStep):
            return False
        if type(step.position) is not str:
            return False
        promoted = count % 2 == 1 and position == count - 1
        if promoted:
            if step.position != "promoted" or step.sibling is not None:
                return False
        elif position % 2 == 0:
            if step.position != "right" or not _is_valid_bytes32(step.sibling):
                return False
            current = hash_node(current, step.sibling)
        else:
            if step.position != "left" or not _is_valid_bytes32(step.sibling):
                return False
            current = hash_node(step.sibling, current)
        position //= 2
        count = (count + 1) // 2
        step_index += 1
    if step_index != len(proof.steps):
        return False
    return hmac.compare_digest(proof.root, current)
