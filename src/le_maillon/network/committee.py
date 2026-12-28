"""Comité rotatif déterministe et quorum strictement supérieur à 2/3."""

from __future__ import annotations

from typing import Iterable

import blake3

from le_maillon.domain.models import Committee
from le_maillon.domain.serialization import encode_str, encode_u32

COMMITTEE_DOMAIN = b"le-maillon:committee:v1"
MIN_NODE_COUNT = 4
MAX_NODE_COUNT = 50


def _require_int(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{label} doit être un entier")
    return value


def required_quorum(n: int) -> int:
    """Retourne ``floor(2*n/3) + 1`` en refusant booléens et tailles invalides."""
    size = _require_int(n, "n")
    if size < 1:
        raise ValueError("n doit être strictement positif")
    return (2 * size) // 3 + 1


def select_committee(
    node_ids: Iterable[str],
    height: int,
    seed: int,
    requested_size: int,
    excluded: frozenset[str] | set[str] | tuple[str, ...] = frozenset(),
) -> Committee:
    """Sélectionne un comité figé et reproductible pour une hauteur donnée."""
    height_value = _require_int(height, "height")
    if not 0 <= height_value <= 2**32 - 1:
        raise ValueError("height hors plage u32")
    seed_value = _require_int(seed, "seed")
    size = _require_int(requested_size, "requested_size")
    if size < 1:
        raise ValueError("requested_size doit être strictement positif")
    if isinstance(node_ids, (str, bytes)):
        raise ValueError("node_ids doit être une collection d'identifiants")
    try:
        raw_ids = list(node_ids)
    except TypeError as exc:
        raise ValueError("node_ids doit être itérable") from exc
    if not all(isinstance(node_id, str) and node_id for node_id in raw_ids):
        raise ValueError("chaque node_id doit être une chaîne non vide")

    unique_ids = sorted(set(raw_ids))
    if not MIN_NODE_COUNT <= len(unique_ids) <= MAX_NODE_COUNT:
        raise ValueError(
            f"il faut entre {MIN_NODE_COUNT} et {MAX_NODE_COUNT} identifiants uniques"
        )

    if isinstance(excluded, (str, bytes)):
        raise ValueError("excluded doit être une collection d'identifiants")
    try:
        raw_excluded = list(excluded)
    except TypeError as exc:
        raise ValueError(
            "excluded doit être une collection d'identifiants"
        ) from exc
    if not all(
        isinstance(node_id, str) and node_id for node_id in raw_excluded
    ):
        raise ValueError(
            "excluded doit contenir des identifiants non vides"
        )
    excluded_ids = frozenset(raw_excluded)
    eligible = [node_id for node_id in unique_ids if node_id not in excluded_ids]
    if not eligible:
        raise ValueError("aucun nœud éligible pour le comité")

    def order_key(node_id: str) -> tuple[bytes, str]:
        payload = b"".join(
            [
                COMMITTEE_DOMAIN,
                encode_u32(height_value),
                encode_str(str(seed_value)),
                encode_str(node_id),
            ]
        )
        return (blake3.blake3(payload).digest(), node_id)

    ordered = sorted(eligible, key=order_key)
    effective = min(size, len(eligible))
    if effective < MIN_NODE_COUNT:
        raise ValueError(
            f"comité effectif invalide: {effective} éligibles, minimum {MIN_NODE_COUNT}"
        )
    members = tuple(ordered[:effective])
    return Committee(
        height=height_value,
        member_ids=members,
        proposer_id=members[0],
        quorum=required_quorum(effective),
        seed=seed_value,
    )


__all__ = ["Committee", "required_quorum", "select_committee"]
