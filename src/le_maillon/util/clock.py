"""Horloge métier simulée et horloge monotone de mesure."""

from __future__ import annotations

import time
from typing import Protocol


class Clock(Protocol):
    def now_ms(self) -> int: ...


def _require_non_negative_int(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} doit être un entier")
    if value < 0:
        raise ValueError(f"{name} doit être positif ou nul")
    return value


class SimulatedClock:
    """Horloge déterministe pilotée explicitement par le simulateur."""

    def __init__(self, start_ms: int = 0) -> None:
        self._now_ms = _require_non_negative_int(start_ms, "start_ms")

    def now_ms(self) -> int:
        return self._now_ms

    def advance_ms(self, delta_ms: int) -> int:
        delta_ms = _require_non_negative_int(delta_ms, "delta_ms")
        self._now_ms += delta_ms
        return self._now_ms


class MonotonicClock:
    """Horloge monotone de mesure, séparée de l'horloge métier simulée."""

    def __init__(self) -> None:
        self._last_ns: int | None = None

    def monotonic_ns(self) -> int:
        current = time.monotonic_ns()
        if self._last_ns is not None and current < self._last_ns:
            current = self._last_ns
        self._last_ns = current
        return current
