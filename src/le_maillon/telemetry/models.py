"""Modèles JSON de télémétrie compatibles avec ``p0Update()`` du HTML."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class TelemetryEvent:
    """Événement bref identifié et rattaché à un run précis."""

    event_id: str
    run_id: str
    type: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "event_id": self.event_id,
            "run_id": self.run_id,
            "type": self.type,
            "message": self.message,
        }


@dataclass(frozen=True)
class TelemetrySnapshot:
    """Instantané complet de télémétrie du run courant."""

    run_id: str
    metrics: dict[str, Any]
    economy: dict[str, Any]
    economy_model: dict[str, Any]
    nodes: tuple[dict[str, Any], ...]
    storage: dict[str, Any]
    consensus: dict[str, Any]
    crypto: dict[str, Any]
    scenario: dict[str, Any]
    host: dict[str, Any]
    audit: dict[str, Any]
    event: TelemetryEvent | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "run_id": self.run_id,
            "metrics": dict(self.metrics),
            "economy": dict(self.economy),
            "economy_model": dict(self.economy_model),
            "nodes": [dict(node) for node in self.nodes],
            "storage": dict(self.storage),
            "consensus": dict(self.consensus),
            "crypto": dict(self.crypto),
            "scenario": dict(self.scenario),
            "host": dict(self.host),
            "audit": dict(self.audit),
        }
        if self.event is not None:
            data["event"] = self.event.to_dict()
        return data


__all__ = ["TelemetryEvent", "TelemetrySnapshot"]
