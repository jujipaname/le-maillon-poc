"""Nœud virtuel déterministe et son stockage actif propre au run."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from le_maillon.crypto.base import KeyPair
from le_maillon.storage.active_node import ActiveNodeStorage

NodeRole = Literal["merchant", "citizen"]
NodeStatus = Literal["healthy", "offline", "compromised"]


@dataclass(repr=False)
class VirtualNode:
    """Identité réseau sans faute aléatoire ni secret dans sa représentation."""

    node_id: str
    role: NodeRole
    storage: ActiveNodeStorage | None = field(default=None, repr=False)
    keypair: KeyPair | None = field(default=None, repr=False)
    storage_path: Path | None = field(default=None, repr=False)
    status: NodeStatus = "healthy"

    def __post_init__(self) -> None:
        if type(self.node_id) is not str or not self.node_id:
            raise ValueError("node_id doit être une chaîne non vide")
        if self.role not in ("merchant", "citizen"):
            raise ValueError("rôle de nœud invalide")
        if self.status not in ("healthy", "offline", "compromised"):
            raise ValueError("statut de nœud invalide")
        if self.keypair is not None and not isinstance(self.keypair, KeyPair):
            raise ValueError("keypair de validateur invalide")

    @property
    def healthy(self) -> bool:
        return self.status == "healthy"

    @property
    def public_key(self) -> bytes | None:
        return self.keypair.public_key if self.keypair is not None else None

    @property
    def active_storage(self) -> ActiveNodeStorage | None:
        return self.storage

    def close(self) -> None:
        if self.storage is not None:
            self.storage.close()

    def __repr__(self) -> str:
        return (
            f"VirtualNode(node_id={self.node_id!r}, role={self.role!r}, "
            f"status={self.status!r})"
        )


__all__ = ["NodeRole", "NodeStatus", "VirtualNode"]
