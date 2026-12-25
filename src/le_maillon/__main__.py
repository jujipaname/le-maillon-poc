"""Démarrage local uvicorn sur ``0.0.0.0:8000``."""

from __future__ import annotations

import uvicorn


def main() -> None:
    uvicorn.run(
        "le_maillon.api.app:app",
        host="0.0.0.0",
        port=8000,
    )


if __name__ == "__main__":
    main()


__all__ = ["main"]
