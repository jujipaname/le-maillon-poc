"""Endpoint WebSocket délégué au hub, qui accepte lui-même la connexion."""

from __future__ import annotations

from fastapi import WebSocket


async def telemetry_websocket(websocket: WebSocket) -> None:
    await websocket.app.state.telemetry_hub.handle_socket(websocket)


__all__ = ["telemetry_websocket"]
