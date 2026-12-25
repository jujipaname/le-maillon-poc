"""Hub WebSocket non bloquant : snapshot immédiat, tick 1 s et latest-wins."""

from __future__ import annotations

import asyncio
import math
from dataclasses import dataclass, field
from typing import Any

from le_maillon.telemetry.collector import TelemetryCollector
from le_maillon.telemetry.models import TelemetryEvent


@dataclass(eq=False)
class _ClientState:
    queue: asyncio.Queue[dict[str, Any]] = field(
        default_factory=lambda: asyncio.Queue(maxsize=1)
    )
    sender_task: asyncio.Task[None] | None = None


class TelemetryHub:
    """Diffuse les snapshots et événements sans jamais attendre un client."""

    def __init__(
        self,
        collector: TelemetryCollector,
        period: float = 1.0,
    ) -> None:
        if not isinstance(collector, TelemetryCollector):
            raise TypeError(
                "collector doit être une instance de TelemetryCollector"
            )
        if isinstance(period, bool) or not isinstance(period, (int, float)):
            raise TypeError("period doit être un nombre")
        if not math.isfinite(period) or period <= 0:
            raise ValueError("period doit être fini et strictement positif")
        self.collector = collector
        self.period = float(period)
        self._clients: list[_ClientState] = []
        self._periodic_task: asyncio.Task[None] | None = None
        self._dedup_run_id: str | None = None
        self._published_event_ids: set[tuple[str, str]] = set()

    @property
    def client_count(self) -> int:
        return len(self._clients)

    @staticmethod
    def _enqueue_latest(client: _ClientState, frame: dict[str, Any]) -> None:
        queue = client.queue
        if queue.full():
            try:
                queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
        try:
            queue.put_nowait(frame)
        except asyncio.QueueFull:
            try:
                queue.get_nowait()
                queue.put_nowait(frame)
            except (asyncio.QueueEmpty, asyncio.QueueFull):
                pass

    def _snapshot_frame(self) -> dict[str, Any]:
        return {"telemetry": self.collector.snapshot().to_dict()}

    def publish(self) -> int:
        """Enfile un snapshot frais chez chaque client, sans aucun ``await``."""
        return self._broadcast(self._snapshot_frame())

    def _broadcast(self, frame: dict[str, Any]) -> int:
        delivered = 0
        for client in tuple(self._clients):
            self._enqueue_latest(client, frame)
            delivered += 1
        return delivered

    def publish_event(self, event: TelemetryEvent) -> bool:
        """Diffuse un événement dédupliqué ``(run_id, event_id)`` une seule fois."""
        if not isinstance(event, TelemetryEvent):
            raise TypeError("event doit être une instance de TelemetryEvent")
        current_run_id = self.collector.current_run_id
        if current_run_id != self._dedup_run_id:
            self._published_event_ids.clear()
            self._dedup_run_id = current_run_id
        if current_run_id is None or event.run_id != current_run_id:
            return False
        key = (event.run_id, event.event_id)
        if key in self._published_event_ids:
            return False
        telemetry = self.collector.snapshot(event=event).to_dict()
        frame = {"telemetry": telemetry, "event": event.to_dict()}
        self._published_event_ids.add(key)
        self._broadcast(frame)
        return True

    def emit_event(
        self,
        run_id: str,
        event_id: str,
        type: str,
        message: str,
    ) -> TelemetryEvent | None:
        """Enregistre puis diffuse un événement, sans doublon ni ancien run."""
        event = self.collector.record_event(
            run_id, event_id, type, message
        )
        if event is None:
            return None
        if not self.publish_event(event):
            return None
        return event

    async def start(self) -> None:
        if self._periodic_task is not None and not self._periodic_task.done():
            return
        self._periodic_task = asyncio.create_task(
            self._periodic_loop(),
            name="le-maillon:telemetry-hub",
        )

    async def _periodic_loop(self) -> None:
        try:
            while True:
                await asyncio.sleep(self.period)
                try:
                    self.publish()
                except Exception:  # noqa: BLE001 - un tick transitoire ne tue pas le hub
                    continue
        except asyncio.CancelledError:
            raise

    async def close(self) -> None:
        periodic = self._periodic_task
        self._periodic_task = None
        if periodic is not None:
            if not periodic.done():
                periodic.cancel()
            try:
                await periodic
            except asyncio.CancelledError:
                pass
            except Exception:  # noqa: BLE001 - fermeture au mieux
                pass
        clients = tuple(self._clients)
        for client in clients:
            task = client.sender_task
            if task is not None and not task.done():
                task.cancel()
        for client in clients:
            task = client.sender_task
            if task is not None:
                try:
                    await task
                except (asyncio.CancelledError, Exception):  # noqa: BLE001
                    pass

    async def _sender_loop(
        self, websocket: Any, client: _ClientState
    ) -> None:
        try:
            while True:
                frame = await client.queue.get()
                await websocket.send_json(frame)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - client disparu, jamais le hub
            return

    async def handle_socket(self, websocket: Any) -> None:
        client = _ClientState()
        self._clients.append(client)
        try:
            # Snapshot immédiat avant la boucle périodique et les événements.
            await websocket.send_json(self._snapshot_frame())
            client.sender_task = asyncio.create_task(
                self._sender_loop(websocket, client),
                name="le-maillon:telemetry-client",
            )
            while True:
                message = await websocket.receive()
                if isinstance(message, dict) and (
                    message.get("type") == "websocket.disconnect"
                ):
                    break
        finally:
            if client in self._clients:
                self._clients.remove(client)
            sender = client.sender_task
            if sender is not None:
                if not sender.done():
                    sender.cancel()
                try:
                    await sender
                except (asyncio.CancelledError, Exception):  # noqa: BLE001
                    pass


__all__ = ["TelemetryHub"]
