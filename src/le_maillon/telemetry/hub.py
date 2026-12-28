"""Hub WebSocket non bloquant : snapshot immédiat, tick 1 s et latest-wins."""

from __future__ import annotations

import asyncio
import logging
import math
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from le_maillon.telemetry.collector import TelemetryCollector
from le_maillon.telemetry.models import TelemetryEvent

logger = logging.getLogger(__name__)


class EmissionStatus(Enum):
    """Issue explicite d'une tentative de publication applicative."""

    PUBLISHED = "published"
    ALREADY_PUBLISHED = "already_published"
    OBSOLETE = "obsolete"
    CLOSED = "closed"
    RETRYABLE = "retryable"
    PARTIAL_STARTED = "partial_started"


class BroadcastPartialError(RuntimeError):
    """Diffusion commencée puis interrompue : aucun retry/rollback automatique.

    ``delivered`` compte les files enfilées sans exception, pas des accusés de
    réception WebSocket. ``total`` compte tous les clients ciblés dans le tuple
    au début de ``_broadcast``, y compris ceux non tentés après l'échec.
    """

    def __init__(self, delivered: int, total: int) -> None:
        self.delivered = delivered
        self.total = total
        super().__init__(
            f"diffusion télémétrie partielle : {delivered}/{total} clients"
        )


@dataclass(eq=False)
class _ClientState:
    queue: asyncio.Queue[dict[str, Any]] = field(
        default_factory=lambda: asyncio.Queue(maxsize=1)
    )
    sender_task: asyncio.Task[None] | None = None
    websocket: Any = None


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
        self._connection_tasks: set[asyncio.Task[Any]] = set()
        self._sender_tasks: set[asyncio.Task[None]] = set()
        self._snapshot_tasks: set[asyncio.Task[Any]] = set()
        self._dedup_run_id: str | None = None
        self._published_event_ids: set[tuple[str, str]] = set()
        self._closed = False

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

    def _snapshot_task_done(self, task: asyncio.Task[Any]) -> None:
        """Retire et consomme le résultat d'une tâche shieldée terminée.

        La récupération de l'exception ne change pas sa propagation aux
        awaiters existants. Un appelant annulé sans ``close()`` ne laisse ainsi
        ni exception non consommée ni tâche dans le registre.
        """
        self._snapshot_tasks.discard(task)
        if task.cancelled():
            return
        try:
            exception = task.exception()
        except asyncio.CancelledError:
            return
        if exception is not None:
            logger.warning(
                "snapshot télémétrie shieldé terminé en erreur: %s",
                exception,
            )

    async def _collect_snapshot_async(
        self, event: TelemetryEvent | None = None
    ):
        task = asyncio.create_task(
            self.collector.snapshot_async(event),
            name="le-maillon:telemetry-snapshot",
        )
        self._snapshot_tasks.add(task)
        task.add_done_callback(self._snapshot_task_done)
        # L'annulation de l'appelant ne tue ni le thread ni la vérification de
        # contexte : la tâche reste suivie jusqu'à son done callback réel.
        return await asyncio.shield(task)

    async def _snapshot_frame_async(
        self, event: TelemetryEvent | None = None
    ) -> dict[str, Any]:
        telemetry = await self._collect_snapshot_async(event)
        return {"telemetry": telemetry.to_dict()}

    async def publish(self) -> int | bool:
        """Collecte hors boucle et enfile un snapshot ; ``False`` si fermé."""
        if self._closed:
            return False
        frame = await self._snapshot_frame_async()
        if self._closed:
            return False
        return self._broadcast(frame)

    def _broadcast(self, frame: dict[str, Any]) -> int:
        """Enfile au mieux, sans transaction inter-clients ni outbox.

        Après le début de cette boucle, une erreur est partielle par définition :
        certains clients ont pu recevoir la trame. ``delivered`` compte les files
        enfilées et ``total`` les clients ciblés au départ, pas des accusés de
        réception ; aucun retry automatique n'est sûr.
        """
        clients = tuple(self._clients)
        delivered = 0
        try:
            for client in clients:
                self._enqueue_latest(client, frame)
                delivered += 1
        except Exception as exc:
            raise BroadcastPartialError(delivered, len(clients)) from exc
        return delivered

    async def publish_event(self, event: TelemetryEvent) -> bool:
        """Diffuse un événement dédupliqué ``(run_id, event_id)`` une seule fois."""
        if not isinstance(event, TelemetryEvent):
            raise TypeError("event doit être une instance de TelemetryEvent")
        if self._closed:
            return False
        current_run_id = self.collector.current_run_id
        if current_run_id != self._dedup_run_id:
            self._published_event_ids.clear()
            self._dedup_run_id = current_run_id
        if current_run_id is None or event.run_id != current_run_id:
            return False
        key = (event.run_id, event.event_id)
        if key in self._published_event_ids:
            return False
        self._published_event_ids.add(key)
        try:
            snapshot = await self._collect_snapshot_async(event)
        except BaseException:
            self._published_event_ids.discard(key)
            raise
        if (
            self._closed
            or snapshot.run_id != event.run_id
            or self.collector.current_run_id != event.run_id
        ):
            self._published_event_ids.discard(key)
            return False
        frame = {
            "telemetry": snapshot.to_dict(),
            "event": event.to_dict(),
        }
        self._broadcast(frame)
        return True

    def event_status(self, run_id: str, event_id: str) -> EmissionStatus:
        """Classe l'état observable sans muter le collecteur ni le hub.

        Seule une clé dont le broadcast a commencé est un doublon publié. Une
        réservation collector isolée reste ``RETRYABLE`` : elle ne doit jamais
        être assimilée à un succès par l'appelant.
        """
        if self._closed:
            return EmissionStatus.CLOSED
        if not self.collector.is_current_run(run_id):
            return EmissionStatus.OBSOLETE
        if (run_id, event_id) in self._published_event_ids:
            return EmissionStatus.ALREADY_PUBLISHED
        return EmissionStatus.RETRYABLE

    async def emit_event(
        self,
        run_id: str,
        event_id: str,
        type: str,
        message: str,
    ) -> TelemetryEvent | None:
        """Enregistre puis diffuse un événement, sans doublon ni ancien run.

        ``_closed`` est vérifié avant toute mutation du collecteur. Avant le
        début de ``_broadcast``, un échec ou un refus annule la réservation.
        Après ce début, ``BroadcastPartialError`` conserve au contraire
        l'événement et la clé hub : la livraison at-most-once n'est pas
        transactionnelle entre clients et aucun retry/outbox n'est fourni.
        """
        if self._closed:
            return None
        event = self.collector.record_event(
            run_id, event_id, type, message
        )
        if event is None:
            return None
        try:
            published = await self.publish_event(event)
        except BroadcastPartialError:
            # La diffusion a commencé : conserver événement et clé hub évite un
            # retry dupliqué. La livraison reste at-most-once/non transactionnelle.
            raise
        except BaseException:
            # Avant diffusion, l'échec peut être retenté sans doublon.
            self.collector.rollback_event(event.run_id, event.event_id)
            raise
        if not published:
            self.collector.rollback_event(event.run_id, event.event_id)
            return None
        return event

    async def start(self) -> None:
        """Démarre la boucle périodique ; refuse un hub définitivement fermé."""
        if self._closed:
            raise RuntimeError("hub de télémétrie fermé")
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
                    await self.publish()
                except asyncio.CancelledError:
                    raise
                except Exception as exc:  # noqa: BLE001 - reset transitoire
                    logger.warning("tick télémétrie ignoré: %s", exc)
                    continue
        except asyncio.CancelledError:
            raise

    @staticmethod
    async def _safe_close_socket(websocket: Any) -> None:
        if websocket is None:
            return
        close = getattr(websocket, "close", None)
        if not callable(close):
            return
        try:
            await close()
        except Exception:  # noqa: BLE001 - fermeture au mieux
            pass

    @staticmethod
    async def _cancel_and_wait(
        tasks: set[asyncio.Task[Any]],
    ) -> None:
        current = asyncio.current_task()
        selected = {
            task
            for task in tasks
            if task is not None and task is not current
        }
        for task in selected:
            if not task.done():
                task.cancel()
        if selected:
            await asyncio.gather(*selected, return_exceptions=True)

    async def close(self) -> None:
        """Ferme définitivement le hub et attend toutes ses tâches."""
        self._closed = True
        current = asyncio.current_task()
        snapshot_tasks = {
            task
            for task in self._snapshot_tasks
            if task is not None and task is not current
        }
        if snapshot_tasks:
            await asyncio.gather(*snapshot_tasks, return_exceptions=True)

        periodic = self._periodic_task
        self._periodic_task = None
        if periodic is not None and not periodic.done():
            periodic.cancel()

        clients = tuple(self._clients)
        for client in clients:
            await self._safe_close_socket(client.websocket)

        tasks: set[asyncio.Task[Any]] = set()
        if periodic is not None:
            tasks.add(periodic)
        tasks.update(self._sender_tasks)
        tasks.update(self._snapshot_tasks)
        for client in clients:
            if client.sender_task is not None:
                tasks.add(client.sender_task)
        tasks.update(self._connection_tasks)

        await self._cancel_and_wait(tasks)
        self._clients.clear()
        self._sender_tasks.clear()
        self._connection_tasks.clear()
        self._snapshot_tasks.clear()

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
        """Accepte lui-même le WebSocket ; l'appelant ne doit pas accepter avant."""
        current = asyncio.current_task()
        if self._closed:
            await self._safe_close_socket(websocket)
            return
        if current is not None:
            self._connection_tasks.add(current)
        client = _ClientState(websocket=websocket)
        self._clients.append(client)
        try:
            await websocket.accept()
            if self._closed:
                await self._safe_close_socket(websocket)
                return
            # Snapshot immédiat avant la boucle périodique et les événements.
            frame = await self._snapshot_frame_async()
            if self._closed:
                await self._safe_close_socket(websocket)
                return
            await websocket.send_json(frame)
            if self._closed:
                return
            sender = asyncio.create_task(
                self._sender_loop(websocket, client),
                name="le-maillon:telemetry-client",
            )
            client.sender_task = sender
            self._sender_tasks.add(sender)
            while True:
                message = await websocket.receive()
                if message is None or (
                    isinstance(message, dict)
                    and message.get("type") == "websocket.disconnect"
                ):
                    break
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - snapshot/reset ou socket rompu
            logger.warning("connexion télémétrie fermée après erreur")
            await self._safe_close_socket(websocket)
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
                self._sender_tasks.discard(sender)
            if current is not None:
                self._connection_tasks.discard(current)


__all__ = ["BroadcastPartialError", "EmissionStatus", "TelemetryHub"]
