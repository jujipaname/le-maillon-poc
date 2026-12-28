"""Contrat WebSocket : snapshot immédiat, fin de scénario et reconnexion."""

from __future__ import annotations

import time

from api import config_payload, scenario_payload, sync_api


def test_websocket_immediate_scenario_completion_and_reconnect(tmp_path):
    with sync_api(tmp_path) as (app, client):
        with client.websocket_connect("/ws/telemetry") as socket:
            first = socket.receive_json()
            assert first["telemetry"]["run_id"] == app.state.simulator.run_id
            assert "event" not in first

            response = client.post(
                "/scenario/first_payment",
                json=scenario_payload("first_payment"),
            )
            assert response.status_code == 202, response.text
            body = response.json()
            scenario_id = body["scenario_id"]
            run_id = body["telemetry"]["run_id"]

            deadline = time.monotonic() + 90
            completion = None
            while time.monotonic() < deadline:
                frame = socket.receive_json()
                event = frame.get("event")
                if event is not None and event.get("type") == "SCENARIO_COMPLETED":
                    completion = event
                    break
            assert completion is not None, "événement de fin non reçu"
            assert completion["run_id"] == run_id
            assert completion["event_id"] == f"{run_id}:{scenario_id}:completed"
            assert scenario_id in completion["message"]

        # Une nouvelle connexion reçoit un snapshot courant, jamais l'ancien
        # événement de fin mis en file pour le client précédent.
        with client.websocket_connect("/ws/telemetry") as reconnected:
            frame = reconnected.receive_json()
            assert frame["telemetry"]["run_id"] == run_id
            assert "event" not in frame
            assert frame["telemetry"]["audit"]["finalized_samples_total"] > 0


def test_websocket_survives_reset_and_rejects_old_run_event(tmp_path):
    with sync_api(tmp_path) as (app, client):
        with client.websocket_connect("/ws/telemetry") as socket:
            old_run_id = socket.receive_json()["telemetry"]["run_id"]
            response = client.post(
                "/reset",
                json={"node_count": 4, "config": config_payload(node_count=8)},
            )
            assert response.status_code == 200, response.text
            new_run_id = response.json()["telemetry"]["run_id"]
            assert new_run_id != old_run_id

            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                frame = socket.receive_json()
                if frame["telemetry"]["run_id"] == new_run_id:
                    break
            else:
                raise AssertionError("snapshot du nouveau run non reçu")

            old_event = app.state.collector.record_event(
                old_run_id, "old-event", "BLOCK_FINALIZED", "ancien"
            )
            assert old_event is None
            assert app.state.telemetry_hub.client_count == 1
