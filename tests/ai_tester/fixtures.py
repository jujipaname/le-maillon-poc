"""Helpers de test partagés du banc Gemma 4 (import local, sans dépendance
inter-fichiers fragile : ce paquet est importé par pytest comme paquet de
premier niveau, d'où des imports relatifs dans les modules de test).
"""

from __future__ import annotations

import json


class ScriptedLLM:
    """LLM factice séquentiel pour piloter le runner dans les tests."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.calls: list[list[dict]] = []

    async def complete(self, messages):
        self.calls.append([dict(message) for message in messages])
        if not self.responses:
            return json.dumps(
                {
                    "hypothesis": "Observation de l'état courant.",
                    "tool": "get_network_state",
                    "arguments": {},
                    "findings": [],
                }
            )
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response
