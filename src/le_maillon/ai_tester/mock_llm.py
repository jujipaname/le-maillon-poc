"""Mock LLM déterministe : joue les cinq phases et les transitions obligatoires.

Utilisé par ``--dry-run`` (aucun appel réseau) et par les tests. Il répond à la
directive obligatoire transmise par le harnais dans le dernier message
``user`` avec un récit métier français adapté au profil.
"""

from __future__ import annotations

import json
import re
from typing import Any, Sequence

_DIRECTIVE_PATTERN = re.compile(
    r"Directive obligatoire:\s*(\{.*\})", re.DOTALL
)

_OBSERVATION_NARRATIVES = {
    "realistic": (
        "Je fais le tour du territoire : files d'attente calmes, quelques "
        "rumeurs de lenteur auprès des commerçants, rien d'anormal à signaler."
    ),
    "chaos": (
        "Reconnaissance red-team : je cartographie la surface d'attaque du "
        "réseau avant d'enchaîner les incidents."
    ),
}

_SPAWN_NARRATIVES = {
    "realistic": {
        "normal": (
            "Fin de réunion publique : de nouveaux habitants et commerçants "
            "s'inscrivent au rythme des paliers annoncés."
        ),
        "burst": (
            "Samedi matin au marché : afflux soudain d'utilisateurs autour "
            "des étals, la file grossit visiblement."
        ),
        "micro": (
            "Pause déjeuner : une vague de tout petits paiements de "
            "proximité entre voisins."
        ),
        "lock_reconversion": (
            "Un commerçant reconvertit une part de son stock en aide "
            "locale, dans le respect des règles de l'association."
        ),
    },
    "chaos": {
        "normal": (
            "Red-team : flux d'utilisateurs soutenu pour occuper les files."
        ),
        "burst": (
            "Red-team : rafale brutale d'inscriptions pour saturer la file."
        ),
        "micro": (
            "Red-team : salve de micro-transactions pour laminer les "
            "performances."
        ),
        "lock_reconversion": (
            "Red-team : rafale de reconversions pour stresser les règles de "
            "verrouillage."
        ),
    },
}

_MUTATION_NARRATIVES = {
    "realistic": {
        "stop_node": (
            "Incident crédible : la box du café du bas du quartier est "
            "débranchée, un nœud quitte le réseau."
        ),
        "start_node": (
            "Le quartier rebranché remonte et resynchronise depuis "
            "l'archive après sa longue coupure."
        ),
        "inject_latency": (
            "La ligne Internet du quartier se dégrade : la latence grimpe "
            "et les commerçants s'impatientent."
        ),
        "clear_latency": (
            "La fibre est réparée : la latence retombe et le quartier "
            "respire de nouveau."
        ),
        "partition": (
            "Coupure Internet d'un quartier : un nœud se retrouve isolé "
            "du reste du réseau."
        ),
        "heal_partition": (
            "Le courant revient : la partition est réparée et le nœud "
            "isolé rattrape le réseau."
        ),
        "equivocation": (
            "Rumeur grave : un nœud malveillant tente une double signature "
            "juste avant le changement de comité."
        ),
    },
    "chaos": {
        "stop_node": "Red-team : arrêt brutal d'un nœud pour attaquer le quorum.",
        "start_node": (
            "Red-team : réinsertion du nœud pour tester la resynchronisation."
        ),
        "inject_latency": (
            "Red-team : latence agressive injectée sur un nœud cible."
        ),
        "clear_latency": "Red-team : latence effacée, retour à l'état normal.",
        "partition": (
            "Red-team : partition réseau franche pour isoler un nœud."
        ),
        "heal_partition": (
            "Red-team : guérison de la partition et retour à l'état normal."
        ),
        "equivocation": (
            "Red-team : équivocation orchestrée, double signature volontaire."
        ),
    },
}

_TRANSITION_NARRATIVES = {
    "realistic": {
        "load_spike": (
            "Pic de charge type samedi de marché : la file d'attente "
            "déborde soudain."
        ),
        "checkpoint_during_burst": (
            "Point de contrôle demandé en pleine rafale, comme un "
            "inventaire contraint pendant l'affluence."
        ),
        "pruning_during_burst": (
            "Purge d'archive demandée pendant la rafale : le ménage tombe "
            "au pire moment."
        ),
        "drop_proposer_prepare": (
            "Le proposeur disparaît au beau milieu du prepare : le "
            "consensus doit bloquer proprement."
        ),
        "drop_proposer_commit": (
            "Le proposeur disparaît au moment du commit : aucun bloc "
            "invalide ne doit passer."
        ),
    },
    "chaos": {
        "load_spike": "Red-team : surcharge brutale du réseau.",
        "checkpoint_during_burst": (
            "Red-team : checkpoint imposé pendant la rafale."
        ),
        "pruning_during_burst": (
            "Red-team : pruning imposé pendant la rafale."
        ),
        "drop_proposer_prepare": (
            "Red-team : le proposeur est abattu pendant le prepare."
        ),
        "drop_proposer_commit": (
            "Red-team : le proposeur est abattu pendant le commit."
        ),
    },
}

_HARNESS_ACTION_NARRATIVES = {
    "realistic": (
        "Le harnais referme la boutique proprement : extinction complète, "
        "redémarrage à froid et vérification de l'intégrité des registres."
    ),
    "chaos": (
        "Red-team : extinction complète puis redémarrage à froid, "
        "vérifications d'intégrité renforcées."
    ),
}


def _narrative_for(tool: str, arguments: dict[str, Any], profile: str) -> str:
    if tool == "spawn_users":
        table = _SPAWN_NARRATIVES.get(
            profile, _SPAWN_NARRATIVES["realistic"]
        )
        return table.get(str(arguments.get("profile", "normal")), table["normal"])
    if tool == "mutate_network":
        table = _MUTATION_NARRATIVES.get(
            profile, _MUTATION_NARRATIVES["realistic"]
        )
        return table.get(str(arguments.get("action", "")), _OBSERVATION_NARRATIVES[profile])
    if tool == "trigger_transition":
        table = _TRANSITION_NARRATIVES.get(
            profile, _TRANSITION_NARRATIVES["realistic"]
        )
        return table.get(str(arguments.get("type", "")), _OBSERVATION_NARRATIVES[profile])
    if tool in ("recovery_finalize", "cold_restart", "verify_atomic_rollback"):
        return _HARNESS_ACTION_NARRATIVES.get(profile, _HARNESS_ACTION_NARRATIVES["realistic"])
    return _OBSERVATION_NARRATIVES.get(profile, _OBSERVATION_NARRATIVES["realistic"])


class MockLLM:
    """LLM factice sans réseau : renvoie strictement la directive demandée."""

    def __init__(self, profile: str = "realistic") -> None:
        if profile not in ("realistic", "chaos"):
            raise ValueError("profile doit être realistic ou chaos")
        self.profile = profile
        self.calls = 0

    async def aclose(self) -> None:  # compatibilité avec LLMClient
        return None

    async def complete(self, messages: Sequence[dict[str, str]]) -> str:
        self.calls += 1
        user_content = ""
        for message in reversed(list(messages)):
            if message.get("role") == "user":
                user_content = str(message.get("content", ""))
                break
        match = _DIRECTIVE_PATTERN.search(user_content)
        if match:
            try:
                directive = json.loads(match.group(1))
            except json.JSONDecodeError:
                directive = None
            if isinstance(directive, dict) and isinstance(
                directive.get("tool"), str
            ):
                tool = directive["tool"]
                arguments = directive.get("arguments")
                if not isinstance(arguments, dict):
                    arguments = {}
                # Macro-tour : l'action demandée + une observation d'état
                # (1..5 actions, démonstration du format multi-actions).
                return json.dumps(
                    {
                        "hypothesis": _narrative_for(tool, arguments, self.profile),
                        "actions": [
                            {"tool": tool, "arguments": arguments},
                            {"tool": "get_network_state", "arguments": {}},
                        ],
                        "findings": [],
                    },
                    ensure_ascii=False,
                )
        return json.dumps(
            {
                "hypothesis": _OBSERVATION_NARRATIVES[self.profile],
                "tool": "get_network_state",
                "arguments": {},
                "findings": [],
            },
            ensure_ascii=False,
        )


__all__ = ["MockLLM"]
