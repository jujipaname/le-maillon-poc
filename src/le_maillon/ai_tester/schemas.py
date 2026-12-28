"""Schémas Pydantic stricts des directives JSON du banc Gemma 4."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Literal, Mapping

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

ToolName = Literal[
    "get_network_state",
    "spawn_users",
    "mutate_network",
    "trigger_transition",
]
Severity = Literal["minor", "major", "critical"]
SpawnProfile = Literal["normal", "burst", "micro", "lock_reconversion"]
MutationAction = Literal[
    "stop_node",
    "start_node",
    "inject_latency",
    "clear_latency",
    "partition",
    "heal_partition",
    "equivocation",
]
TransitionType = Literal[
    "load_spike",
    "checkpoint_during_burst",
    "pruning_during_burst",
    "drop_proposer_prepare",
    "drop_proposer_commit",
]

NODE_ID_PATTERN = r"^rpi-(?:0[1-9]|10)$"
LATENCY_MIN_MS = 1
LATENCY_MAX_MS = 60_000


class DirectiveValidationError(ValueError):
    """Directive LLM invalide : JSON, schéma, outil, arguments ou bornes."""


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Finding(_StrictModel):
    severity: Severity
    title: str = Field(min_length=1, max_length=300)
    detail: str = Field(min_length=1, max_length=4000)
    recommendation: str = Field(min_length=1, max_length=2000)

    @field_validator("title", "detail", "recommendation")
    @classmethod
    def _non_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("un champ de finding ne peut pas être vide")
        return value


class LLMResponse(_StrictModel):
    hypothesis: str = Field(min_length=1, max_length=4000)
    tool: ToolName
    arguments: dict[str, Any]
    findings: list[Finding] = Field(max_length=20)

    @field_validator("hypothesis")
    @classmethod
    def _non_blank_hypothesis(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("hypothesis ne peut pas être vide")
        return value


class GetNetworkStateArgs(_StrictModel):
    pass


class SpawnUsersArgs(_StrictModel):
    count: int = Field(ge=1, le=1000)
    profile: SpawnProfile

    @field_validator("count", mode="before")
    @classmethod
    def _reject_bool_count(cls, value: Any) -> Any:
        if isinstance(value, bool):
            raise ValueError("count doit être un entier, pas un booléen")
        return value


class MutateNetworkArgs(_StrictModel):
    action: MutationAction
    target_node: str = Field(pattern=NODE_ID_PATTERN)
    latency_ms: int | None = Field(
        default=None, ge=LATENCY_MIN_MS, le=LATENCY_MAX_MS
    )

    @field_validator("latency_ms", mode="before")
    @classmethod
    def _reject_bool_latency(cls, value: Any) -> Any:
        if isinstance(value, bool):
            raise ValueError("latency_ms doit être un entier, pas un booléen")
        return value

    @model_validator(mode="after")
    def _validate_latency_usage(self) -> "MutateNetworkArgs":
        if self.action == "inject_latency":
            if self.latency_ms is None:
                raise ValueError(
                    "latency_ms est obligatoire pour inject_latency"
                )
        elif self.latency_ms is not None:
            raise ValueError(
                "latency_ms est autorisé uniquement pour inject_latency"
            )
        return self


class TriggerTransitionArgs(_StrictModel):
    type: TransitionType


_ARGUMENT_MODELS: dict[str, type[BaseModel]] = {
    "get_network_state": GetNetworkStateArgs,
    "spawn_users": SpawnUsersArgs,
    "mutate_network": MutateNetworkArgs,
    "trigger_transition": TriggerTransitionArgs,
}


@dataclass(frozen=True)
class ParsedDirective:
    """Directive LLM validée avant toute exécution."""

    response: LLMResponse
    args: BaseModel

    @property
    def tool(self) -> str:
        return self.response.tool

    @property
    def findings(self) -> list[Finding]:
        return self.response.findings

    def arguments_dict(self) -> dict[str, Any]:
        return self.args.model_dump(exclude_none=True)


def _extract_first_json_object(text: str) -> str:
    """Extrait strictement le premier objet JSON d'une réponse textuelle.

    Analyse un objet équilibré en respectant chaînes et échappements (aucune
    expression régulière naïve sur ``{...}``, aucune exécution de contenu) :
    le bloc ```` ```json ```` ou un objet brut encadré de prose sont acceptés,
    et le premier objet équilibré est renvoyé tel quel pour validation.
    """
    start = text.find("{")
    if start < 0:
        raise DirectiveValidationError(
            "JSON invalide: aucun objet JSON trouvé dans la réponse"
        )
    depth = 0
    in_string = False
    escaped = False
    for index in range(start, len(text)):
        char = text[index]
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[start : index + 1]
    raise DirectiveValidationError(
        "JSON invalide: objet JSON non équilibré (accolades non fermées)"
    )


def parse_llm_response(raw: str | Mapping[str, Any]) -> ParsedDirective:
    """Parse et valide strictement une réponse LLM complète."""
    if isinstance(raw, Mapping):
        payload: Any = dict(raw)
    elif isinstance(raw, str):
        if not raw.strip():
            raise DirectiveValidationError("réponse LLM vide")
        try:
            payload = json.loads(_extract_first_json_object(raw))
        except json.JSONDecodeError as exc:
            raise DirectiveValidationError(
                f"JSON invalide: {exc.msg}"
            ) from exc
    else:
        raise DirectiveValidationError("réponse LLM textuelle attendue")

    if not isinstance(payload, dict):
        raise DirectiveValidationError("la réponse LLM doit être un objet JSON")

    try:
        response = LLMResponse.model_validate(payload)
    except ValidationError as exc:
        raise DirectiveValidationError(
            f"enveloppe de directive invalide: {exc}"
        ) from exc

    model = _ARGUMENT_MODELS.get(response.tool)
    if model is None:
        raise DirectiveValidationError(f"outil inconnu: {response.tool!r}")
    try:
        args = model.model_validate(response.arguments)
    except ValidationError as exc:
        raise DirectiveValidationError(
            f"arguments invalides pour {response.tool}: {exc}"
        ) from exc

    return ParsedDirective(response=response, args=args)


__all__ = [
    "DirectiveValidationError",
    "Finding",
    "GetNetworkStateArgs",
    "LLMResponse",
    "MutateNetworkArgs",
    "ParsedDirective",
    "SpawnUsersArgs",
    "TriggerTransitionArgs",
    "_extract_first_json_object",
    "parse_llm_response",
]
