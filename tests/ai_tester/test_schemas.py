"""Tests TDD des schémas JSON stricts du banc Gemma 4."""

from __future__ import annotations

import json

import pytest

from le_maillon.ai_tester.schemas import (
    DirectiveValidationError,
    Finding,
    LLMResponse,
    parse_llm_response,
)


def _payload(tool: str, arguments: dict, *, findings: list | None = None) -> dict:
    return {
        "hypothesis": "Un événement humain plausible se produit sur le territoire.",
        "tool": tool,
        "arguments": arguments,
        "findings": findings or [],
    }


def _raw(tool: str, arguments: dict, *, findings: list | None = None) -> str:
    return json.dumps(_payload(tool, arguments, findings=findings), ensure_ascii=False)


def test_valid_directives_for_all_tools_parse_with_strict_arguments():
    parsed = parse_llm_response(_raw("get_network_state", {}))
    assert parsed.tool == "get_network_state"
    assert parsed.response.hypothesis.startswith("Un événement")
    assert parsed.args.model_dump() == {}

    parsed = parse_llm_response(
        _raw("spawn_users", {"count": 25, "profile": "normal"})
    )
    assert parsed.tool == "spawn_users"
    assert parsed.args.count == 25
    assert parsed.args.profile == "normal"

    parsed = parse_llm_response(
        _raw(
            "mutate_network",
            {"action": "inject_latency", "target_node": "rpi-04", "latency_ms": 750},
        )
    )
    assert parsed.args.latency_ms == 750

    parsed = parse_llm_response(
        _raw(
            "mutate_network",
            {"action": "clear_latency", "target_node": "rpi-04"},
        )
    )
    assert parsed.args.latency_ms is None

    for transition in (
        "load_spike",
        "checkpoint_during_burst",
        "pruning_during_burst",
        "drop_proposer_prepare",
        "drop_proposer_commit",
    ):
        parsed = parse_llm_response(
            _raw("trigger_transition", {"type": transition})
        )
        assert parsed.args.type == transition


def test_findings_are_strict_and_typed():
    finding = {
        "severity": "major",
        "title": "Ralentissement du consensus",
        "detail": "La latence du bloc augmente sous rafale.",
        "recommendation": "Surveiller la file de propositions.",
    }
    parsed = parse_llm_response(
        _raw("get_network_state", {}, findings=[finding])
    )
    assert len(parsed.response.findings) == 1
    assert parsed.response.findings[0].severity == "major"
    with pytest.raises(Exception):
        Finding(
            severity="urgent",
            title="x",
            detail="y",
            recommendation="z",
        )
    with pytest.raises(Exception):
        Finding(
            severity="minor",
            title="",
            detail="y",
            recommendation="z",
        )


@pytest.mark.parametrize(
    "raw",
    [
        "not-json",
        "[]",
        json.dumps({"hypothesis": "x", "tool": "get_network_state"}),
        json.dumps(
            {
                "hypothesis": "x",
                "tool": "get_network_state",
                "arguments": {},
                "findings": [],
                "extra": 1,
            }
        ),
        _raw("unknown_tool", {}),
        _raw("get_network_state", {"unexpected": 1}),
    ],
)
def test_invalid_envelope_or_arguments_rejected(raw):
    with pytest.raises(DirectiveValidationError):
        parse_llm_response(raw)


@pytest.mark.parametrize(
    "arguments",
    [
        {"count": 0, "profile": "normal"},
        {"count": 1001, "profile": "normal"},
        {"count": True, "profile": "normal"},
        {"count": 10, "profile": "turbo"},
        {"count": 10, "profile": "normal", "extra": 1},
    ],
)
def test_spawn_users_bounds_and_extra_fields_rejected(arguments):
    with pytest.raises(DirectiveValidationError):
        parse_llm_response(_raw("spawn_users", arguments))


@pytest.mark.parametrize(
    "arguments",
    [
        {"action": "stop_node", "target_node": "rpi-11"},
        {"action": "stop_node", "target_node": "node-1"},
        {"action": "stop_node", "target_node": "rpi-01", "latency_ms": 10},
        {"action": "inject_latency", "target_node": "rpi-01"},
        {"action": "inject_latency", "target_node": "rpi-01", "latency_ms": 0},
        {"action": "inject_latency", "target_node": "rpi-01", "latency_ms": 60001},
        {"action": "inject_latency", "target_node": "rpi-01", "latency_ms": True},
        {"action": "heal_partition", "target_node": "rpi-01", "latency_ms": 5},
        {"action": "nonsense", "target_node": "rpi-01"},
    ],
)
def test_mutate_network_bounds_and_action_specific_latency(arguments):
    with pytest.raises(DirectiveValidationError):
        parse_llm_response(_raw("mutate_network", arguments))


def test_trigger_transition_rejects_unknown_type_and_extra_args():
    with pytest.raises(DirectiveValidationError):
        parse_llm_response(_raw("trigger_transition", {"type": "boom"}))
    with pytest.raises(DirectiveValidationError):
        parse_llm_response(
            _raw("trigger_transition", {"type": "load_spike", "x": 1})
        )


# --- Mission C : macro-tours de 1 à 5 actions --------------------------------


def _payload_actions(actions: list[dict], *, findings: list | None = None) -> dict:
    return {
        "hypothesis": "Séquence de pilotage en un seul tour.",
        "actions": actions,
        "findings": findings or [],
    }


def test_multi_action_turn_1_to_5_parses_in_order():
    payload = _payload_actions(
        [
            {"tool": "get_network_state", "arguments": {}},
            {
                "tool": "spawn_users",
                "arguments": {"count": 5, "profile": "normal"},
            },
            {
                "tool": "mutate_network",
                "arguments": {"action": "stop_node", "target_node": "rpi-02"},
            },
            {
                "tool": "trigger_transition",
                "arguments": {"type": "load_spike"},
            },
            {"tool": "get_network_state", "arguments": {}},
        ]
    )
    parsed = parse_llm_response(json.dumps(payload, ensure_ascii=False))
    actions = parsed.actions_list()
    assert [outil for outil, _ in actions] == [
        "get_network_state",
        "spawn_users",
        "mutate_network",
        "trigger_transition",
        "get_network_state",
    ]
    assert actions[1][1].count == 5


def test_multi_action_rejects_0_and_6_actions():
    vide = _payload_actions([])
    with pytest.raises(DirectiveValidationError):
        parse_llm_response(json.dumps(vide))

    six = _payload_actions(
        [{"tool": "get_network_state", "arguments": {}} for _ in range(6)]
    )
    with pytest.raises(DirectiveValidationError):
        parse_llm_response(json.dumps(six))


def test_multi_action_validates_each_action_strictly():
    outil_inconnu = _payload_actions(
        [{"tool": "outil_inconnu", "arguments": {}}]
    )
    with pytest.raises(DirectiveValidationError):
        parse_llm_response(json.dumps(outil_inconnu))

    borne_depasse = _payload_actions(
        [
            {"tool": "get_network_state", "arguments": {}},
            {
                "tool": "spawn_users",
                "arguments": {"count": 1001, "profile": "normal"},
            },
        ]
    )
    with pytest.raises(DirectiveValidationError):
        parse_llm_response(json.dumps(borne_depasse))

    champ_interdit = _payload_actions(
        [
            {
                "tool": "trigger_transition",
                "arguments": {"type": "load_spike", "context": "x"},
            }
        ]
    )
    with pytest.raises(DirectiveValidationError):
        parse_llm_response(json.dumps(champ_interdit))


def test_single_action_format_still_supported_with_actions_list():
    parsed = parse_llm_response(_raw("get_network_state", {}))
    actions = parsed.actions_list()
    assert [outil for outil, _ in actions] == ["get_network_state"]


def test_llm_response_model_forbids_unknown_and_empty_hypothesis():
    with pytest.raises(Exception):
        LLMResponse(
            hypothesis="",
            tool="get_network_state",
            arguments={},
            findings=[],
        )


# --- Extraction JSON robuste (correctif run réel) ----------------------------


def test_extracts_json_from_prose_and_fenced_block():
    payload = _payload("get_network_state", {})
    raw = (
        "Voici mon analyse du tour :\n```json\n"
        + json.dumps(payload, ensure_ascii=False)
        + "\n```\nCeci conclut mon observation."
    )
    parsed = parse_llm_response(raw)
    assert parsed.tool == "get_network_state"
    assert parsed.response.hypothesis.startswith("Un événement")


def test_extracts_bare_object_surrounded_by_prose():
    raw = (
        "Hypothèse humaine plausible. "
        + _raw("spawn_users", {"count": 10, "profile": "normal"})
        + " — fin de l'explication."
    )
    parsed = parse_llm_response(raw)
    assert parsed.tool == "spawn_users"
    assert parsed.args.count == 10


def test_object_with_braces_and_escaped_quotes_in_strings():
    raw = json.dumps(
        {
            "hypothesis": 'Texte avec accolades { } et guillemet " échappé.',
            "tool": "get_network_state",
            "arguments": {},
            "findings": [],
        },
        ensure_ascii=False,
    )
    parsed = parse_llm_response(raw)
    assert "{" in parsed.response.hypothesis
    assert '"' in parsed.response.hypothesis


def test_no_json_object_raises_clear_error():
    with pytest.raises(DirectiveValidationError, match="JSON"):
        parse_llm_response("aucun objet JSON dans cette prose")


def test_two_unbalanced_objects_raises_clear_error():
    with pytest.raises(DirectiveValidationError, match="JSON"):
        parse_llm_response('{"a": 1 {"b": 2}')


def test_trigger_transition_with_forbidden_fields_still_rejected():
    raw = json.dumps(
        {
            "hypothesis": "Tentative d'ajout de champs interdits.",
            "tool": "trigger_transition",
            "arguments": {
                "type": "load_spike",
                "target_users": 10,
                "context": "fenêtre",
            },
            "findings": [],
        },
        ensure_ascii=False,
    )
    with pytest.raises(DirectiveValidationError):
        parse_llm_response(raw)
