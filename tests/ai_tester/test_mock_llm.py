"""Tests TDD du mock LLM déterministe du banc Gemma 4."""

from __future__ import annotations

import inspect

import pytest

import le_maillon.ai_tester.mock_llm as mock_llm_module
from le_maillon.ai_tester.mock_llm import MockLLM
from le_maillon.ai_tester.schemas import parse_llm_response


def _directive_message(tool: str, arguments: dict) -> dict:
    import json

    return {
        "role": "user",
        "content": "État réseau compact: {}\nDirective obligatoire: "
        + json.dumps({"tool": tool, "arguments": arguments}, ensure_ascii=False),
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("profile", ["realistic", "chaos"])
async def test_mock_answers_directive_deterministically_and_strictly(profile):
    mock = MockLLM(profile=profile)
    message = _directive_message("spawn_users", {"count": 25, "profile": "normal"})
    first = await mock.complete([{"role": "system", "content": "sys"}, message])
    second = await mock.complete([{"role": "system", "content": "sys"}, message])
    assert first == second, "le mock doit être déterministe"
    parsed = parse_llm_response(first)
    assert parsed.tool == "spawn_users"
    assert parsed.args.count == 25
    assert parsed.args.profile == "normal"
    assert parsed.response.hypothesis.strip()
    assert isinstance(parsed.findings, list)


@pytest.mark.asyncio
@pytest.mark.parametrize("profile", ["realistic", "chaos"])
async def test_mock_covers_all_tools_and_transitions(profile):
    mock = MockLLM(profile=profile)
    cases = [
        ("get_network_state", {}),
        (
            "mutate_network",
            {"action": "stop_node", "target_node": "rpi-02"},
        ),
        (
            "mutate_network",
            {"action": "heal_partition", "target_node": "rpi-02"},
        ),
        (
            "mutate_network",
            {"action": "inject_latency", "target_node": "rpi-03", "latency_ms": 300},
        ),
        (
            "mutate_network",
            {"action": "clear_latency", "target_node": "rpi-03"},
        ),
        (
            "mutate_network",
            {"action": "equivocation", "target_node": "rpi-01"},
        ),
        (
            "trigger_transition",
            {"type": "drop_proposer_prepare"},
        ),
        (
            "trigger_transition",
            {"type": "checkpoint_during_burst"},
        ),
    ]
    for tool, arguments in cases:
        raw = await mock.complete([_directive_message(tool, arguments)])
        parsed = parse_llm_response(raw)
        assert parsed.tool == tool
        assert parsed.args.model_dump(exclude_none=True) == arguments


@pytest.mark.asyncio
async def test_mock_observation_without_directive():
    mock = MockLLM(profile="realistic")
    raw = await mock.complete(
        [{"role": "user", "content": "État réseau compact: {\"height\": 3}"}]
    )
    parsed = parse_llm_response(raw)
    assert parsed.tool == "get_network_state"


@pytest.mark.asyncio
async def test_mock_narratives_are_profile_specific_french():
    realistic = await MockLLM(profile="realistic").complete(
        [_directive_message("spawn_users", {"count": 10, "profile": "normal"})]
    )
    chaos = await MockLLM(profile="chaos").complete(
        [_directive_message("spawn_users", {"count": 10, "profile": "normal"})]
    )
    assert realistic != chaos


def test_mock_never_touches_network_stack():
    source = inspect.getsource(mock_llm_module)
    assert "httpx" not in source
    assert "AsyncClient" not in source
