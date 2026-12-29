"""Tests TDD du client LLM OpenAI-compatible (sans réseau réel)."""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from le_maillon.ai_tester.client import LLMClient, LLMClientError, LLMConfig


def test_llm_config_defaults_and_env_without_leaking_key(monkeypatch):
    monkeypatch.delenv("LLM_BASE_URL", raising=False)
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    monkeypatch.delenv("LLM_MODEL", raising=False)
    config = LLMConfig.from_env()
    assert config.base_url == "http://localhost:11434/v1"
    assert config.model == "gemma4:26b"
    assert config.api_key is None
    assert config.read_timeout == 120.0
    assert config.connect_timeout == 5.0
    assert config.max_retries == 2

    monkeypatch.setenv("LLM_BASE_URL", "http://example.invalid/v1")
    monkeypatch.setenv("LLM_MODEL", "gemma4:test")
    monkeypatch.setenv("LLM_API_KEY", "secret-token-123")
    config = LLMConfig.from_env()
    assert config.base_url == "http://example.invalid/v1"
    assert config.model == "gemma4:test"
    assert config.api_key == "secret-token-123"
    assert "secret-token-123" not in repr(config)
    assert "secret-token-123" not in str(config)


def test_llm_client_uses_timeouts_and_redacts_key():
    config = LLMConfig(
        base_url="http://example.invalid/v1",
        model="gemma4:test",
        api_key="super-secret",
        read_timeout=120.0,
        connect_timeout=5.0,
    )
    client = LLMClient(config)
    assert client.config.read_timeout == 120.0
    assert client.config.connect_timeout == 5.0
    assert "super-secret" not in repr(client)
    asyncio.run(client.aclose())


@pytest.mark.asyncio
async def test_complete_posts_openai_payload_and_extracts_content():
    seen: list[tuple[httpx.Request, dict]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request, json.loads(request.content)))
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": '{"hypothesis":"ok","tool":"get_network_state","arguments":{},"findings":[]}'
                        }
                    }
                ]
            },
        )

    config = LLMConfig(
        base_url="http://llm.test/v1",
        model="gemma4:26b",
        api_key="secret-key",
        read_timeout=42.0,
        connect_timeout=5.0,
    )
    client = LLMClient(config, transport=httpx.MockTransport(handler))
    content = await client.complete(
        [{"role": "system", "content": "sys"}, {"role": "user", "content": "hello"}]
    )
    assert content.startswith('{"hypothesis":"ok"')
    request, payload = seen[0]
    assert request.url.path.endswith("/chat/completions")
    assert request.headers["authorization"] == "Bearer secret-key"
    assert payload["model"] == "gemma4:26b"
    assert payload["messages"][0]["role"] == "system"
    assert payload["stream"] is False
    # Mission C : briding du verbe — max_tokens borné, thinking désactivé.
    assert payload["max_tokens"] == 380
    assert payload["reasoning_effort"] == "none"
    assert client.timeout.read == 42.0
    assert client.timeout.connect == 5.0
    await client.aclose()


@pytest.mark.asyncio
async def test_retries_429_5xx_and_transport_errors_with_backoff():
    calls = {"n": 0}
    sleeps: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            raise httpx.ReadTimeout("timeout", request=request)
        if calls["n"] == 2:
            return httpx.Response(429, json={"error": "rate"})
        if calls["n"] == 3:
            return httpx.Response(503, json={"error": "busy"})
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "{\"ok\":true}"}}]},
        )

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    config = LLMConfig(
        base_url="http://llm.test/v1",
        model="gemma4:26b",
        read_timeout=120.0,
        max_retries=3,
        backoff_base=0.1,
    )
    client = LLMClient(
        config,
        transport=httpx.MockTransport(handler),
        sleep=fake_sleep,
    )
    assert await client.complete([{"role": "user", "content": "x"}]) == '{"ok":true}'
    assert calls["n"] == 4
    assert len(sleeps) == 3
    assert sleeps[0] < sleeps[1] < sleeps[2]
    await client.aclose()


@pytest.mark.asyncio
async def test_non_retryable_4xx_fails_without_retry_and_no_key_leak():
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(400, json={"error": "bad request"})

    config = LLMConfig(
        base_url="http://llm.test/v1",
        model="gemma4:26b",
        api_key="top-secret-key",
    )
    client = LLMClient(config, transport=httpx.MockTransport(handler))
    with pytest.raises(LLMClientError) as excinfo:
        await client.complete([{"role": "user", "content": "x"}])
    assert calls["n"] == 1
    assert "top-secret-key" not in str(excinfo.value)
    assert excinfo.value.retryable is False
    await client.aclose()


@pytest.mark.asyncio
async def test_exhausted_retries_raise_retryable_error_without_key_leak():
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(500, json={"error": "down"})

    async def fake_sleep(delay: float) -> None:
        return None

    config = LLMConfig(
        base_url="http://llm.test/v1",
        model="gemma4:26b",
        api_key="top-secret-key",
        max_retries=2,
        backoff_base=0.01,
    )
    client = LLMClient(
        config,
        transport=httpx.MockTransport(handler),
        sleep=fake_sleep,
    )
    with pytest.raises(LLMClientError) as excinfo:
        await client.complete([{"role": "user", "content": "x"}])
    assert calls["n"] == 3
    assert excinfo.value.retryable is True
    assert "top-secret-key" not in str(excinfo.value)
    await client.aclose()
