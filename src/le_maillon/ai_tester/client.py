"""Client HTTP minimal OpenAI-compatible pour Gemma 4 local."""

from __future__ import annotations

import asyncio
import os
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

import httpx

DEFAULT_BASE_URL = "http://localhost:11434/v1"
DEFAULT_MODEL = "gemma4:26b"
DEFAULT_READ_TIMEOUT = 120.0
DEFAULT_CONNECT_TIMEOUT = 5.0
DEFAULT_MAX_RETRIES = 2
DEFAULT_MAX_TOKENS = 380


class LLMClientError(RuntimeError):
    """Échec d'appel LLM, sans jamais exposer la clé API."""

    def __init__(self, message: str, *, retryable: bool = False) -> None:
        super().__init__(message)
        self.retryable = retryable


@dataclass(frozen=True)
class LLMConfig:
    base_url: str = DEFAULT_BASE_URL
    model: str = DEFAULT_MODEL
    api_key: str | None = field(default=None, repr=False)
    read_timeout: float = DEFAULT_READ_TIMEOUT
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT
    max_retries: int = DEFAULT_MAX_RETRIES
    backoff_base: float = 0.5
    max_tokens: int = DEFAULT_MAX_TOKENS
    disable_thinking: bool = True

    def __post_init__(self) -> None:
        if not self.base_url.strip():
            raise ValueError("base_url LLM vide")
        if not self.model.strip():
            raise ValueError("model LLM vide")
        if self.read_timeout <= 0 or self.connect_timeout <= 0:
            raise ValueError("timeouts LLM strictement positifs requis")
        if self.max_retries < 0:
            raise ValueError("max_retries LLM doit être positif ou nul")
        if self.backoff_base < 0:
            raise ValueError("backoff_base LLM doit être positif ou nul")
        if not 1 <= self.max_tokens <= 4096:
            raise ValueError("max_tokens LLM doit être compris entre 1 et 4096")

    @classmethod
    def from_env(cls) -> "LLMConfig":
        api_key = os.environ.get("LLM_API_KEY")
        if api_key == "":
            api_key = None
        return cls(
            base_url=os.environ.get("LLM_BASE_URL") or DEFAULT_BASE_URL,
            model=os.environ.get("LLM_MODEL") or DEFAULT_MODEL,
            api_key=api_key,
        )


class LLMClient:
    """Appelle ``POST /chat/completions`` avec retries bornés."""

    def __init__(
        self,
        config: LLMConfig,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        sleep: Callable[[float], Awaitable[Any]] | None = None,
    ) -> None:
        self.config = config
        self.timeout = httpx.Timeout(
            config.read_timeout, connect=config.connect_timeout
        )
        self._sleep = sleep or asyncio.sleep
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if config.api_key:
            headers["Authorization"] = f"Bearer {config.api_key}"
        self._client = httpx.AsyncClient(
            base_url=config.base_url.rstrip("/") + "/",
            timeout=self.timeout,
            headers=headers,
            transport=transport,
        )

    def __repr__(self) -> str:
        return (
            f"LLMClient(base_url={self.config.base_url!r}, "
            f"model={self.config.model!r})"
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def complete(
        self,
        messages: Sequence[dict[str, str]],
        *,
        temperature: float = 0.2,
    ) -> str:
        payload = {
            "model": self.config.model,
            "messages": [dict(message) for message in messages],
            "stream": False,
            "temperature": temperature,
            # Mission C : bridage du verbe — réponse courte, thinking off si
            # le backend local le supporte (champ ignoré sinon).
            "max_tokens": self.config.max_tokens,
        }
        if self.config.disable_thinking:
            payload["reasoning_effort"] = "none"
        last_error = "échec LLM inconnu"
        attempts = self.config.max_retries + 1
        for attempt in range(attempts):
            try:
                response = await self._client.post(
                    "chat/completions", json=payload
                )
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last_error = f"transport LLM indisponible ({type(exc).__name__})"
                if attempt + 1 < attempts:
                    await self._sleep(
                        self.config.backoff_base * (2**attempt)
                    )
                    continue
                raise LLMClientError(last_error, retryable=True) from exc

            status = response.status_code
            if status == 429 or status >= 500:
                last_error = f"HTTP {status} du serveur LLM"
                if attempt + 1 < attempts:
                    await self._sleep(
                        self.config.backoff_base * (2**attempt)
                    )
                    continue
                raise LLMClientError(last_error, retryable=True)
            if 400 <= status < 500:
                raise LLMClientError(
                    f"HTTP {status} refusé par le serveur LLM",
                    retryable=False,
                )
            if not 200 <= status < 300:
                raise LLMClientError(
                    f"HTTP {status} inattendu du serveur LLM",
                    retryable=False,
                )
            try:
                data = response.json()
                content = data["choices"][0]["message"]["content"]
            except Exception as exc:  # noqa: BLE001 - réponse distante hostile
                raise LLMClientError(
                    "réponse OpenAI-compatible invalide", retryable=False
                ) from exc
            if not isinstance(content, str):
                raise LLMClientError(
                    "contenu de réponse LLM non textuel", retryable=False
                )
            return content
        raise LLMClientError(last_error, retryable=True)


__all__ = [
    "DEFAULT_BASE_URL",
    "DEFAULT_CONNECT_TIMEOUT",
    "DEFAULT_MAX_RETRIES",
    "DEFAULT_MAX_TOKENS",
    "DEFAULT_MODEL",
    "DEFAULT_READ_TIMEOUT",
    "LLMClient",
    "LLMClientError",
    "LLMConfig",
]
