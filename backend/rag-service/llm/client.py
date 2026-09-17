from __future__ import annotations

import json
from collections.abc import AsyncGenerator
from typing import Any, cast

import httpx

from config import settings


class OllamaClient:
    def __init__(
        self, base_url: str = settings.OLLAMA_BASE_URL, model: str = settings.OLLAMA_MODEL
    ):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self._client = httpx.AsyncClient(base_url=self.base_url, timeout=60.0)

    async def chat(self, messages: list[dict], stream: bool = False) -> dict[Any, Any] | str:
        payload = {
            "model": self.model,
            "messages": messages,
            "stream": stream,
            "options": {
                "temperature": settings.TEMPERATURE,
                "num_predict": settings.MAX_TOKENS,
            },
        }
        response = await self._client.post("/api/chat", json=payload)
        response.raise_for_status()

        if stream:
            return response.text

        data = response.json()
        return cast("dict[Any, Any]", data)

    async def generate(self, prompt: str, system_prompt: str | None = None) -> str:
        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})

        data = await self.chat(messages, stream=False)
        assert isinstance(data, dict)
        return cast(str, data["message"]["content"])

    async def stream_chat(self, messages: list[dict]) -> AsyncGenerator[str]:
        payload = {
            "model": self.model,
            "messages": messages,
            "stream": True,
            "options": {
                "temperature": settings.TEMPERATURE,
                "num_predict": settings.MAX_TOKENS,
            },
        }
        async with self._client.stream("POST", "/api/chat", json=payload) as response:
            response.raise_for_status()
            async for line in response.aiter_lines():
                if line.strip():
                    chunk = json.loads(line)
                    if "message" in chunk and "content" in chunk["message"]:
                        yield chunk["message"]["content"]

    async def close(self) -> None:
        await self._client.aclose()
