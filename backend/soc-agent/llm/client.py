import json
import logging
from typing import cast

import httpx

from config import settings

logger = logging.getLogger(__name__)


class OllamaClient:
    def __init__(self, base_url: str | None = None, model: str | None = None):
        self.base_url = (base_url or settings.ollama_base_url).rstrip("/")
        self.model = model or settings.ollama_model
        self._client = httpx.AsyncClient(timeout=60.0)

    async def chat(self, messages: list[dict], stream: bool = False) -> dict:
        payload = {
            "model": self.model,
            "messages": messages,
            "stream": stream,
            "options": {"temperature": 0.2, "num_predict": 2048},
        }
        try:
            resp = await self._client.post(
                f"{self.base_url}/api/chat",
                json=payload,
            )
            resp.raise_for_status()
            return cast(dict, resp.json())
        except httpx.TimeoutException:
            logger.error("Ollama request timed out")
            return {
                "error": "Request timed out",
                "message": {"content": "Error: LLM request timed out"},
            }
        except httpx.HTTPStatusError as e:
            logger.error(f"Ollama returned {e.response.status_code}: {e.response.text}")
            return {
                "error": f"HTTP {e.response.status_code}",
                "message": {"content": f"Error: LLM returned {e.response.status_code}"},
            }
        except httpx.RequestError as e:
            logger.error(f"Ollama request failed: {e}")
            return {"error": str(e), "message": {"content": f"Error: LLM unreachable - {e}"}}

    async def stream_chat(self, messages: list[dict]):
        payload = {
            "model": self.model,
            "messages": messages,
            "stream": True,
            "options": {"temperature": 0.2, "num_predict": 2048},
        }
        try:
            async with httpx.AsyncClient(timeout=120.0) as client:
                async with client.stream("POST", f"{self.base_url}/api/chat", json=payload) as resp:
                    resp.raise_for_status()
                    async for line in resp.aiter_lines():
                        if line.strip():
                            try:
                                chunk = json.loads(line)
                                yield chunk
                            except json.JSONDecodeError:
                                continue
        except httpx.TimeoutException:
            yield {"error": "Stream timed out", "done": True}
        except httpx.RequestError as e:
            yield {"error": str(e), "done": True}

    async def close(self):
        await self._client.aclose()
