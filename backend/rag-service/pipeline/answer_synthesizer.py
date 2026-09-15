from __future__ import annotations

import json
import time

from api.schemas import AskResponse, Citation
from llm.client import OllamaClient


class AnswerSynthesizer:
    def __init__(self, llm: OllamaClient):
        self._llm = llm

    async def synthesize(
        self,
        question: str,
        cypher_results: list[dict],
        cypher_query: str | None = None,
    ) -> AskResponse:
        start = time.monotonic()

        results_json = json.dumps(cypher_results, indent=2, default=str)
        citations = self._extract_citations(cypher_results)

        prompt_path = "prompts/answer_synthesis.txt"
        try:
            with open(prompt_path) as f:
                system_prompt = f.read()
        except FileNotFoundError:
            system_prompt = self._default_system_prompt()

        system_prompt = system_prompt.replace("{results}", results_json)
        system_prompt = system_prompt.replace("{question}", question)

        user_prompt = f"Question: {question}\n\nQuery Results:\n{results_json}\n\nProvide a clear, concise answer."  # noqa: E501

        answer = await self._llm.generate(user_prompt, system_prompt=system_prompt)

        elapsed = int((time.monotonic() - start) * 1000)

        confidence = self._compute_confidence(cypher_results)

        return AskResponse(
            answer=answer,
            citations=citations,
            cypher_query=cypher_query,
            processing_time_ms=elapsed,
            confidence=confidence,
        )

    def _extract_citations(self, results: list[dict]) -> list[Citation]:
        citations = []
        seen = set()
        for row in results[:10]:
            for key, val in row.items():
                if val and isinstance(val, str) and len(val) > 10:
                    source = str(row.get("id", row.get("name", row.get("source", key))))
                    if source not in seen:
                        seen.add(source)
                        citations.append(
                            Citation(
                                source=source,
                                content=str(val)[:500],
                                score=1.0,
                            )
                        )
        return citations

    def _compute_confidence(self, results: list[dict]) -> float:
        if not results:
            return 0.0
        if len(results) >= 10:
            return 0.95
        if len(results) >= 5:
            return 0.85
        if len(results) >= 1:
            return 0.70
        return 0.0

    def _default_system_prompt(self) -> str:
        return """You are a threat intelligence analyst. Synthesize answers from graph query results.

Results from querying the threat intelligence graph are provided in JSON.
Answer the user's question based on these results.

Guidelines:
- Be concise and factual
- Only use information present in the results
- If the results are empty or don't answer the question, say so clearly
- Mention relevant entities, relationships, and indicators
- Include threat group names, malware names, CVEs, and IOCs when present
"""
