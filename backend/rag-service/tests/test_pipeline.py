from __future__ import annotations

import pytest

from pipeline.router import QueryRouter
from pipeline.cypher_generator import CypherQueryGenerator
from pipeline.answer_synthesizer import AnswerSynthesizer


@pytest.mark.asyncio
async def test_query_router_classifies_cve_question():
    router = QueryRouter()
    result = await router.classify("What is CVE-2024-3094?")
    assert result["query_type"] == "factual_lookup"
    assert result["confidence"] >= 0.90


@pytest.mark.asyncio
async def test_query_router_classifies_graph_question():
    router = QueryRouter()
    result = await router.classify("What malware does APT29 use?")
    assert result["query_type"] == "graph_query"
    assert result["confidence"] >= 0.85


@pytest.mark.asyncio
async def test_query_router_classifies_metric_question():
    router = QueryRouter()
    result = await router.classify("What is our current MTTR for incidents?")
    assert result["query_type"] == "metric"
    assert result["confidence"] >= 0.80


@pytest.mark.asyncio
async def test_query_router_classifies_historical_question():
    router = QueryRouter()
    result = await router.classify("How many incidents happened last quarter?")
    assert result["query_type"] == "historical"
    assert result["confidence"] >= 0.75


@pytest.mark.asyncio
async def test_query_router_classifies_open_ended():
    router = QueryRouter()
    result = await router.classify("What are best practices for incident response?")
    assert result["query_type"] == "open_ended"
    assert result["confidence"] >= 0.40


class FakeLLM:
    async def generate(self, prompt: str, system_prompt: str | None = None) -> str:
        return "MATCH (n) RETURN n LIMIT 10"


class FakeSchema:
    async def format_schema_for_prompt(self) -> str:
        return "(:ThreatGroup) [5 nodes] properties: name, origin"


@pytest.mark.asyncio
async def test_cypher_generator_clean_query():
    llm = FakeLLM()
    schema = FakeSchema()
    generator = CypherQueryGenerator(llm, schema)
    query = await generator.generate("test question")
    assert "MATCH" in query
    assert "RETURN" in query


def test_cypher_generator_validation():
    generator = CypherQueryGenerator(FakeLLM(), FakeSchema())
    assert generator._validate("MATCH (n) RETURN n") is True
    assert generator._validate("") is False
    assert generator._validate("RETURN 1") is False
    assert generator._validate("DROP TABLE users") is False


def test_cypher_generator_clean_remove_backticks():
    generator = CypherQueryGenerator(FakeLLM(), FakeSchema())
    result = generator._clean_query("```cypher\nMATCH (n) RETURN n\n```")
    assert result == "MATCH (n) RETURN n"


def test_answer_synthesizer_extract_citations():
    synthsizer = AnswerSynthesizer(FakeLLM())
    results = [
        {"id": "CVE-2024-3094", "description": "Critical vuln", "score": 9.5},
        {"id": "CVE-2024-3095", "description": "Another vuln", "score": 7.5},
    ]
    citations = synthsizer._extract_citations(results)
    assert len(citations) == 2
    assert citations[0].source == "CVE-2024-3094"


def test_answer_synthesizer_confidence():
    synthsizer = AnswerSynthesizer(FakeLLM())
    assert synthsizer._compute_confidence([]) == 0.0
    assert synthsizer._compute_confidence([{"a": 1}]) == 0.70
    assert synthsizer._compute_confidence([{"a": 1}] * 5) == 0.85
    assert synthsizer._compute_confidence([{"a": 1}] * 10) == 0.95
