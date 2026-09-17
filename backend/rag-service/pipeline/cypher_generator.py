from __future__ import annotations

import re

from llm.client import OllamaClient
from neo4j_client.schema import SchemaProvider


class CypherQueryGenerator:
    def __init__(self, llm: OllamaClient, schema_provider: SchemaProvider):
        self._llm = llm
        self._schema_provider = schema_provider

    async def generate(self, question: str, schema: dict | None = None) -> str:
        if schema is None:
            schema_text = await self._schema_provider.format_schema_for_prompt()
        else:
            schema_text = str(schema)

        prompt_path = "prompts/cypher_generation.txt"
        try:
            with open(prompt_path) as f:
                system_prompt = f.read()
        except FileNotFoundError:
            system_prompt = self._default_system_prompt()

        system_prompt = system_prompt.replace("{schema}", schema_text)

        user_prompt = f"Natural language question: {question}\n\nGenerate only the Cypher query with no explanation."  # noqa: E501

        raw_query = await self._llm.generate(user_prompt, system_prompt=system_prompt)

        cypher = self._clean_query(raw_query)

        if not self._validate(cypher):
            raise ValueError(f"Generated query failed validation: {cypher}")

        return cypher

    def _clean_query(self, raw: str) -> str:
        raw = raw.strip()
        if raw.startswith("```cypher"):
            raw = raw[len("```cypher") :]
        elif raw.startswith("```"):
            raw = raw[len("```") :]
        if raw.endswith("```"):
            raw = raw[:-3]
        return raw.strip()

    def _validate(self, query: str) -> bool:
        if not query:
            return False

        forbidden = ["DROP", "DELETE", "CREATE", "SET", "REMOVE", "MERGE"]
        upper = query.upper()
        for kw in forbidden:
            if re.search(rf"\b{kw}\b", upper):
                return False

        if not re.search(r"\bMATCH\b", upper) and not re.search(r"\bCALL\b", upper):
            return False

        return True

    def _default_system_prompt(self) -> str:
        return """You are a Cypher query generator for a Neo4j threat intelligence graph.
{schema}

Rules:
- Generate read-only Cypher (MATCH, RETURN, WHERE, WITH only)
- Never use CREATE, DELETE, SET, MERGE, REMOVE, DROP
- Use parameterized syntax where possible
- Return concise results (LIMIT when appropriate)
- Match node labels and relationship types exactly as shown

Examples:
Question: What malware is associated with APT29?
MATCH (g:ThreatGroup {{name: 'APT29'}})-[:USES]->(m:Malware) RETURN m.name, m.type LIMIT 20

Question: Find all CVEs with critical severity in 2024
MATCH (c:CVE) WHERE c.severity = 'CRITICAL' AND c.year = '2024' RETURN c.id, c.description, c.cvss_score LIMIT 50
"""
