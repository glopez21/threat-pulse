from __future__ import annotations

from neo4j_client.client import Neo4jClient


class Neo4jExecutor:
    def __init__(self, client: Neo4jClient):
        self._client = client

    async def execute(self, query: str) -> list[dict]:
        try:
            records = await self._client.run_query(query)
            return [dict(record) for record in records]
        except Exception as e:
            raise RuntimeError(f"Neo4j query execution failed: {e}") from e
