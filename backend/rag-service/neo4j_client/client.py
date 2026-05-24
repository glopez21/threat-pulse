from __future__ import annotations

from neo4j import AsyncGraphDatabase, AsyncDriver, AsyncManagedTransaction, Record

from config import settings


class Neo4jClient:
    def __init__(
        self,
        uri: str = settings.NEO4J_URI,
        user: str = settings.NEO4J_USER,
        password: str = settings.NEO4J_PASSWORD,
    ):
        self._driver: AsyncDriver = AsyncGraphDatabase.driver(uri, auth=(user, password))

    async def run_query(self, query: str, params: dict | None = None) -> list[Record]:
        async with self._driver.session() as session:
            result = await session.run(query, params or {})
            records = await result.fetch(1000)
            return records

    async def run_write_query(self, query: str, params: dict | None = None) -> list[Record]:
        async with self._driver.session() as session:
            result = await session.execute_write(
                lambda tx: tx.run(query, params or {}).fetch(1000)
            )
            return result

    async def get_schema(self) -> dict:
        query = """
        CALL db.labels() YIELD label
        WITH collect(label) AS labels
        CALL db.relationshipTypes() YIELD relationshipType
        WITH labels, collect(relationshipType) AS relTypes
        RETURN labels AS node_labels, relTypes AS edge_types
        """
        records = await self.run_query(query)
        if not records:
            return {"node_labels": [], "edge_types": []}

        row = records[0]
        node_labels = list(row.get("node_labels", []))
        edge_types = list(row.get("edge_types", []))

        rel_counts = {}
        for rel in edge_types:
            count_query = (
                f"MATCH ()-[r:{rel}]->() RETURN count(r) AS cnt"
            )
            count_records = await self.run_query(count_query)
            if count_records:
                rel_counts[rel] = count_records[0]["cnt"]

        return {
            "node_labels": node_labels,
            "edge_types": edge_types,
            "relationship_counts": rel_counts,
        }

    async def close(self) -> None:
        await self._driver.close()
