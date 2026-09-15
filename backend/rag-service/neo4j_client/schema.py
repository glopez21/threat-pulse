from __future__ import annotations

from neo4j_client.client import Neo4jClient


class SchemaProvider:
    def __init__(self, client: Neo4jClient):
        self._client = client

    async def get_graph_schema(self) -> dict:
        schema = await self._client.get_schema()

        node_details = []
        for label in schema["node_labels"]:
            prop_query = f"""
            MATCH (n:{label})
            WITH n LIMIT 100
            UNWIND keys(n) AS prop
            RETURN prop, count(*) AS freq
            ORDER BY freq DESC
            """
            try:
                records = await self._client.run_query(prop_query)
            except Exception:
                records = []

            properties = {}
            for rec in records:
                properties[rec["prop"]] = rec["freq"]

            count_query = f"MATCH (n:{label}) RETURN count(n) AS cnt"
            try:
                count_records = await self._client.run_query(count_query)
                count = count_records[0]["cnt"] if count_records else 0
            except Exception:
                count = 0

            node_details.append(
                {
                    "label": label,
                    "count": count,
                    "properties": properties,
                }
            )

        return {
            "node_labels": schema["node_labels"],
            "edge_types": schema["edge_types"],
            "relationship_counts": schema["relationship_counts"],
            "node_details": node_details,
        }

    async def format_schema_for_prompt(self) -> str:
        schema = await self.get_graph_schema()

        lines = ["Graph Schema:", "---"]
        for node in schema["node_details"]:
            props = ", ".join(node["properties"].keys())
            lines.append(f"(:{node['label']})  [{node['count']} nodes]  properties: {props}")

        lines.append("")
        lines.append("Relationships:")
        for rel_type, count in schema["relationship_counts"].items():
            lines.append(f"  - [:${rel_type}]  [{count} relationships]")

        return "\n".join(lines)
