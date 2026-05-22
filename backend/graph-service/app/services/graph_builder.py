import asyncio
import json
import logging
from datetime import UTC, datetime

import redis.asyncio as redis
from neo4j import AsyncDriver, AsyncGraphDatabase

from app.core.config import settings

logger = logging.getLogger(__name__)


class GraphBuilder:
    def __init__(self):
        self.driver: AsyncDriver | None = None
        self.redis_client: redis.Redis | None = None
        self.pubsub: redis.client.PubSub | None = None
        self._running = False
        self._task: asyncio.Task | None = None

    async def connect(self) -> None:
        try:
            self.driver = AsyncGraphDatabase.driver(
                settings.neo4j_uri,
                auth=(settings.neo4j_user, settings.neo4j_password),
            )
            await self.driver.verify_connectivity()
            logger.info("Connected to Neo4j at %s", settings.neo4j_uri)

            async with self.driver.session() as session:
                await session.run(
                    "CREATE CONSTRAINT IF NOT EXISTS FOR (n:Node) REQUIRE n.id IS UNIQUE"
                )
        except Exception as e:
            logger.error("Failed to connect to Neo4j: %s", e)
            self.driver = None

        try:
            self.redis_client = redis.from_url(
                settings.redis_url, encoding="utf-8", decode_responses=True
            )
            await self.redis_client.ping()
            logger.info("Connected to Redis for graph subscription")
        except Exception as e:
            logger.error("Failed to connect to Redis: %s", e)

    async def disconnect(self) -> None:
        self._running = False
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        if self.pubsub:
            await self.pubsub.close()
        if self.redis_client:
            await self.redis_client.close()
        if self.driver:
            await self.driver.close()
        logger.info("Disconnected from Neo4j and Redis")

    async def upsert_node(self, node_id: str, labels: list[str], properties: dict) -> None:
        if not self.driver:
            return
        try:
            async with self.driver.session() as session:
                await session.run(
                    """
                    MERGE (n:Node {id: $id})
                    SET n += $properties,
                        n.updated_at = $now
                    FOREACH (label IN $labels |
                        CALL apoc.create.addLabels(n, [label]) YIELD node AS _
                    )
                    """,
                    id=node_id,
                    labels=labels,
                    properties=properties,
                    now=datetime.now(UTC).isoformat(),
                )
        except Exception as e:
            logger.warning(
                "Failed to upsert node %s (apoc may be unavailable, using fallback): %s", node_id, e
            )
            try:
                async with self.driver.session() as session:
                    await session.run(
                        """
                        MERGE (n:Node {id: $id})
                        SET n += $properties,
                            n.updated_at = $now
                        """,
                        id=node_id,
                        properties=properties,
                        now=datetime.now(UTC).isoformat(),
                    )
            except Exception as e2:
                logger.error("Failed to upsert node %s: %s", node_id, e2)

    async def upsert_edge(
        self, source_id: str, target_id: str, rel_type: str, properties: dict | None = None
    ) -> None:
        if not self.driver:
            return
        try:
            async with self.driver.session() as session:
                query = (
                    f"""
                    MATCH (a:Node {{id: $source}})
                    MATCH (b:Node {{id: $target}})
                    MERGE (a)-[r:{rel_type}]->(b)
                    """
                )
                if properties:
                    query += " SET r += $properties"
                await session.run(
                    query, source=source_id, target=target_id, properties=properties or {}
                )
        except Exception as e:
            logger.error("Failed to upsert edge %s->%s: %s", source_id, target_id, e)

    async def _handle_siem_event(self, message: str) -> None:
        try:
            event = json.loads(message)
            event_id = str(event.get("id"))
            source_ip = event.get("source_ip")
            dest_ip = event.get("dest_ip")
            host = event.get("host")
            user = event.get("user")
            process = event.get("process_name")
            event_type = event.get("event_type", "unknown")
            severity = event.get("severity", "info")
            timestamp = event.get("timestamp", datetime.now(UTC).isoformat())

            if event_id:
                node_props = {
                    "event_type": event_type,
                    "severity": severity,
                    "timestamp": timestamp,
                }
                if source_ip:
                    node_props["source_ip"] = source_ip
                if dest_ip:
                    node_props["dest_ip"] = dest_ip
                await self.upsert_node(f"event:{event_id}", ["Event"], node_props)

            if source_ip:
                await self.upsert_node(
                    f"ip:{source_ip}",
                    ["IP", "SourceIP"],
                    {"address": source_ip, "first_seen": timestamp},
                )
                await self.upsert_edge(f"event:{event_id}", f"ip:{source_ip}", "FROM_SOURCE")
                if dest_ip:
                    await self.upsert_node(
                        f"ip:{dest_ip}",
                        ["IP", "DestIP"],
                        {"address": dest_ip, "first_seen": timestamp},
                    )
                    await self.upsert_edge(f"ip:{source_ip}", f"ip:{dest_ip}", "CONNECTS_TO")

            if host:
                await self.upsert_node(
                    f"host:{host}", ["Host"], {"name": host, "first_seen": timestamp}
                )
                if source_ip:
                    await self.upsert_edge(f"ip:{source_ip}", f"host:{host}", "ASSOCIATED_WITH")

            if user:
                await self.upsert_node(
                    f"user:{user}", ["User"], {"name": user, "first_seen": timestamp}
                )
                if host:
                    await self.upsert_edge(f"user:{user}", f"host:{host}", "LOGGED_INTO")

            if process:
                await self.upsert_node(
                    f"process:{process}", ["Process"], {"name": process, "first_seen": timestamp}
                )
                if host:
                    await self.upsert_edge(f"host:{host}", f"process:{process}", "RUNS")

        except json.JSONDecodeError as e:
            logger.error("Invalid JSON in siem:events message: %s", e)
        except Exception as e:
            logger.error("Error handling siem event for graph: %s", e)

    async def _handle_threat_hit(self, message: str) -> None:
        try:
            hit = json.loads(message)
            observable = hit.get("observable")
            observable_type = hit.get("observable_type", "unknown")
            malicious = hit.get("malicious", False)
            confidence = hit.get("confidence", 0)
            threat_names = hit.get("threat_names", [])
            event_id = hit.get("event_id")
            timestamp = datetime.now(UTC).isoformat()

            if not observable:
                return

            node_id = f"{observable_type}:{observable}"
            await self.upsert_node(
                node_id,
                [observable_type.upper(), "Threat"],
                {
                    "value": observable,
                    "malicious": malicious,
                    "confidence": confidence,
                    "threat_names": ",".join(threat_names) if threat_names else "",
                    "first_seen": timestamp,
                },
            )

            if event_id:
                await self.upsert_edge(
                    f"event:{event_id}",
                    node_id,
                    "TRIGGERED_THREAT",
                    {"confidence": confidence, "malicious": malicious},
                )

            logger.info(
                "Added threat node to graph: %s (%s, confidence=%s)",
                observable,
                observable_type,
                confidence,
            )

        except json.JSONDecodeError as e:
            logger.error("Invalid JSON in threatintel:hits message: %s", e)
        except Exception as e:
            logger.error("Error handling threat hit for graph: %s", e)

    async def _subscribe(self) -> None:
        channels = [settings.redis_channel_siem_events, settings.redis_channel_threatintel_hits]

        self.pubsub = self.redis_client.pubsub()
        await self.pubsub.subscribe(*channels)
        logger.info("Subscribed to channels: %s", channels)

        self._running = True
        while self._running:
            try:
                msg = await self.pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)
                if msg:
                    channel = msg.get("channel")
                    data = msg.get("data")
                    if channel and data:
                        if channel == settings.redis_channel_siem_events:
                            await self._handle_siem_event(data)
                        elif channel == settings.redis_channel_threatintel_hits:
                            await self._handle_threat_hit(data)
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error("Error in graph subscribe loop: %s", e)
                await asyncio.sleep(1)

    async def start(self) -> None:
        if self._task and not self._task.done():
            logger.warning("Graph builder already running")
            return

        await self.connect()
        self._task = asyncio.create_task(self._subscribe())
        logger.info("Graph builder started")

    async def stop(self) -> None:
        await self.disconnect()
        logger.info("Graph builder stopped")

    async def query_graph(
        self, node_type: str | None = None, limit: int = 100
    ) -> dict:
        if not self.driver:
            return {"nodes": [], "edges": []}

        try:
            async with self.driver.session() as session:
                condition = ""
                params = {"limit": limit}
                if node_type:
                    condition = (
                        f"WHERE n.{node_type.lower()} = true "
                        f"OR any(l in labels(n) WHERE l = $type)"
                    )
                    params["type"] = node_type.upper()

                result = await session.run(
                    f"""
                    MATCH (n:Node)
                    {condition}
                    OPTIONAL MATCH (n)-[r]->(m:Node)
                    RETURN n.id AS source_id,
                           n {{.*}} AS source_props,
                           labels(n) AS source_labels,
                           type(r) AS rel_type,
                           r {{.*}} AS rel_props,
                           m.id AS target_id,
                           m {{.*}} AS target_props,
                           labels(m) AS target_labels
                    LIMIT $limit
                    """,
                    **params,
                )

                nodes_map: dict[str, dict] = {}
                edges: list[dict] = []

                async for record in result:
                    src_id = record["source_id"]
                    if src_id and src_id not in nodes_map:
                        src_label = (
                            src_id.split(":", 1)[1] if ":" in src_id else src_id
                        )
                        src_type = (
                            record["source_labels"][1]
                            if len(record["source_labels"]) > 1
                            else record["source_labels"][0]
                        )
                        src_props = (
                            dict(record["source_props"])
                            if record["source_props"]
                            else {}
                        )
                        nodes_map[src_id] = {
                            "id": src_id,
                            "label": src_label,
                            "type": src_type,
                            "properties": src_props,
                        }

                    tgt_id = record["target_id"]
                    if tgt_id and tgt_id not in nodes_map:
                        tgt_label = (
                            tgt_id.split(":", 1)[1] if ":" in tgt_id else tgt_id
                        )
                        tgt_type = (
                            record["target_labels"][1]
                            if len(record["target_labels"]) > 1
                            else record["target_labels"][0]
                        )
                        tgt_props = (
                            dict(record["target_props"])
                            if record["target_props"]
                            else {}
                        )
                        nodes_map[tgt_id] = {
                            "id": tgt_id,
                            "label": tgt_label,
                            "type": tgt_type,
                            "properties": tgt_props,
                        }

                    if src_id and tgt_id and record["rel_type"]:
                        edges.append({
                            "source": src_id,
                            "target": tgt_id,
                            "label": record["rel_type"],
                            "properties": dict(record["rel_props"]) if record["rel_props"] else {},
                        })

                return {
                    "nodes": list(nodes_map.values()),
                    "edges": edges,
                }

        except Exception as e:
            logger.error("Failed to query graph: %s", e)
            return {"nodes": [], "edges": []}

    async def query_node_detail(self, node_id: str) -> dict | None:
        if not self.driver:
            return None

        try:
            async with self.driver.session() as session:
                result = await session.run(
                    """
                    MATCH (n:Node {id: $id})
                    OPTIONAL MATCH (n)-[r]-(connected:Node)
                    RETURN n {.*} AS node,
                           labels(n) AS labels,
                           collect(DISTINCT {
                               id: connected.id,
                               label: connected.id,
                               relationship: type(r),
                               direction: CASE
                                   WHEN startNode(r).id = $id THEN 'outgoing'
                                   ELSE 'incoming'
                               END
                           }) AS connections
                    """,
                    id=node_id,
                )
                record = await result.single()
                if not record:
                    return None

                node_data = dict(record["node"])
                labels = list(record["labels"])
                connections = [c for c in record["connections"] if c["id"] is not None]

                return {
                    "id": node_id,
                    "label": node_id.split(":", 1)[1] if ":" in node_id else node_id,
                    "type": labels[1] if len(labels) > 1 else labels[0],
                    "properties": node_data,
                    "connected_nodes": connections,
                }

        except Exception as e:
            logger.error("Failed to query node %s: %s", node_id, e)
            return None


graph_builder = GraphBuilder()
