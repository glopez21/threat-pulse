from fastapi import APIRouter, HTTPException

from app.models.graph import EDGE_TYPES, NODE_LABELS
from app.services.blast_radius import BlastRadiusEngine
from app.services.graph_builder import graph_builder

router = APIRouter(prefix="/graph", tags=["graph"])


def _driver():
    if not graph_builder.driver:
        raise HTTPException(status_code=503, detail="Graph database not connected")
    return graph_builder.driver


@router.get("/blast-radius")
async def get_blast_radius(
    entity: str,
    entity_type: str = "ip",
    depth: int = 2,
):
    engine = BlastRadiusEngine(_driver())
    result = await engine.calculate(entity=entity, entity_type=entity_type, depth=depth)
    return result


@router.get("/neighbors")
async def get_neighbors(entity: str, entity_type: str = "ip", depth: int = 1):
    query = (
        """
    MATCH (a:Asset)
    WHERE a.ip = $entity OR a.hostname = $entity
    OPTIONAL MATCH path = (a)-[*1.."""
        + str(depth)
        + """]-(neighbor)
    RETURN a, collect(DISTINCT {
        ip: neighbor.ip,
        hostname: neighbor.hostname,
        labels: labels(neighbor),
        rel_type: [r IN relationships(path) | type(r)]
    }) AS neighbors
    """
    )
    async with _driver().session() as session:
        result = await session.run(query, entity=entity)
        records = await result.data()
    if not records:
        raise HTTPException(status_code=404, detail=f"Entity '{entity}' not found in graph")
    return {"entity": entity, "neighbors": records[0].get("neighbors", [])}


@router.get("/path")
async def get_path(source: str, target: str, max_depth: int = 5):
    query = (
        """
    MATCH (src:Asset), (tgt:Asset)
    WHERE (src.ip = $source OR src.hostname = $source)
      AND (tgt.ip = $target OR tgt.hostname = $target)
    MATCH path = shortestPath((src)-[*.."""
        + str(max_depth)
        + """]-(tgt))
    RETURN [n IN nodes(path) | {ip: n.ip, hostname: n.hostname, labels: labels(n)}] AS nodes,
           [r IN relationships(path) | {type: type(r), properties: properties(r)}] AS rels,
           length(path) AS hop_count
    """
    )
    async with _driver().session() as session:
        result = await session.run(query, source=source, target=target)
        records = await result.data()
    if not records:
        raise HTTPException(status_code=404, detail="No path found between entities")
    return {
        "source": source,
        "target": target,
        "path": records[0].get("nodes", []),
        "relationships": records[0].get("rels", []),
        "hop_count": records[0].get("hop_count", 0),
    }


@router.get("/summary")
async def get_graph_summary():
    stats = {}
    async with _driver().session() as session:
        for label in NODE_LABELS:
            count_result = await session.run(f"MATCH (n:{label}) RETURN count(n) AS count")
            records = await count_result.data()
            stats[label] = records[0]["count"] if records else 0
        for edge in EDGE_TYPES:
            count_result = await session.run(f"MATCH ()-[r:{edge}]->() RETURN count(r) AS count")
            records = await count_result.data()
            stats[f"{edge}_edges"] = records[0]["count"] if records else 0
    return {
        "node_counts": {k: v for k, v in stats.items() if not k.endswith("_edges")},
        "edge_counts": {
            k.replace("_edges", ""): v for k, v in stats.items() if k.endswith("_edges")
        },
    }
