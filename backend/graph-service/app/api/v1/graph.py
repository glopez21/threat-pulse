import logging

from fastapi import APIRouter, HTTPException, Query, WebSocket, WebSocketDisconnect

from app.models.graph import GraphEdge, GraphNode, GraphResponse, NodeDetail
from app.services.graph_builder import graph_builder

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/graph", tags=["graph"])

active_connections: set[WebSocket] = set()


@router.get("", response_model=GraphResponse)
async def get_graph(
    node_type: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
):
    result = await graph_builder.query_graph(node_type=node_type, limit=limit)
    nodes = [GraphNode(**n) for n in result.get("nodes", [])]
    edges = [GraphEdge(**e) for e in result.get("edges", [])]
    return GraphResponse(
        nodes=nodes,
        edges=edges,
        total_nodes=len(nodes),
        total_edges=len(edges),
    )


@router.get("/nodes/{node_id}", response_model=NodeDetail)
async def get_node_detail(node_id: str):
    result = await graph_builder.query_node_detail(node_id)
    if not result:
        raise HTTPException(status_code=404, detail=f"Node {node_id} not found")
    return NodeDetail(**result)


@router.get("/stats")
async def get_graph_stats():
    if not graph_builder.driver:
        raise HTTPException(status_code=503, detail="Graph database not connected")

    from neo4j.exceptions import Neo4jError

    try:
        async with graph_builder.driver.session() as session:
            count_result = await session.run("MATCH (n:Node) RETURN count(n) AS count")
            total_nodes = (await count_result.single())["count"]

            edge_result = await session.run("MATCH ()-[r]->() RETURN count(r) AS count")
            total_edges = (await edge_result.single())["count"]

            type_result = await session.run("""
                MATCH (n:Node)
                WITH labels(n) AS lbls
                UNWIND lbls AS label
                WITH label
                WHERE label <> 'Node'
                RETURN label, count(*) AS count
                ORDER BY count DESC
                """)
            type_counts = {r["label"]: r["count"] async for r in type_result}

        return {
            "total_nodes": total_nodes,
            "total_edges": total_edges,
            "node_types": type_counts,
            "neo4j_connected": True,
        }
    except Neo4jError as e:
        raise HTTPException(status_code=503, detail=f"Neo4j error: {e}")


@router.get("/search")
async def search_graph(q: str = Query(..., min_length=2)):
    if not graph_builder.driver:
        raise HTTPException(status_code=503, detail="Graph database not connected")

    try:
        async with graph_builder.driver.session() as session:
            result = await session.run(
                """
                MATCH (n:Node)
                WHERE n.id CONTAINS $q OR any(k IN keys(n) WHERE toString(n[k]) CONTAINS $q)
                RETURN n.id AS id, labels(n) AS labels, n {.*} AS props
                LIMIT 50
                """,
                q=q,
            )
            results = []
            async for record in result:
                results.append(
                    {
                        "id": record["id"],
                        "labels": list(record["labels"]),
                        "properties": dict(record["props"]),
                    }
                )

        return {"results": results, "total": len(results)}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.websocket("/ws")
async def graph_websocket(websocket: WebSocket):
    await websocket.accept()
    active_connections.add(websocket)
    logger.info("WebSocket client connected to graph")
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        active_connections.discard(websocket)
        logger.info("WebSocket client disconnected from graph")
