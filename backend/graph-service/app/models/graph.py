from datetime import datetime
from typing import Any

from pydantic import BaseModel


class GraphNode(BaseModel):
    id: str
    label: str
    type: str
    properties: dict[str, Any] | None = None


class GraphEdge(BaseModel):
    source: str
    target: str
    label: str
    properties: dict[str, Any] | None = None


class GraphResponse(BaseModel):
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    total_nodes: int
    total_edges: int


class NodeDetail(BaseModel):
    id: str
    label: str
    type: str
    properties: dict[str, Any]
    created_at: datetime | None = None
    updated_at: datetime | None = None
    connected_nodes: list[dict[str, Any]] = []
