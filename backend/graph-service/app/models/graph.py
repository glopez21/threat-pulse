from datetime import datetime
from typing import Any

from pydantic import BaseModel

NODE_LABELS = [
    "Node",
    "Asset",
    "Host",
    "IP",
    "SourceIP",
    "DestIP",
    "User",
    "Process",
    "Event",
    "Threat",
    "Vulnerability",
    "Alert",
    "ThreatGroup",
    "Malware",
    "CVE",
    "Indicator",
    "Technique",
    "Sector",
]

EDGE_TYPES = [
    "FROM_SOURCE",
    "CONNECTS_TO",
    "ASSOCIATED_WITH",
    "LOGGED_INTO",
    "RUNS",
    "TRIGGERED_THREAT",
    "COMMUNICATES",
    "HAS_VULN",
    "LOGGED_IN",
    "TRIGGERED",
    "USES",
    "DEVELOPS",
    "TARGETS",
    "HAS_INDICATOR",
    "COMMUNICATES_WITH",
]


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
