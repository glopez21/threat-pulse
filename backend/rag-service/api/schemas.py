from datetime import datetime

from pydantic import BaseModel, Field


class AskRequest(BaseModel):
    question: str
    session_id: str | None = None
    stream: bool = True


class Citation(BaseModel):
    source: str
    content: str
    score: float = 0.0


class AskResponse(BaseModel):
    answer: str
    citations: list[Citation] = Field(default_factory=list)
    cypher_query: str | None = None
    processing_time_ms: int = 0
    confidence: float = 0.0


class MessageResponse(BaseModel):
    role: str
    content: str
    timestamp: datetime


class SessionResponse(BaseModel):
    session_id: str
    messages: list[MessageResponse] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime


class SchemaResponse(BaseModel):
    node_labels: list[str] = Field(default_factory=list)
    edge_types: list[str] = Field(default_factory=list)
    relationship_counts: dict[str, int] = Field(default_factory=dict)
