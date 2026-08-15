from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class ArticleCreate(BaseModel):
    title: str
    url: str
    source: str
    author: str = ""
    published_at: datetime | None = None
    content: str = ""
    summary: str = ""
    sentiment: str = "neutral"
    tags: list[str] = []
    entities: dict[str, Any] = {}


class ArticleResponse(BaseModel):
    id: int
    title: str
    url: str
    source: str
    author: str
    published_at: datetime | None = None
    fetched_at: datetime | None = None
    content: str
    summary: str
    sentiment: str
    tags: list[Any]
    entities: dict[str, Any]

    model_config = ConfigDict(from_attributes=True)


class ArticleSummary(BaseModel):
    id: int
    title: str
    url: str
    source: str
    published_at: datetime | None = None
    summary: str
    sentiment: str
    tags: list[Any]

    model_config = ConfigDict(from_attributes=True)
