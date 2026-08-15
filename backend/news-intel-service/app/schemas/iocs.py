from datetime import datetime

from pydantic import BaseModel, ConfigDict


class IOCResponse(BaseModel):
    id: int
    article_id: int | None = None
    ioc_type: str
    value: str
    context: str
    source: str
    severity: str
    extracted_at: datetime | None = None

    model_config = ConfigDict(from_attributes=True)


class IOCFeedResponse(BaseModel):
    type: str
    value: str
    severity: str
    source: str
    extracted_at: datetime | None = None
