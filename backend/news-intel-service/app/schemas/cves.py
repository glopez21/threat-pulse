from datetime import datetime

from pydantic import BaseModel, ConfigDict


class CVEResponse(BaseModel):
    id: int
    article_id: int | None = None
    cve_id: str
    severity: str
    cvss_score: float | None = None
    description: str
    affected_products: str
    mentioned_at: datetime | None = None

    model_config = ConfigDict(from_attributes=True)
