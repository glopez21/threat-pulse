from datetime import datetime

from pydantic import BaseModel


class CVEResponse(BaseModel):
    id: int
    article_id: int | None = None
    cve_id: str
    severity: str
    cvss_score: float | None = None
    description: str
    affected_products: str
    mentioned_at: datetime | None = None

    class Config:
        from_attributes = True
