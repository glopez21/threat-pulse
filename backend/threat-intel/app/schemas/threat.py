from datetime import datetime

from pydantic import BaseModel, ConfigDict


class ThreatEnrichRequest(BaseModel):
    observable: str
    observable_type: str | None = None


class ThreatEnrichResponse(BaseModel):
    observable: str
    observable_type: str
    malicious: bool
    confidence: str
    sources: list[str]
    threat_names: list[str]
    recommendations: list[str]

    model_config = ConfigDict(from_attributes=True)


class ThreatHistoryResponse(BaseModel):
    id: int
    observable: str
    observable_type: str
    malicious: bool
    confidence: str
    sources: list[str]
    threat_names: list[str]
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
