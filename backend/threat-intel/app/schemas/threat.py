from datetime import datetime
from typing import Optional, List
from pydantic import BaseModel, ConfigDict


class ThreatEnrichRequest(BaseModel):
    observable: str
    observable_type: Optional[str] = None


class ThreatEnrichResponse(BaseModel):
    observable: str
    observable_type: str
    malicious: bool
    confidence: str
    sources: List[str]
    threat_names: List[str]
    recommendations: List[str]

    model_config = ConfigDict(from_attributes=True)


class ThreatHistoryResponse(BaseModel):
    id: int
    observable: str
    observable_type: str
    malicious: bool
    confidence: str
    sources: List[str]
    threat_names: List[str]
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
