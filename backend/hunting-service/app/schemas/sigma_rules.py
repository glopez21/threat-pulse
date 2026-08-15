from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class SigmaRuleCreate(BaseModel):
    name: str
    description: str = ""
    rule_content: str
    mitre_tactics: list[str] = []
    mitre_techniques: list[str] = []
    severity: str = "medium"
    log_source: str = ""


class SigmaRuleResponse(BaseModel):
    id: int
    name: str
    description: str
    rule_content: str
    mitre_tactics: list[Any]
    mitre_techniques: list[Any]
    severity: str
    log_source: str
    enabled: bool
    created_at: datetime | None = None
    updated_at: datetime | None = None

    model_config = ConfigDict(from_attributes=True)
