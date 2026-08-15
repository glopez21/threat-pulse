from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class YaraRuleCreate(BaseModel):
    name: str
    description: str = ""
    rule_content: str
    mitre_techniques: list[str] = []
    category: str = ""
    severity: str = "medium"


class YaraRuleResponse(BaseModel):
    id: int
    name: str
    description: str
    rule_content: str
    mitre_techniques: list[Any]
    category: str
    severity: str
    enabled: bool
    created_at: datetime | None = None
    updated_at: datetime | None = None

    model_config = ConfigDict(from_attributes=True)


class YaraMatchRequest(BaseModel):
    file_content: str
    rule_ids: list[int] = []
