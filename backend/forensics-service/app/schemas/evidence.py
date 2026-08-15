from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class EvidenceItemCreate(BaseModel):
    case_id: str
    item_id: str
    evidence_type: str
    description: str = ""
    source_host: str = ""
    file_path: str = ""
    hash_sha256: str = ""
    hash_md5: str = ""
    size_bytes: int = 0
    metadata_json: dict[str, Any] = {}
    collected_by: str = ""


class EvidenceItemResponse(BaseModel):
    id: int
    case_id: str
    item_id: str
    evidence_type: str
    description: str
    source_host: str
    file_path: str
    hash_sha256: str
    hash_md5: str
    size_bytes: int
    status: str
    collected_by: str
    created_at: datetime | None = None
    updated_at: datetime | None = None

    model_config = ConfigDict(from_attributes=True)


class CustodyRecordCreate(BaseModel):
    evidence_item_id: str
    custodian: str
    action: str
    location: str = ""
    notes: str = ""
    previous_custodian: str = ""


class CustodyRecordResponse(BaseModel):
    id: int
    evidence_item_id: str
    custodian: str
    action: str
    location: str
    notes: str
    previous_custodian: str
    created_at: datetime | None = None

    model_config = ConfigDict(from_attributes=True)
