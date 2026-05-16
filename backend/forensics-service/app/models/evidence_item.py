from sqlalchemy import JSON, Column, DateTime, Integer, String, Text, func

from app.database import Base


class EvidenceItem(Base):
    __tablename__ = "evidence_items"

    id = Column(Integer, primary_key=True, autoincrement=True)
    case_id = Column(String(100), nullable=False)
    item_id = Column(String(100), unique=True, nullable=False)
    evidence_type = Column(String(50), nullable=False)
    description = Column(Text, default="")
    source_host = Column(String(200), default="")
    file_path = Column(String(500), default="")
    hash_sha256 = Column(String(64), default="")
    hash_md5 = Column(String(32), default="")
    size_bytes = Column(Integer, default=0)
    status = Column(String(20), default="collected")
    metadata_json = Column(JSON, default=dict)
    collected_by = Column(String(100), default="")
    created_at = Column(DateTime, server_default=func.now())
    updated_at = Column(DateTime, server_default=func.now(), onupdate=func.now())
