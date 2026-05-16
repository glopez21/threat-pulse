from sqlalchemy import JSON, Column, DateTime, Integer, String, func

from app.database import Base


class CollectionTask(Base):
    __tablename__ = "collection_tasks"

    id = Column(Integer, primary_key=True, autoincrement=True)
    case_id = Column(String(100), nullable=False)
    target_host = Column(String(200), nullable=False)
    evidence_types = Column(JSON, default=list)
    status = Column(String(20), default="pending")
    collector_type = Column(String(50), default="auto")
    parameters = Column(JSON, default=dict)
    result_summary = Column(JSON, default=dict)
    assigned_to = Column(String(100), default="")
    created_at = Column(DateTime, server_default=func.now())
    started_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)
