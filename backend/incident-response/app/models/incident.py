from sqlalchemy import (
    Column,
    Integer,
    String,
    DateTime,
    Text,
    Boolean,
    JSON,
    ForeignKey,
    Index,
)
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from app.core.database import Base


class Analyst(Base):
    __tablename__ = "analysts"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(100), unique=True, nullable=False)
    email = Column(String(255), unique=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)
    role = Column(String(20), default="analyst")
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(500), nullable=False)
    description = Column(Text)
    severity = Column(String(20), nullable=False, index=True)
    status = Column(String(20), default="open", index=True)
    category = Column(String(100), index=True)
    source = Column(String(100))
    assigned_to = Column(Integer, ForeignKey("analysts.id"))
    ttp_ids = Column(JSON)
    indicators = Column(JSON)
    created_by = Column(Integer, ForeignKey("analysts.id"))
    resolved_at = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())

    assigned_analyst = relationship("Analyst", foreign_keys=[assigned_to])
    creator = relationship("Analyst", foreign_keys=[created_by])

    __table_args__ = (Index("idx_incident_severity_status", "severity", "status"),)


class Playbook(Base):
    __tablename__ = "playbooks"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(200), unique=True, nullable=False)
    description = Column(Text)
    playbook_type = Column(String(50), nullable=False)
    steps = Column(JSON, nullable=False)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())

    executions = relationship("PlaybookExecution", back_populates="playbook")


class PlaybookExecution(Base):
    __tablename__ = "playbook_executions"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=False)
    playbook_id = Column(Integer, ForeignKey("playbooks.id"), nullable=False)
    status = Column(String(20), default="pending", index=True)
    current_step = Column(Integer, default=0)
    results = Column(JSON)
    executed_by = Column(Integer, ForeignKey("analysts.id"))
    started_at = Column(DateTime(timezone=True))
    completed_at = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    playbook = relationship("Playbook", back_populates="executions")
    analyst = relationship("Analyst", foreign_keys=[executed_by])


class Evidence(Base):
    __tablename__ = "evidence"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=False)
    evidence_type = Column(String(50), nullable=False)
    filename = Column(String(255))
    file_path = Column(String(500))
    file_hash = Column(String(64))
    description = Column(Text)
    collected_by = Column(Integer, ForeignKey("analysts.id"))
    chain_of_custody = Column(JSON)
    tags = Column(JSON)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    collector = relationship("Analyst")


class TimelineEntry(Base):
    __tablename__ = "timeline_entries"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=False)
    entry_type = Column(String(50), nullable=False)
    title = Column(String(200), nullable=False)
    description = Column(Text)
    metadata_json = Column(JSON)
    created_by = Column(Integer, ForeignKey("analysts.id"))
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    creator = relationship("Analyst")


class ResponseAction(Base):
    __tablename__ = "response_actions"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=False)
    action_type = Column(String(50), nullable=False)
    target = Column(String(200))
    parameters = Column(JSON)
    status = Column(String(20), default="pending")
    result = Column(Text)
    executed_by = Column(Integer, ForeignKey("analysts.id"))
    executed_at = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    analyst = relationship("Analyst")
