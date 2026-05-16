from sqlalchemy import JSON, Boolean, Column, DateTime, ForeignKey, Integer, String, Text, func

from app.database import Base


class PlaybookStep(Base):
    __tablename__ = "playbook_steps"

    id = Column(Integer, primary_key=True, autoincrement=True)
    playbook_id = Column(Integer, ForeignKey("playbooks.id"), nullable=False)
    step_order = Column(Integer, nullable=False)
    name = Column(String(200), nullable=False)
    description = Column(Text, default="")
    action = Column(String(100), nullable=False)
    parameters = Column(JSON, default=dict)
    conditions = Column(JSON, default=dict)
    on_success = Column(String(100), nullable=True)
    on_failure = Column(String(100), nullable=True)
    auto_approve = Column(Boolean, default=True)
    timeout_seconds = Column(Integer, default=300)
    created_at = Column(DateTime, server_default=func.now())
