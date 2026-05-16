from sqlalchemy import JSON, Column, DateTime, ForeignKey, Integer, String, Text, func

from app.database import Base


class PlaybookExecution(Base):
    __tablename__ = "playbook_executions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    playbook_id = Column(Integer, ForeignKey("playbooks.id"), nullable=False)
    status = Column(String(20), default="pending")
    triggered_by = Column(String(100), default="system")
    trigger_event = Column(JSON, default=dict)
    current_step = Column(String(200), nullable=True)
    step_results = Column(JSON, default=list)
    error = Column(Text, nullable=True)
    started_at = Column(DateTime, server_default=func.now())
    completed_at = Column(DateTime, nullable=True)
