from sqlalchemy import JSON, Column, DateTime, ForeignKey, Integer, String, func

from app.database import Base


class HuntResult(Base):
    __tablename__ = "hunt_results"

    id = Column(Integer, primary_key=True, autoincrement=True)
    hunt_id = Column(Integer, ForeignKey("hunt_sessions.id"), nullable=False)
    rule_id = Column(Integer, nullable=True)
    rule_name = Column(String(200), default="")
    rule_type = Column(String(20), default="sigma")
    event_count = Column(Integer, default=0)
    findings = Column(JSON, default=list)
    matched_events = Column(JSON, default=list)
    created_at = Column(DateTime, server_default=func.now())
