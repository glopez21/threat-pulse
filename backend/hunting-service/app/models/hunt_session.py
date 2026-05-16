from sqlalchemy import JSON, Column, DateTime, Integer, String, Text, func

from app.database import Base


class HuntSession(Base):
    __tablename__ = "hunt_sessions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(200), nullable=False)
    description = Column(Text, default="")
    status = Column(String(20), default="running")
    hunt_type = Column(String(50), default="sigma")
    parameters = Column(JSON, default=dict)
    result_summary = Column(JSON, default=dict)
    created_by = Column(String(100), default="system")
    started_at = Column(DateTime, server_default=func.now())
    completed_at = Column(DateTime, nullable=True)
