from sqlalchemy import JSON, Boolean, Column, DateTime, Integer, String, Text, func

from app.database import Base


class Playbook(Base):
    __tablename__ = "playbooks"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(200), nullable=False)
    description = Column(Text, default="")
    version = Column(String(20), default="1.0.0")
    trigger_type = Column(String(50), default="manual")
    trigger_conditions = Column(JSON, default=dict)
    variables = Column(JSON, default=dict)
    tags = Column(JSON, default=list)
    enabled = Column(Boolean, default=True)
    created_by = Column(String(100), default="system")
    created_at = Column(DateTime, server_default=func.now())
    updated_at = Column(DateTime, server_default=func.now(), onupdate=func.now())
