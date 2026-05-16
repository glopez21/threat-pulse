from sqlalchemy import JSON, Column, DateTime, Integer, String, Text, func

from app.database import Base


class IRChecklist(Base):
    __tablename__ = "ir_checklists"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(200), nullable=False)
    incident_type = Column(String(100), default="")
    description = Column(Text, default="")
    steps = Column(JSON, default=list)
    severity = Column(String(20), default="medium")
    created_at = Column(DateTime, server_default=func.now())
    updated_at = Column(DateTime, server_default=func.now(), onupdate=func.now())
