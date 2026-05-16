from sqlalchemy import Column, DateTime, Integer, String, Text, func

from app.database import Base


class CustodyRecord(Base):
    __tablename__ = "custody_records"

    id = Column(Integer, primary_key=True, autoincrement=True)
    evidence_id = Column(Integer, nullable=False)
    evidence_item_id = Column(String(100), nullable=False)
    custodian = Column(String(100), nullable=False)
    action = Column(String(50), nullable=False)
    location = Column(String(500), default="")
    notes = Column(Text, default="")
    previous_custodian = Column(String(100), default="")
    created_at = Column(DateTime, server_default=func.now())
