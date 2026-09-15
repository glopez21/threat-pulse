from sqlalchemy import JSON, Boolean, Column, DateTime, Integer, String, func

from app.core.database import Base


class ThreatLookup(Base):
    __tablename__ = "threat_lookups"

    id = Column(Integer, primary_key=True, index=True)
    observable = Column(String(500), nullable=False, index=True)
    observable_type = Column(String(20), nullable=False)
    malicious = Column(Boolean, default=False)
    confidence = Column(String(10))
    sources = Column(JSON, default=[])
    threat_names = Column(JSON, default=[])
    raw_data = Column(JSON, default={})
    created_at = Column(DateTime(timezone=True), server_default=func.now())
