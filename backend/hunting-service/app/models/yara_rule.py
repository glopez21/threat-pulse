from sqlalchemy import JSON, Boolean, Column, DateTime, Integer, String, Text, func

from app.database import Base


class YaraRule(Base):
    __tablename__ = "yara_rules"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(200), nullable=False)
    description = Column(Text, default="")
    rule_content = Column(Text, nullable=False)
    mitre_techniques = Column(JSON, default=list)
    category = Column(String(100), default="")
    severity = Column(String(20), default="medium")
    enabled = Column(Boolean, default=True)
    created_at = Column(DateTime, server_default=func.now())
    updated_at = Column(DateTime, server_default=func.now(), onupdate=func.now())
