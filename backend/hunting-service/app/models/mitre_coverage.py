from sqlalchemy import Column, DateTime, Integer, String, UniqueConstraint

from app.database import Base


class MITRECoverage(Base):
    __tablename__ = "mitre_coverage"

    id = Column(Integer, primary_key=True, autoincrement=True)
    technique_id = Column(String(20), nullable=False)
    technique_name = Column(String(200), nullable=False)
    tactic = Column(String(100), default="")
    hunt_count = Column(Integer, default=0)
    last_hunted = Column(DateTime, nullable=True)
    __table_args__ = (UniqueConstraint("technique_id"),)
