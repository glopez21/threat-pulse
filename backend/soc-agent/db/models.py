from datetime import UTC, datetime

from db.database import Base
from sqlalchemy import JSON, Column, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship


class AgentSession(Base):
    __tablename__ = "soc_agent_sessions"

    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(String(100), unique=True, nullable=False, index=True)
    alert_id = Column(String(100), nullable=True)
    alert_data = Column(JSON, nullable=True)
    status = Column(String(20), default="running")
    conclusion = Column(Text, nullable=True)
    turn_count = Column(Integer, default=0)
    created_at = Column(DateTime, default=lambda: datetime.now(UTC))
    updated_at = Column(
        DateTime, default=lambda: datetime.now(UTC), onupdate=lambda: datetime.now(UTC)
    )

    turns = relationship("AgentTurn", back_populates="session", cascade="all, delete-orphan")
    approvals = relationship(
        "ApprovalRequest", back_populates="session", cascade="all, delete-orphan"
    )

    def __repr__(self):
        return (
            f"<AgentSession(id={self.id}, session_id='{self.session_id}', status='{self.status}')>"
        )


class AgentTurn(Base):
    __tablename__ = "soc_agent_turns"

    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(Integer, ForeignKey("soc_agent_sessions.id"), nullable=False)
    turn_number = Column(Integer, nullable=False)
    thought = Column(Text, nullable=True)
    action = Column(String(100), nullable=True)
    action_input = Column(JSON, nullable=True)
    observation = Column(Text, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(UTC))

    session = relationship("AgentSession", back_populates="turns")

    def __repr__(self):
        return f"<AgentTurn(id={self.id}, turn={self.turn_number}, action='{self.action}')>"


class ApprovalRequest(Base):
    __tablename__ = "soc_agent_approvals"

    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(Integer, ForeignKey("soc_agent_sessions.id"), nullable=False)
    action = Column(String(100), nullable=False)
    action_input = Column(JSON, nullable=True)
    rationale = Column(Text, nullable=True)
    status = Column(String(20), default="pending")
    decision_by = Column(String(100), nullable=True)
    decision_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(UTC))

    session = relationship("AgentSession", back_populates="approvals")

    def __repr__(self):
        return f"<ApprovalRequest(id={self.id}, action='{self.action}', status='{self.status}')>"
