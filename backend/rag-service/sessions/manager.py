from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import Column, DateTime, ForeignKey, Integer, String, Text, select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import relationship, selectinload, sessionmaker, DeclarativeBase

from config import settings

class Base(DeclarativeBase):
    pass



class SessionModel(Base):
    __tablename__ = "sessions"

    session_id = Column(String(64), primary_key=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )
    messages = relationship("MessageModel", back_populates="session", order_by="MessageModel.timestamp")


class MessageModel(Base):
    __tablename__ = "messages"

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(String(64), ForeignKey("sessions.session_id"), nullable=False)
    role = Column(String(32), nullable=False)
    content = Column(Text, nullable=False)
    timestamp = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    session = relationship("SessionModel", back_populates="messages")


class SessionManager:
    def __init__(self):
        database_url = settings.database_url
        if database_url.startswith("postgresql://"):
            database_url = database_url.replace("postgresql://", "postgresql+asyncpg://", 1)
        self._engine = create_async_engine(database_url, echo=False)
        self._session_factory = sessionmaker(self._engine, class_=AsyncSession, expire_on_commit=False)

    async def initialize(self):
        async with self._engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    async def create_session(self) -> str:
        session_id = str(uuid.uuid4())
        async with self._session_factory() as session:
            now = datetime.now(timezone.utc)
            db_session = SessionModel(session_id=session_id, created_at=now, updated_at=now)
            session.add(db_session)
            await session.commit()
        return session_id

    async def add_message(self, session_id: str, role: str, content: str):
        async with self._session_factory() as session:
            msg = MessageModel(session_id=session_id, role=role, content=content)
            session.add(msg)
            stmt = select(SessionModel).where(SessionModel.session_id == session_id)
            result = await session.execute(stmt)
            db_session = result.scalar_one_or_none()
            if db_session:
                db_session.updated_at = datetime.now(timezone.utc)
            await session.commit()

    async def get_session(self, session_id: str) -> dict | None:
        async with self._session_factory() as session:
            stmt = (
                select(SessionModel)
                .options(selectinload(SessionModel.messages))
                .where(SessionModel.session_id == session_id)
            )
            result = await session.execute(stmt)
            db_session = result.scalar_one_or_none()
            if not db_session:
                return None
            return {
                "session_id": db_session.session_id,
                "messages": [
                    {
                        "role": m.role,
                        "content": m.content,
                        "timestamp": m.timestamp,
                    }
                    for m in db_session.messages
                ],
                "created_at": db_session.created_at,
                "updated_at": db_session.updated_at,
            }

    async def list_sessions(self) -> list[dict]:
        async with self._session_factory() as session:
            stmt = select(SessionModel).order_by(SessionModel.updated_at.desc())
            result = await session.execute(stmt)
            sessions = result.scalars().all()
            return [
                {
                    "session_id": s.session_id,
                    "created_at": s.created_at,
                    "updated_at": s.updated_at,
                }
                for s in sessions
            ]

    async def delete_session(self, session_id: str) -> bool:
        async with self._session_factory() as session:
            stmt = select(SessionModel).where(SessionModel.session_id == session_id)
            result = await session.execute(stmt)
            db_session = result.scalar_one_or_none()
            if not db_session:
                return False
            await session.delete(db_session)
            await session.commit()
            return True

    async def close(self):
        await self._engine.dispose()
