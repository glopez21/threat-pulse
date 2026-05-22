import json
import logging
from datetime import datetime
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from db.database import async_session_factory
from db.models import AgentSession, AgentTurn

logger = logging.getLogger(__name__)


class AgentMemory:
    def __init__(self, session_id: str):
        self.session_id = session_id
        self._short_term: list[dict] = []

    def add_turn(self, role: str, content: str):
        self._short_term.append({"role": role, "content": content})

    def get_history(self) -> list[dict]:
        return list(self._short_term)

    def clear(self):
        self._short_term.clear()

    async def persist_turn(
        self,
        turn_number: int,
        thought: str | None = None,
        action: str | None = None,
        action_input: dict | None = None,
        observation: str | None = None,
    ):
        async with async_session_factory() as session:
            result = await session.execute(
                select(AgentSession).where(AgentSession.session_id == self.session_id)
            )
            agent_session = result.scalar_one_or_none()
            if not agent_session:
                logger.warning(f"Session {self.session_id} not found for persisting turn")
                return

            turn = AgentTurn(
                session_id=agent_session.id,
                turn_number=turn_number,
                thought=thought,
                action=action,
                action_input=action_input,
                observation=observation,
            )
            session.add(turn)
            agent_session.turn_count = turn_number
            agent_session.updated_at = datetime.utcnow()
            await session.commit()

    async def load_history(self) -> list[dict]:
        async with async_session_factory() as session:
            result = await session.execute(
                select(AgentTurn)
                .join(AgentSession)
                .where(AgentSession.session_id == self.session_id)
                .order_by(AgentTurn.turn_number)
            )
            turns = result.scalars().all()
            history = []
            for turn in turns:
                if turn.thought:
                    content = f"Thought: {turn.thought}"
                    if turn.action:
                        content += f"\nAction: {turn.action}\nActionInput: {json.dumps(turn.action_input) if turn.action_input else ''}"
                    history.append({"role": "assistant", "content": content})
                if turn.observation:
                    history.append({"role": "user", "content": f"Observation: {turn.observation}"})
            return history

    async def save_conclusion(self, conclusion: str):
        async with async_session_factory() as session:
            result = await session.execute(
                select(AgentSession).where(AgentSession.session_id == self.session_id)
            )
            agent_session = result.scalar_one_or_none()
            if agent_session:
                agent_session.conclusion = conclusion
                agent_session.status = "completed"
                agent_session.updated_at = datetime.utcnow()
                await session.commit()
