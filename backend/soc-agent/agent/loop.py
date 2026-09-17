import json
import logging
import uuid
from collections.abc import AsyncGenerator
from typing import cast

from db.database import async_session_factory
from db.models import AgentSession, ApprovalRequest
from llm.client import OllamaClient

from agent.memory import AgentMemory
from agent.parser import LLMOutputParser
from agent.prompt import PromptBuilder
from config import settings

logger = logging.getLogger(__name__)


class ReActAgentLoop:
    def __init__(
        self,
        alert_data: dict,
        alert_id: str | None = None,
        session_id: str | None = None,
        llm_client: OllamaClient | None = None,
        prompt_builder: PromptBuilder | None = None,
        registry=None,
    ):
        self.alert_data = alert_data
        self.alert_id = alert_id or f"alert-{uuid.uuid4().hex[:8]}"
        self.session_id = session_id or f"soc-{uuid.uuid4().hex[:12]}"
        self.llm = llm_client or OllamaClient()
        self.registry = registry
        self.prompt_builder = prompt_builder
        self.parser = LLMOutputParser()
        self.memory = AgentMemory(self.session_id)
        self.max_turns = settings.agent_max_turns
        self._pending_approval: ApprovalRequest | None = None

    async def initialize_session(self):
        async with async_session_factory() as session:
            agent_session = AgentSession(
                session_id=self.session_id,
                alert_id=self.alert_id,
                alert_data=self.alert_data,
                status="running",
            )
            session.add(agent_session)
            await session.commit()

    async def run(self) -> AsyncGenerator[dict, None]:
        await self.initialize_session()
        yield {"type": "session_start", "session_id": self.session_id, "alert_id": self.alert_id}

        assert self.prompt_builder is not None
        messages = self.prompt_builder.build_messages(self.alert_data)
        turn = 0

        while turn < self.max_turns:
            turn += 1
            yield {"type": "turn_start", "turn": turn}

            raw = await self.llm.chat(messages)
            if "error" in raw:
                yield {"type": "error", "message": raw["error"], "turn": turn}
                break

            content = raw.get("message", {}).get("content", "")
            parsed = self.parser.parse(content)

            yield {
                "type": "thought",
                "turn": turn,
                "thought": parsed.thought,
                "action": parsed.action,
                "action_input": parsed.action_input,
            }

            self.memory.add_turn("assistant", content)

            if parsed.is_terminal():
                try:
                    conclusion_data = json.loads(parsed.action_input) if parsed.action_input else {}
                except json.JSONDecodeError:
                    conclusion_data = {"conclusion": parsed.action_input}
                conclusion = conclusion_data.get("conclusion", parsed.action_input)
                await self.memory.persist_turn(
                    turn, parsed.thought, "FINAL_ANSWER", conclusion_data, None
                )
                await self.memory.save_conclusion(conclusion)
                yield {"type": "conclusion", "conclusion": conclusion, "data": conclusion_data}
                break

            action_input_dict = self._parse_action_input(parsed.action_input)
            observation = await self._execute_action(parsed.action, action_input_dict, turn)

            yield {
                "type": "observation",
                "turn": turn,
                "action": parsed.action,
                "observation": observation,
            }

            self.memory.add_turn("user", f"Observation: {observation}")
            messages.append({"role": "assistant", "content": content})
            messages.append({"role": "user", "content": f"Observation: {observation}"})

            await self.memory.persist_turn(
                turn,
                parsed.thought,
                parsed.action,
                action_input_dict,
                observation,
            )

        if turn >= self.max_turns:
            async with async_session_factory() as session:
                result = await session.execute(
                    __import__("sqlalchemy")
                    .select(AgentSession)
                    .where(AgentSession.session_id == self.session_id)
                )
                agent_session = result.scalar_one_or_none()
                if agent_session:
                    agent_session.status = "max_turns_exceeded"
                    await session.commit()
            yield {"type": "max_turns", "turn": turn}

        yield {"type": "session_end", "session_id": self.session_id}

    async def _execute_action(self, action: str, action_input: dict, turn: int) -> str:
        tool = self.registry.get(action) if self.registry else None

        if not tool:
            return f"Error: Unknown tool '{action}'. Available tools: {self.registry.list_names() if self.registry else 'none'}"  # noqa: E501

        if tool.requires_confirmation and action in settings.agent_confirmation_actions:
            approval = await self._create_approval_request(action, action_input, turn)
            return f"APPROVAL_PENDING: Action '{action}' requires human approval. Approval request ID: {approval.id}. Waiting for decision..."  # noqa: E501

        try:
            result = await tool.execute(**action_input)
            return json.dumps(result, default=str)
        except Exception as e:
            logger.exception(f"Tool execution failed: {action}")
            return f"Error executing {action}: {e}"

    async def _create_approval_request(
        self, action: str, action_input: dict, turn: int
    ) -> ApprovalRequest:
        async with async_session_factory() as session:
            result = await session.execute(
                __import__("sqlalchemy")
                .select(AgentSession)
                .where(AgentSession.session_id == self.session_id)
            )
            agent_session = result.scalar_one_or_none()
            if not agent_session:
                raise ValueError(f"Session {self.session_id} not found")

            approval = ApprovalRequest(
                session_id=agent_session.id,
                action=action,
                action_input=action_input,
                rationale=f"Turn {turn}: {action} requires human approval before execution",
                status="pending",
            )
            session.add(approval)
            await session.commit()
            await session.refresh(approval)
            self._pending_approval = approval
            return approval

    def _parse_action_input(self, raw: str) -> dict:
        if not raw:
            return {}
        try:
            return cast(dict, json.loads(raw))
        except json.JSONDecodeError:
            return {"input": raw}


async def run_agent_stream(
    alert_data: dict, alert_id: str | None = None, registry=None, prompt_builder=None
):
    loop = ReActAgentLoop(
        alert_data=alert_data,
        alert_id=alert_id,
        registry=registry,
        prompt_builder=prompt_builder,
    )
    async for event in loop.run():
        yield event
