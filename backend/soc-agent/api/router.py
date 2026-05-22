import json
import logging
import uuid
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from sqlalchemy import select, desc
from sqlalchemy.ext.asyncio import AsyncSession
from sse_starlette.sse import EventSourceResponse

from db.database import get_db, async_session_factory
from db.models import AgentSession, AgentTurn, ApprovalRequest
from api.schemas import TriageRequest, TriageResponse, SessionResponse, SessionTurn
from agent.loop import ReActAgentLoop
from agent.prompt import PromptBuilder
from tools.registry import create_default_registry

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1", tags=["soc-agent"])

_registry = create_default_registry()
_prompt_builder = PromptBuilder(_registry)


@router.post("/triage", response_model=TriageResponse, status_code=201)
async def trigger_triage(request: TriageRequest):
    session_id = f"soc-{uuid.uuid4().hex[:12]}"
    loop = ReActAgentLoop(
        alert_data=request.alert_data,
        alert_id=request.alert_id,
        session_id=session_id,
        registry=_registry,
        prompt_builder=_prompt_builder,
    )
    await loop.initialize_session()
    return TriageResponse(
        session_id=session_id,
        status="running",
        message="Agent investigation started. Use GET /sessions/{session_id}/stream to follow progress.",
    )


@router.get("/sessions", response_model=list[SessionResponse])
async def list_sessions(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    status: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
):
    query = select(AgentSession).order_by(desc(AgentSession.created_at))
    if status:
        query = query.where(AgentSession.status == status)
    query = query.offset(skip).limit(limit)
    result = await db.execute(query)
    sessions = result.scalars().all()
    return [_session_to_response(s) for s in sessions]


@router.get("/sessions/{session_id}", response_model=SessionResponse)
async def get_session(session_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(AgentSession).where(AgentSession.session_id == session_id)
    )
    session = result.scalar_one_or_none()
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    return _session_to_response(session, include_turns=True)


@router.get("/sessions/{session_id}/stream")
async def stream_session(session_id: str):
    async with async_session_factory() as db:
        result = await db.execute(
            select(AgentSession).where(AgentSession.session_id == session_id)
        )
        session = result.scalar_one_or_none()
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")

    loop = ReActAgentLoop(
        alert_data=session.alert_data or {},
        alert_id=session.alert_id,
        session_id=session_id,
        registry=_registry,
        prompt_builder=_prompt_builder,
    )

    return EventSourceResponse(_stream_events(loop))


async def _stream_events(loop: ReActAgentLoop):
    async for event in loop.run():
        yield {"event": event["type"], "data": json.dumps(event, default=str)}


@router.post("/sessions/{session_id}/approve")
async def approve_action(session_id: str, action_id: int = Query(...), decision_by: str = "analyst", db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(ApprovalRequest).join(AgentSession).where(
            AgentSession.session_id == session_id,
            ApprovalRequest.id == action_id,
        )
    )
    approval = result.scalar_one_or_none()
    if not approval:
        raise HTTPException(status_code=404, detail="Approval request not found")
    if approval.status != "pending":
        raise HTTPException(status_code=400, detail=f"Approval already {approval.status}")

    approval.status = "approved"
    approval.decision_by = decision_by
    approval.decision_at = __import__("datetime").datetime.utcnow()
    await db.commit()

    return {"status": "approved", "action_id": action_id, "action": approval.action}


@router.post("/sessions/{session_id}/deny")
async def deny_action(session_id: str, action_id: int = Query(...), decision_by: str = "analyst", db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(ApprovalRequest).join(AgentSession).where(
            AgentSession.session_id == session_id,
            ApprovalRequest.id == action_id,
        )
    )
    approval = result.scalar_one_or_none()
    if not approval:
        raise HTTPException(status_code=404, detail="Approval request not found")
    if approval.status != "pending":
        raise HTTPException(status_code=400, detail=f"Approval already {approval.status}")

    approval.status = "denied"
    approval.decision_by = decision_by
    approval.decision_at = __import__("datetime").datetime.utcnow()
    await db.commit()

    return {"status": "denied", "action_id": action_id, "action": approval.action}


def _session_to_response(s: AgentSession, include_turns: bool = False) -> SessionResponse:
    turns = []
    if include_turns and s.turns:
        turns = [
            SessionTurn(
                turn_number=t.turn_number,
                thought=t.thought,
                action=t.action,
                action_input=t.action_input,
                observation=t.observation,
                created_at=t.created_at,
            )
            for t in sorted(s.turns, key=lambda x: x.turn_number)
        ]
    return SessionResponse(
        session_id=s.session_id,
        alert_id=s.alert_id,
        status=s.status,
        conclusion=s.conclusion,
        turn_count=s.turn_count,
        turns=turns,
        created_at=s.created_at,
        updated_at=s.updated_at,
    )
