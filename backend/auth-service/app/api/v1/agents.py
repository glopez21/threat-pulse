from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.security import (
    create_access_token,
    generate_api_key,
    get_agent_from_token,
    hash_api_key,
    require_admin,
    serialize_permissions,
)
from app.models.user import AgentModel, ServiceAccountModel
from app.schemas.auth import (
    AgentRegisterRequest,
    AgentRegisterResponse,
    AgentResponse,
    User,
)

router = APIRouter(tags=["agents"])


@router.post("/api/auth/agents/register", response_model=AgentRegisterResponse)
async def register_agent(
    request: AgentRegisterRequest,
    current_user: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(AgentModel).where(AgentModel.name == request.name))
    if result.scalar_one_or_none():
        raise HTTPException(status_code=400, detail="Agent name already exists")

    sa_name = f"agent-{request.name}"
    result = await db.execute(
        select(ServiceAccountModel).where(ServiceAccountModel.name == sa_name)
    )
    if result.scalar_one_or_none():
        raise HTTPException(status_code=400, detail="Agent service account already exists")

    api_key = generate_api_key()
    service_account = ServiceAccountModel(
        name=sa_name,
        description=f"Agent: {request.name}",
        api_key_hash=hash_api_key(api_key),
        permissions=serialize_permissions(["ingest:logs"]),
        is_active=True,
    )
    db.add(service_account)
    await db.flush()

    agent = AgentModel(
        name=request.name,
        service_account_id=service_account.id,
        created_by=current_user.id,
        status="pending",
    )
    db.add(agent)
    await db.flush()
    await db.refresh(agent)

    token = create_access_token(
        data={"sub": f"service:agent-{request.name}", "type": "service_account"}
    )

    install_url = "http://192.168.1.30:8080/scripts/install.sh"
    command = f"curl -s {install_url} | bash -s -- --token {token} --source {request.name}"

    return AgentRegisterResponse(
        agent=AgentResponse.model_validate(agent),
        api_key=api_key,
        token=token,
        command=command,
    )


@router.get("/api/auth/agents", response_model=list[AgentResponse])
async def list_agents(
    current_user: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(AgentModel).order_by(AgentModel.created_at.desc()))
    agents = result.scalars().all()
    return [AgentResponse.model_validate(a) for a in agents]


@router.delete("/api/auth/agents/{agent_id}")
async def delete_agent(
    agent_id: int,
    current_user: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(AgentModel).where(AgentModel.id == agent_id))
    agent = result.scalar_one_or_none()
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")

    result = await db.execute(
        select(ServiceAccountModel).where(ServiceAccountModel.id == agent.service_account_id)
    )
    sa = result.scalar_one_or_none()
    if sa:
        sa.is_active = False
        db.add(sa)

    agent.status = "revoked"
    db.add(agent)
    await db.commit()
    return {"status": "revoked"}


@router.post("/api/auth/agents/heartbeat")
async def agent_heartbeat(
    agent: AgentModel = Depends(get_agent_from_token),
    db: AsyncSession = Depends(get_db),
):
    agent.last_seen = datetime.now(UTC)
    if agent.status == "pending":
        agent.status = "active"
    db.add(agent)
    await db.commit()
    return {"status": agent.status, "last_seen": agent.last_seen.isoformat()}
