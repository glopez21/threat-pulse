from typing import list

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.hunt_result import HuntResult
from app.models.hunt_session import HuntSession
from app.schemas.hunts import HuntResultResponse, HuntSessionCreate, HuntSessionResponse
from app.services.hunt_executor import HuntExecutor

router = APIRouter(prefix="/hunts", tags=["hunts"])


@router.get("", response_model=list[HuntSessionResponse])
async def list_hunts(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(HuntSession).order_by(HuntSession.started_at.desc()))
    return result.scalars().all()


@router.post("", response_model=HuntSessionResponse, status_code=status.HTTP_201_CREATED)
async def create_hunt(data: HuntSessionCreate, db: AsyncSession = Depends(get_db)):
    session = HuntSession(name=data.name, description=data.description,
                          hunt_type=data.hunt_type, parameters=data.parameters,
                          created_by=data.created_by, status="running")
    db.add(session)
    await db.commit()
    await db.refresh(session)
    return session


@router.get("/{hunt_id}", response_model=HuntSessionResponse)
async def get_hunt(hunt_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(HuntSession).where(HuntSession.id == hunt_id))
    session = result.scalar_one_or_none()
    if not session:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Hunt not found")
    return session


@router.post("/{hunt_id}/stop", response_model=HuntSessionResponse)
async def stop_hunt(hunt_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(HuntSession).where(HuntSession.id == hunt_id))
    session = result.scalar_one_or_none()
    if not session:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Hunt not found")
    session.status = "completed"
    await db.commit()
    await db.refresh(session)
    return session


@router.get("/{hunt_id}/results", response_model=list[HuntResultResponse])
async def get_hunt_results(hunt_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(HuntResult).where(HuntResult.hunt_id == hunt_id).order_by(HuntResult.created_at.desc())
    )
    return result.scalars().all()


@router.get("/playbooks/list", response_model=dict)
async def list_playbooks():
    return {"playbooks": HuntExecutor.get_playbooks()}
