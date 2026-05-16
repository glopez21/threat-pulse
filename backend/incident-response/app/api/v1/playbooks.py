from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from typing import List, Optional

from app.core.database import get_db
from app.schemas.incident import (
    PlaybookCreate,
    PlaybookResponse,
    PlaybookExecutionResponse,
)
from app.models.incident import Playbook, PlaybookExecution
from app.services.incident_service import PlaybookService

router = APIRouter()


@router.get("", response_model=List[PlaybookResponse])
async def list_playbooks(active_only: bool = False, db: AsyncSession = Depends(get_db)):
    query = select(Playbook)
    if active_only:
        query = query.where(Playbook.is_active == True)
    result = await db.execute(query)
    return result.scalars().all()


@router.post("", response_model=PlaybookResponse, status_code=status.HTTP_201_CREATED)
async def create_playbook(playbook_data: PlaybookCreate, db: AsyncSession = Depends(get_db)):
    playbook = Playbook(**playbook_data.model_dump())
    db.add(playbook)
    await db.commit()
    await db.refresh(playbook)
    return playbook


@router.get("/{playbook_id}", response_model=PlaybookResponse)
async def get_playbook(playbook_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Playbook).where(Playbook.id == playbook_id))
    playbook = result.scalar_one_or_none()
    if not playbook:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Playbook not found"
        )
    return playbook


@router.delete("/{playbook_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_playbook(playbook_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Playbook).where(Playbook.id == playbook_id))
    playbook = result.scalar_one_or_none()
    if not playbook:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Playbook not found"
        )
    await db.delete(playbook)
    await db.commit()


@router.post("/init-defaults")
async def initialize_default_playbooks(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Playbook))
    existing = result.scalar_one_or_none()
    if existing:
        return {"status": "already_initialized"}

    for playbook_data in PlaybookService.get_default_playbooks():
        playbook = Playbook(**playbook_data)
        db.add(playbook)

    await db.commit()
    return {
        "status": "initialized",
        "count": len(PlaybookService.get_default_playbooks()),
    }


@router.get("/executions", response_model=List[PlaybookExecutionResponse])
async def list_executions(
    incident_id: Optional[int] = None,
    status: Optional[str] = None,
    skip: int = 0,
    limit: int = 50,
    db: AsyncSession = Depends(get_db),
):
    query = select(PlaybookExecution)

    if incident_id:
        query = query.where(PlaybookExecution.incident_id == incident_id)
    if status:
        query = query.where(PlaybookExecution.status == status)

    result = await db.execute(
        query.order_by(PlaybookExecution.created_at.desc())
        .offset(skip)
        .limit(limit)
    )
    return result.scalars().all()


@router.post(
    "/incidents/{incident_id}/playbooks/{playbook_id}/execute",
    response_model=PlaybookExecutionResponse,
)
async def execute_playbook(
    incident_id: int,
    playbook_id: int,
    executed_by: int = 1,
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(Playbook).where(Playbook.id == 0))
    incident = result.scalar_one_or_none()  # dead code — kept as-is during conversion

    execution = await PlaybookService.execute_playbook(
        db, incident_id, playbook_id, executed_by
    )
    if not execution:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Playbook not found"
        )
    return execution
