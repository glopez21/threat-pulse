from datetime import UTC, datetime

from app.database import get_db
from app.models.execution import PlaybookExecution
from app.models.playbook import Playbook
from app.models.step import PlaybookStep
from app.schemas.executions import ExecutionResponse
from app.services.executor import PlaybookExecutor
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

router = APIRouter(prefix="/executions", tags=["executions"])


@router.get("", response_model=list[ExecutionResponse])
async def list_executions(db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(PlaybookExecution).order_by(PlaybookExecution.started_at.desc())
    )
    return result.scalars().all()


@router.post(
    "/{playbook_id}/execute", response_model=ExecutionResponse, status_code=status.HTTP_201_CREATED
)
async def execute_playbook(playbook_id: int, db: AsyncSession = Depends(get_db)):
    pb_result = await db.execute(select(Playbook).where(Playbook.id == playbook_id))
    pb = pb_result.scalar_one_or_none()
    if not pb:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Playbook not found")

    steps_result = await db.execute(
        select(PlaybookStep)
        .where(PlaybookStep.playbook_id == playbook_id)
        .order_by(PlaybookStep.step_order)
    )
    steps = steps_result.scalars().all()

    execution = PlaybookExecution(
        playbook_id=playbook_id,
        status="running",
        triggered_by="manual",
        trigger_event={"type": "manual", "playbook_name": pb.name},
    )
    db.add(execution)
    await db.commit()
    await db.refresh(execution)

    exec_result = await PlaybookExecutor.execute(
        playbook={"id": pb.id, "name": pb.name},
        steps=[
            {"id": s.id, "name": s.name, "action": s.action, "parameters": s.parameters}
            for s in steps
        ],
    )

    execution.status = exec_result["status"]
    execution.step_results = exec_result["step_results"]
    execution.error = exec_result.get("error")
    execution.completed_at = datetime.now(UTC).replace(tzinfo=None)
    await db.commit()
    await db.refresh(execution)

    return execution


@router.get("/{execution_id}", response_model=ExecutionResponse)
async def get_execution(execution_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(PlaybookExecution).where(PlaybookExecution.id == execution_id))
    execution = result.scalar_one_or_none()
    if not execution:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Execution not found")
    return execution


@router.post("/{execution_id}/stop")
async def stop_execution(execution_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(PlaybookExecution).where(PlaybookExecution.id == execution_id))
    execution = result.scalar_one_or_none()
    if not execution:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Execution not found")
    execution.status = "cancelled"
    execution.completed_at = datetime.now(UTC).replace(tzinfo=None)
    await db.commit()
    return {"message": "Execution cancelled", "execution_id": execution_id}
