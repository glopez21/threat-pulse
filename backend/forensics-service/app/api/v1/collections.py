from datetime import UTC, datetime

from app.database import get_db
from app.models.collection_task import CollectionTask
from app.models.evidence_item import EvidenceItem
from app.schemas.collection import CollectionTaskCreate, CollectionTaskResponse
from app.services.collector import EvidenceCollector
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

router = APIRouter(prefix="/collections", tags=["collections"])


@router.get("", response_model=list[CollectionTaskResponse])
async def list_collections(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(CollectionTask).order_by(CollectionTask.created_at.desc()))
    return result.scalars().all()


@router.post("", response_model=CollectionTaskResponse, status_code=status.HTTP_201_CREATED)
async def create_collection(data: CollectionTaskCreate, db: AsyncSession = Depends(get_db)):
    task = CollectionTask(**data.model_dump(), status="pending")
    db.add(task)
    await db.commit()
    await db.refresh(task)
    return task


@router.post("/{task_id}/execute")
async def execute_collection(task_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(CollectionTask).where(CollectionTask.id == task_id))
    task = result.scalar_one_or_none()
    if not task:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Collection task not found"
        )

    task.status = "running"
    await db.commit()

    collected = EvidenceCollector.simulate_collection(
        target_host=task.target_host,
        evidence_types=task.evidence_types,
        collector_type=task.collector_type,
    )

    for item_data in collected:
        item = EvidenceItem(
            case_id=task.case_id,
            item_id=item_data["item_id"],
            evidence_type=item_data["evidence_type"],
            description=item_data["description"],
            source_host=item_data["source_host"],
            file_path=item_data["file_path"],
            hash_sha256=item_data["hash_sha256"],
            hash_md5=item_data["hash_md5"],
            size_bytes=item_data["size_bytes"],
            status=item_data["status"],
            collected_by=item_data["collected_by"],
        )
        db.add(item)

    task.status = "completed"
    task.result_summary = {"collected_count": len(collected), "types": task.evidence_types}
    task.completed_at = datetime.now(UTC)
    await db.commit()
    await db.refresh(task)

    return {"task_id": task.id, "status": "completed", "collected_items": collected}


@router.get("/{task_id}", response_model=CollectionTaskResponse)
async def get_collection(task_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(CollectionTask).where(CollectionTask.id == task_id))
    task = result.scalar_one_or_none()
    if not task:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Collection task not found"
        )
    return task


@router.post("/{task_id}/cancel")
async def cancel_collection(task_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(CollectionTask).where(CollectionTask.id == task_id))
    task = result.scalar_one_or_none()
    if not task:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Collection task not found"
        )
    task.status = "cancelled"
    await db.commit()
    return {"message": "Collection cancelled", "task_id": task_id}
