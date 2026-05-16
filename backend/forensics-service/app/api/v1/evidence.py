from typing import list

from app.database import get_db
from app.models.evidence_item import EvidenceItem
from app.schemas.evidence import EvidenceItemCreate, EvidenceItemResponse
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

router = APIRouter(prefix="/evidence", tags=["evidence"])


@router.get("", response_model=list[EvidenceItemResponse])
async def list_evidence(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(EvidenceItem).order_by(EvidenceItem.created_at.desc()))
    return result.scalars().all()


@router.post("", response_model=EvidenceItemResponse, status_code=status.HTTP_201_CREATED)
async def create_evidence(data: EvidenceItemCreate, db: AsyncSession = Depends(get_db)):
    item = EvidenceItem(**data.model_dump())
    db.add(item)
    await db.commit()
    await db.refresh(item)
    return item


@router.get("/{item_id}", response_model=EvidenceItemResponse)
async def get_evidence(item_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(EvidenceItem).where(EvidenceItem.id == item_id))
    item = result.scalar_one_or_none()
    if not item:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence item not found")
    return item


@router.get("/types/list")
async def list_evidence_types():
    from app.services.collector import EvidenceCollector
    return {"types": EvidenceCollector.get_evidence_types()}
