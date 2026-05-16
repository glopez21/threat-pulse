from typing import list

from app.database import get_db
from app.models.custody_record import CustodyRecord
from app.schemas.evidence import CustodyRecordCreate, CustodyRecordResponse
from fastapi import APIRouter, Depends, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

router = APIRouter(prefix="/custody", tags=["custody"])


@router.get("", response_model=list[CustodyRecordResponse])
async def list_custody_records(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(CustodyRecord).order_by(CustodyRecord.created_at.desc()))
    return result.scalars().all()


@router.post("", response_model=CustodyRecordResponse, status_code=status.HTTP_201_CREATED)
async def add_custody_record(data: CustodyRecordCreate, db: AsyncSession = Depends(get_db)):
    record = CustodyRecord(**data.model_dump())
    db.add(record)
    await db.commit()
    await db.refresh(record)
    return record


@router.get("/evidence/{evidence_item_id}", response_model=list[CustodyRecordResponse])
async def get_evidence_custody(evidence_item_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(CustodyRecord).where(CustodyRecord.evidence_item_id == evidence_item_id)
        .order_by(CustodyRecord.created_at.asc())
    )
    return result.scalars().all()
