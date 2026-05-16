from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from typing import List

from app.core.database import get_db
from app.schemas.incident import (
    EvidenceBase,
    EvidenceResponse,
    TimelineEntryCreate,
    TimelineEntryResponse,
)
from app.models.incident import Incident, Evidence, TimelineEntry
from app.services.incident_service import EvidenceService

router = APIRouter()


@router.get("/incidents/{incident_id}/evidence", response_model=List[EvidenceResponse])
async def list_evidence(incident_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(Evidence).where(Evidence.incident_id == incident_id)
    )
    return result.scalars().all()


@router.post(
    "/incidents/{incident_id}/evidence",
    response_model=EvidenceResponse,
    status_code=status.HTTP_201_CREATED,
)
async def add_evidence(
    incident_id: int,
    evidence_data: EvidenceBase,
    collected_by: int = 1,
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(Incident).where(Incident.id == incident_id))
    incident = result.scalar_one_or_none()
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found"
        )

    evidence = await EvidenceService.add_evidence(
        db, incident_id, evidence_data.model_dump(), collected_by
    )
    return evidence


@router.get(
    "/incidents/{incident_id}/timeline", response_model=List[TimelineEntryResponse]
)
async def get_timeline(incident_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(TimelineEntry)
        .where(TimelineEntry.incident_id == incident_id)
        .order_by(TimelineEntry.created_at.asc())
    )
    return result.scalars().all()


@router.post(
    "/incidents/{incident_id}/timeline",
    response_model=TimelineEntryResponse,
    status_code=status.HTTP_201_CREATED,
)
async def add_timeline_entry(
    incident_id: int,
    entry_data: TimelineEntryCreate,
    created_by: int = 1,
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(Incident).where(Incident.id == incident_id))
    incident = result.scalar_one_or_none()
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found"
        )

    entry = TimelineEntry(
        incident_id=incident_id, **entry_data.model_dump(), created_by=created_by
    )
    db.add(entry)
    await db.commit()
    await db.refresh(entry)
    return entry
