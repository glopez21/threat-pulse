from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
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
async def list_evidence(incident_id: int, db: Session = Depends(get_db)):
    evidence = db.query(Evidence).filter(Evidence.incident_id == incident_id).all()
    return evidence


@router.post(
    "/incidents/{incident_id}/evidence",
    response_model=EvidenceResponse,
    status_code=status.HTTP_201_CREATED,
)
async def add_evidence(
    incident_id: int,
    evidence_data: EvidenceBase,
    collected_by: int = 1,
    db: Session = Depends(get_db),
):
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found"
        )

    evidence = EvidenceService.add_evidence(
        db, incident_id, evidence_data.model_dump(), collected_by
    )
    return evidence


@router.get(
    "/incidents/{incident_id}/timeline", response_model=List[TimelineEntryResponse]
)
async def get_timeline(incident_id: int, db: Session = Depends(get_db)):
    entries = (
        db.query(TimelineEntry)
        .filter(TimelineEntry.incident_id == incident_id)
        .order_by(TimelineEntry.created_at.asc())
        .all()
    )
    return entries


@router.post(
    "/incidents/{incident_id}/timeline",
    response_model=TimelineEntryResponse,
    status_code=status.HTTP_201_CREATED,
)
async def add_timeline_entry(
    incident_id: int,
    entry_data: TimelineEntryCreate,
    created_by: int = 1,
    db: Session = Depends(get_db),
):
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found"
        )

    entry = TimelineEntry(
        incident_id=incident_id, **entry_data.model_dump(), created_by=created_by
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry
