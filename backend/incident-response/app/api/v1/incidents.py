from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from sqlalchemy import func
from typing import Optional, List
from datetime import datetime

from app.core.database import get_db
from app.schemas.incident import (
    IncidentCreate,
    IncidentResponse,
    IncidentStats,
    AnalystCreate,
    AnalystResponse,
)
from app.models.incident import Incident, Analyst
from app.services.incident_service import IncidentService
from app.core.security import get_password_hash

router = APIRouter()


@router.post("", response_model=IncidentResponse, status_code=status.HTTP_201_CREATED)
async def create_incident(
    incident_data: IncidentCreate, created_by: int = 1, db: Session = Depends(get_db)
):
    incident = IncidentService.create_incident(
        db, incident_data.model_dump(), created_by
    )
    return incident


@router.get("", response_model=List[IncidentResponse])
async def list_incidents(
    severity: Optional[str] = None,
    status: Optional[str] = None,
    category: Optional[str] = None,
    assigned_to: Optional[int] = None,
    skip: int = 0,
    limit: int = 50,
    db: Session = Depends(get_db),
):
    query = db.query(Incident)

    if severity:
        query = query.filter(Incident.severity == severity)
    if status:
        query = query.filter(Incident.status == status)
    if category:
        query = query.filter(Incident.category == category)
    if assigned_to:
        query = query.filter(Incident.assigned_to == assigned_to)

    return query.order_by(Incident.created_at.desc()).offset(skip).limit(limit).all()


@router.get("/stats", response_model=IncidentStats)
async def get_incident_stats(db: Session = Depends(get_db)):
    incidents = db.query(Incident).all()

    by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    open_count = 0
    in_progress_count = 0
    resolved_count = 0

    for inc in incidents:
        sev = inc.severity.lower()
        if sev in by_severity:
            by_severity[sev] += 1

        if inc.status == "open":
            open_count += 1
        elif inc.status == "in_progress":
            in_progress_count += 1
        elif inc.status == "resolved":
            resolved_count += 1

    return IncidentStats(
        total=len(incidents),
        open=open_count,
        in_progress=in_progress_count,
        resolved=resolved_count,
        by_severity=by_severity,
    )


@router.get("/{incident_id}", response_model=IncidentResponse)
async def get_incident(incident_id: int, db: Session = Depends(get_db)):
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found"
        )
    return incident


@router.patch("/{incident_id}/status")
async def update_incident_status(
    incident_id: int, status: str, user_id: int = 1, db: Session = Depends(get_db)
):
    incident = IncidentService.update_status(db, incident_id, status, user_id)
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found"
        )
    return {"status": "updated", "new_status": status}


@router.post("/{incident_id}/assign")
async def assign_incident(
    incident_id: int,
    analyst_id: int,
    assigned_by: int = 1,
    db: Session = Depends(get_db),
):
    incident = IncidentService.assign_incident(db, incident_id, analyst_id, assigned_by)
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found"
        )
    return {"status": "assigned", "analyst_id": analyst_id}
