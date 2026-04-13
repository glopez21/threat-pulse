from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from sqlalchemy import func
from typing import Optional, List

from app.core.database import get_db
from app.schemas.vulnerability import (
    VulnerabilityResponse,
    VulnStats,
    ScanScheduleCreate,
    ScanScheduleResponse,
)
from app.models.vulnerability import Vulnerability, ScanSchedule

router = APIRouter()


@router.get("", response_model=List[VulnerabilityResponse])
async def list_vulnerabilities(
    severity: Optional[str] = None,
    target_id: Optional[int] = None,
    status: Optional[str] = None,
    false_positive: Optional[bool] = None,
    skip: int = 0,
    limit: int = 50,
    db: Session = Depends(get_db),
):
    query = db.query(Vulnerability)

    if severity:
        query = query.filter(Vulnerability.severity == severity)
    if target_id:
        query = query.filter(Vulnerability.target_id == target_id)
    if status:
        query = query.filter(Vulnerability.status == status)
    if false_positive is not None:
        query = query.filter(Vulnerability.false_positive == false_positive)

    return (
        query.order_by(Vulnerability.cvss_score.desc()).offset(skip).limit(limit).all()
    )


@router.get("/stats", response_model=VulnStats)
async def get_vulnerability_stats(db: Session = Depends(get_db)):
    vulns = db.query(Vulnerability).filter(Vulnerability.false_positive == False).all()

    by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    by_service = {}

    for vuln in vulns:
        sev = vuln.severity.lower()
        if sev in by_severity:
            by_severity[sev] += 1

        if vuln.service:
            by_service[vuln.service] = by_service.get(vuln.service, 0) + 1

    return VulnStats(
        total=len(vulns),
        critical=by_severity["critical"],
        high=by_severity["high"],
        medium=by_severity["medium"],
        low=by_severity["low"],
        by_service=by_service,
    )


@router.get("/{vuln_id}", response_model=VulnerabilityResponse)
async def get_vulnerability(vuln_id: int, db: Session = Depends(get_db)):
    vuln = db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()
    if not vuln:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Vulnerability not found"
        )
    return vuln


@router.patch("/{vuln_id}/status")
async def update_vulnerability_status(
    vuln_id: int, status: str, db: Session = Depends(get_db)
):
    vuln = db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()
    if not vuln:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Vulnerability not found"
        )

    vuln.status = status
    db.commit()
    return {"status": "updated", "new_status": status}


@router.post("/{vuln_id}/false-positive")
async def mark_false_positive(vuln_id: int, db: Session = Depends(get_db)):
    vuln = db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()
    if not vuln:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Vulnerability not found"
        )

    vuln.false_positive = True
    vuln.status = "resolved"
    db.commit()
    return {"status": "marked", "vuln_id": vuln_id}


@router.post(
    "/schedules",
    response_model=ScanScheduleResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_schedule(
    schedule_data: ScanScheduleCreate, db: Session = Depends(get_db)
):
    schedule = ScanSchedule(**schedule_data.model_dump())
    db.add(schedule)
    db.commit()
    db.refresh(schedule)
    return schedule


@router.get("/schedules", response_model=List[ScanScheduleResponse])
async def list_schedules(active_only: bool = False, db: Session = Depends(get_db)):
    query = db.query(ScanSchedule)
    if active_only:
        query = query.filter(ScanSchedule.is_active == True)
    return query.all()


@router.delete("/schedules/{schedule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_schedule(schedule_id: int, db: Session = Depends(get_db)):
    schedule = db.query(ScanSchedule).filter(ScanSchedule.id == schedule_id).first()
    if not schedule:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Schedule not found"
        )
    db.delete(schedule)
    db.commit()
