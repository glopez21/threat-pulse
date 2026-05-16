from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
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
    db: AsyncSession = Depends(get_db),
):
    stmt = select(Vulnerability)

    if severity:
        stmt = stmt.where(Vulnerability.severity == severity)
    if target_id:
        stmt = stmt.where(Vulnerability.target_id == target_id)
    if status:
        stmt = stmt.where(Vulnerability.status == status)
    if false_positive is not None:
        stmt = stmt.where(Vulnerability.false_positive == false_positive)

    result = await db.execute(
        stmt.order_by(Vulnerability.cvss_score.desc()).offset(skip).limit(limit)
    )
    return result.scalars().all()


@router.get("/stats", response_model=VulnStats)
async def get_vulnerability_stats(db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(Vulnerability).where(Vulnerability.false_positive == False)
    )
    vulns = result.scalars().all()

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
async def get_vulnerability(vuln_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(Vulnerability).where(Vulnerability.id == vuln_id)
    )
    vuln = result.scalar_one_or_none()
    if not vuln:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Vulnerability not found"
        )
    return vuln


@router.patch("/{vuln_id}/status")
async def update_vulnerability_status(
    vuln_id: int, status: str, db: AsyncSession = Depends(get_db)
):
    result = await db.execute(
        select(Vulnerability).where(Vulnerability.id == vuln_id)
    )
    vuln = result.scalar_one_or_none()
    if not vuln:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Vulnerability not found"
        )

    vuln.status = status
    await db.commit()
    return {"status": "updated", "new_status": status}


@router.post("/{vuln_id}/false-positive")
async def mark_false_positive(vuln_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(Vulnerability).where(Vulnerability.id == vuln_id)
    )
    vuln = result.scalar_one_or_none()
    if not vuln:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Vulnerability not found"
        )

    vuln.false_positive = True
    vuln.status = "resolved"
    await db.commit()
    return {"status": "marked", "vuln_id": vuln_id}


@router.post(
    "/schedules",
    response_model=ScanScheduleResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_schedule(
    schedule_data: ScanScheduleCreate, db: AsyncSession = Depends(get_db)
):
    schedule = ScanSchedule(**schedule_data.model_dump())
    db.add(schedule)
    await db.commit()
    await db.refresh(schedule)
    return schedule


@router.get("/schedules", response_model=List[ScanScheduleResponse])
async def list_schedules(active_only: bool = False, db: AsyncSession = Depends(get_db)):
    stmt = select(ScanSchedule)
    if active_only:
        stmt = stmt.where(ScanSchedule.is_active == True)
    result = await db.execute(stmt)
    return result.scalars().all()


@router.delete("/schedules/{schedule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_schedule(schedule_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(ScanSchedule).where(ScanSchedule.id == schedule_id)
    )
    schedule = result.scalar_one_or_none()
    if not schedule:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Schedule not found"
        )
    await db.delete(schedule)
    await db.commit()
