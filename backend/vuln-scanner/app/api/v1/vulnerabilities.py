from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from typing import Optional, List
from datetime import datetime, timezone

import httpx

from app.core.database import get_db
from app.core.config import settings
from app.schemas.vulnerability import (
    VulnerabilityResponse,
    VulnerabilityListItem,
    PaginatedVulnerabilities,
    VulnStats,
    ScanScheduleCreate,
    ScanScheduleResponse,
    VulnAnalyzeRequest,
    VulnForwardRequest,
)
from app.models.vulnerability import Vulnerability, Target, ScanSchedule

router = APIRouter()


@router.get("", response_model=PaginatedVulnerabilities)
async def list_vulnerabilities(
    severity: Optional[str] = None,
    target_id: Optional[int] = None,
    status: Optional[str] = None,
    false_positive: Optional[bool] = None,
    page: int = 1,
    per_page: int = 20,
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

    count_stmt = select(Vulnerability.id)
    if severity:
        count_stmt = count_stmt.where(Vulnerability.severity == severity)
    if target_id:
        count_stmt = count_stmt.where(Vulnerability.target_id == target_id)
    if status:
        count_stmt = count_stmt.where(Vulnerability.status == status)
    if false_positive is not None:
        count_stmt = count_stmt.where(Vulnerability.false_positive == false_positive)

    count = len((await db.execute(count_stmt)).scalars().all())

    page = max(1, page)
    per_page = max(1, min(per_page, 100))

    result = await db.execute(
        stmt.order_by(Vulnerability.cvss_score.desc()).offset((page - 1) * per_page).limit(per_page)
    )
    vulns = result.scalars().all()

    target_ids = {v.target_id for v in vulns if v.target_id}
    targets = {}
    if target_ids:
        trows = await db.execute(select(Target).where(Target.id.in_(target_ids)))
        targets = {t.id: t for t in trows.scalars().all()}

    items = []
    for v in vulns:
        host = v.target_id
        t = targets.get(v.target_id)
        if t:
            host = t.ip_address or t.hostname or str(t.id)
        else:
            host = str(v.target_id) if v.target_id else "N/A"
        items.append(
            VulnerabilityListItem(
                id=v.id,
                name=v.name,
                description=v.description,
                severity=v.severity,
                cve=v.cve_id,
                cvss_score=v.cvss_score,
                host=host,
                port=v.port,
                service=v.service,
                status=v.status,
                false_positive=v.false_positive,
                analyst=v.analyst,
                analyst_notes=v.analyst_notes,
                analyzed_at=v.analyzed_at,
                forwarded_to_augur=v.forwarded_to_augur,
                augur_forwarded_at=v.augur_forwarded_at,
                discovered_at=v.created_at,
            )
        )

    return PaginatedVulnerabilities(
        data=items,
        total=count,
        page=page,
        per_page=per_page,
        total_pages=(count + per_page - 1) // per_page,
    )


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


@router.patch("/{vuln_id}/analyze", response_model=VulnerabilityResponse)
async def analyze_vulnerability(
    vuln_id: int,
    body: VulnAnalyzeRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Mark a vulnerability as reviewed by an analyst.
    """
    result = await db.execute(
        select(Vulnerability).where(Vulnerability.id == vuln_id)
    )
    vuln = result.scalar_one_or_none()
    if not vuln:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Vulnerability not found"
        )

    vuln.status = body.status
    vuln.analyst = body.analyst
    vuln.analyst_notes = body.notes or vuln.analyst_notes
    vuln.analyzed_at = datetime.now(timezone.utc)

    await db.commit()
    await db.refresh(vuln)
    return vuln


@router.post("/{vuln_id}/forward-augur", response_model=VulnerabilityResponse)
async def forward_vulnerability_to_augur(
    vuln_id: int,
    body: VulnForwardRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Forward an analyzed vulnerability to the Augur tier-2 hub.
    """
    result = await db.execute(
        select(Vulnerability).where(Vulnerability.id == vuln_id)
    )
    vuln = result.scalar_one_or_none()
    if not vuln:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Vulnerability not found"
        )

    if not settings.AUGUR_WEBHOOK_URL:
        raise HTTPException(
            status_code=404, detail="Augur webhook URL not configured"
        )

    tresult = await db.execute(select(Target).where(Target.id == vuln.target_id))
    target = tresult.scalar_one_or_none()
    host = target.ip_address if target else None

    payload = {
        "event_type": "threatpulse_vulnerability",
        "severity": vuln.severity,
        "source": "threatpulse-vuln-scanner",
        "agent_id": "threatpulse-vuln-scanner",
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f"),
        "title": vuln.name[:512],
        "payload": {
            "description": vuln.description,
            "cve_id": vuln.cve_id,
            "cvss_score": vuln.cvss_score,
            "solution": vuln.solution,
            "port": vuln.port,
            "protocol": vuln.protocol,
            "service": vuln.service,
            "evidence": vuln.evidence,
            "notes": body.notes or "",
        },
        "context": {"host": host, "vuln_id": vuln.id},
        "tags": ["threatpulse", "vulnerability", vuln.severity],
    }
    if body.analyst:
        payload["payload"]["analyst"] = body.analyst

    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.post(settings.AUGUR_WEBHOOK_URL, json=payload)
            success = 200 <= resp.status_code < 300
            if not success:
                raise HTTPException(
                    status_code=502,
                    detail=f"Augur rejected payload: {resp.status_code} {resp.text[:200]}",
                )
    except httpx.HTTPError as e:
        raise HTTPException(
            status_code=502, detail=f"Failed to forward to Augur: {e}"
        )

    vuln.forwarded_to_augur = True
    vuln.augur_forwarded_at = datetime.now(timezone.utc)
    if body.analyst:
        vuln.analyst = body.analyst or vuln.analyst
    if body.notes:
        vuln.analyst_notes = body.notes

    await db.commit()
    await db.refresh(vuln)
    return vuln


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
