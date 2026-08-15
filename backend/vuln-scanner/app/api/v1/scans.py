from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from typing import Optional, List
from datetime import datetime, timezone

from app.core.database import get_db
from app.schemas.vulnerability import (
    TargetCreate,
    TargetResponse,
    ScanCreate,
    ScanResponse,
    ReportResponse,
)
from app.models.vulnerability import Target, Scan, Vulnerability
from app.services.scanner_service import ScanOrchestrator

router = APIRouter()


@router.post(
    "/targets", response_model=TargetResponse, status_code=status.HTTP_201_CREATED
)
async def create_target(target_data: TargetCreate, db: AsyncSession = Depends(get_db)):
    target = Target(**target_data.model_dump())
    db.add(target)
    await db.commit()
    await db.refresh(target)
    return target


@router.get("/targets", response_model=List[TargetResponse])
async def list_targets(active_only: bool = False, db: AsyncSession = Depends(get_db)):
    stmt = select(Target)
    if active_only:
        stmt = stmt.where(Target.is_active == True)
    result = await db.execute(stmt)
    return result.scalars().all()


@router.get("/targets/{target_id}", response_model=TargetResponse)
async def get_target(target_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(Target).where(Target.id == target_id)
    )
    target = result.scalar_one_or_none()
    if not target:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Target not found"
        )
    return target


@router.post("/targets/{target_id}/scan", response_model=ScanResponse)
async def scan_target(
    target_id: int, scan_type: str = "basic", db: AsyncSession = Depends(get_db)
):
    result = await db.execute(
        select(Target).where(Target.id == target_id)
    )
    target = result.scalar_one_or_none()
    if not target:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Target not found"
        )

    scan = Scan(
        target_id=target_id,
        scan_type=scan_type,
        status="running",
        start_time=datetime.now(timezone.utc),
    )
    db.add(scan)
    await db.commit()
    await db.refresh(scan)

    results = ScanOrchestrator.run_scan([target.ip_address], scan_type)

    for host in results["hosts"]:
        for vuln in host["vulnerabilities"]:
            vulnerability = Vulnerability(
                scan_id=scan.id,
                target_id=target_id,
                name=vuln["name"],
                description=vuln.get("description"),
                severity=vuln["severity"],
                cve_id=vuln.get("cve_id"),
                port=vuln.get("port"),
                protocol=vuln.get("service"),
                service=vuln.get("service"),
            )
            db.add(vulnerability)

    scan.status = "completed"
    scan.end_time = datetime.now(timezone.utc)
    scan.hosts_scanned = len(results["hosts"])
    scan.vulnerabilities_found = results["total_vulnerabilities"]
    scan.results = results

    target.last_scan_at = datetime.now(timezone.utc)

    await db.commit()
    await db.refresh(scan)
    return scan


@router.get("", response_model=List[ScanResponse])
async def list_scans(
    status: Optional[str] = None,
    skip: int = 0,
    limit: int = 50,
    db: AsyncSession = Depends(get_db),
):
    stmt = select(Scan)
    if status:
        stmt = stmt.where(Scan.status == status)
    result = await db.execute(
        stmt.order_by(Scan.created_at.desc()).offset(skip).limit(limit)
    )
    return result.scalars().all()


@router.post("", response_model=ScanResponse, status_code=status.HTTP_201_CREATED)
async def create_scan(scan_data: ScanCreate, db: AsyncSession = Depends(get_db)):
    target_ips = scan_data.target_ips or []

    if scan_data.target_id:
        result = await db.execute(
            select(Target).where(Target.id == scan_data.target_id)
        )
        target = result.scalar_one_or_none()
        if target:
            target_ips.append(target.ip_address)

    scan = Scan(
        scan_type=scan_data.scan_type,
        target_id=scan_data.target_id,
        status="pending",
        total_hosts=len(target_ips),
    )
    db.add(scan)
    await db.commit()
    await db.refresh(scan)

    return scan


@router.get("/{scan_id}", response_model=ScanResponse)
async def get_scan(scan_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(Scan).where(Scan.id == scan_id)
    )
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found"
        )
    return scan


@router.get("/{scan_id}/report", response_model=ReportResponse)
async def get_scan_report(scan_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(Scan).where(Scan.id == scan_id)
    )
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found"
        )

    result = await db.execute(
        select(Vulnerability).where(Vulnerability.scan_id == scan_id)
    )
    vulnerabilities = result.scalars().all()

    targets = []
    if scan.target_id:
        result = await db.execute(
            select(Target).where(Target.id == scan.target_id)
        )
        target = result.scalar_one_or_none()
        if target:
            targets.append(target.ip_address)

    return ReportResponse(
        scan_id=scan.id,
        scan_type=scan.scan_type,
        status=scan.status,
        start_time=scan.start_time,
        end_time=scan.end_time,
        total_hosts=scan.total_hosts,
        vulnerabilities=vulnerabilities,
        summary={"total_vulns": scan.vulnerabilities_found},
        targets_scanned=targets,
    )
