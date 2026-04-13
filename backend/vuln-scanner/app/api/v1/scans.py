from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from typing import Optional, List
from datetime import datetime

from app.core.database import get_db
from app.schemas.vulnerability import (
    TargetCreate,
    TargetResponse,
    ScanCreate,
    ScanResponse,
    VulnerabilityResponse,
    VulnStats,
    ScanScheduleCreate,
    ScanScheduleResponse,
    ReportResponse,
)
from app.models.vulnerability import Target, Scan, Vulnerability, ScanSchedule
from app.services.scanner_service import ScanOrchestrator

router = APIRouter()


@router.post(
    "/targets", response_model=TargetResponse, status_code=status.HTTP_201_CREATED
)
async def create_target(target_data: TargetCreate, db: Session = Depends(get_db)):
    target = Target(**target_data.model_dump())
    db.add(target)
    db.commit()
    db.refresh(target)
    return target


@router.get("/targets", response_model=List[TargetResponse])
async def list_targets(active_only: bool = False, db: Session = Depends(get_db)):
    query = db.query(Target)
    if active_only:
        query = query.filter(Target.is_active == True)
    return query.all()


@router.get("/targets/{target_id}", response_model=TargetResponse)
async def get_target(target_id: int, db: Session = Depends(get_db)):
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Target not found"
        )
    return target


@router.post("/targets/{target_id}/scan", response_model=ScanResponse)
async def scan_target(
    target_id: int, scan_type: str = "basic", db: Session = Depends(get_db)
):
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Target not found"
        )

    scan = Scan(
        target_id=target_id,
        scan_type=scan_type,
        status="running",
        start_time=datetime.utcnow(),
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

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
    scan.end_time = datetime.utcnow()
    scan.hosts_scanned = len(results["hosts"])
    scan.vulnerabilities_found = results["total_vulnerabilities"]
    scan.results = results

    target.last_scan_at = datetime.utcnow()

    db.commit()
    db.refresh(scan)
    return scan


@router.get("", response_model=List[ScanResponse])
async def list_scans(
    status: Optional[str] = None,
    skip: int = 0,
    limit: int = 50,
    db: Session = Depends(get_db),
):
    query = db.query(Scan)
    if status:
        query = query.filter(Scan.status == status)
    return query.order_by(Scan.created_at.desc()).offset(skip).limit(limit).all()


@router.post("", response_model=ScanResponse, status_code=status.HTTP_201_CREATED)
async def create_scan(scan_data: ScanCreate, db: Session = Depends(get_db)):
    target_ips = scan_data.target_ips or []

    if scan_data.target_id:
        target = db.query(Target).filter(Target.id == scan_data.target_id).first()
        if target:
            target_ips.append(target.ip_address)

    scan = Scan(
        scan_type=scan_data.scan_type,
        target_id=scan_data.target_id,
        status="pending",
        total_hosts=len(target_ips),
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    return scan


@router.get("/{scan_id}", response_model=ScanResponse)
async def get_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found"
        )
    return scan


@router.get("/{scan_id}/report", response_model=ReportResponse)
async def get_scan_report(scan_id: int, db: Session = Depends(get_db)):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found"
        )

    vulnerabilities = (
        db.query(Vulnerability).filter(Vulnerability.scan_id == scan_id).all()
    )

    targets = []
    if scan.target_id:
        target = db.query(Target).filter(Target.id == scan.target_id).first()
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
