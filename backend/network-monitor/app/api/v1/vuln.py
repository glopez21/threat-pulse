from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel
from typing import Optional, List
from datetime import datetime
import socket

from app.scanners.vuln_scanner import VulnScanner, VulnResult, COMMON_VULNS

router = APIRouter()


class VulnScanRequest(BaseModel):
    host: str
    port: int = 443
    timeout: float = 5.0


class VulnResultResponse(BaseModel):
    vuln_id: str
    name: str
    severity: str
    description: str
    host: str
    port: int
    details: Optional[str] = None


class VulnScanResponse(BaseModel):
    host: str
    scan_time: str
    total_vulns: int
    critical: int
    high: int
    medium: int
    low: int
    results: List[VulnResultResponse]


@router.post("/scan", response_model=VulnScanResponse)
async def scan_vulnerabilities(request: VulnScanRequest):
    if not request.host:
        raise HTTPException(status_code=400, detail="Host is required")

    try:
        resolved_ip = socket.gethostbyname(request.host)
    except socket.gaierror:
        raise HTTPException(
            status_code=400,
            detail=f"Cannot resolve host: {request.host}. "
            f"If scanning your local network, ensure the service has network access.",
        )

    scanner = VulnScanner(timeout=request.timeout)

    start_time = datetime.now()
    results = scanner.scan(request.host, request.port)
    end_time = datetime.now()
    duration = (end_time - start_time).total_seconds()

    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for r in results:
        sev = r.severity.lower()
        if sev in severity_counts:
            severity_counts[sev] += 1

    return VulnScanResponse(
        host=request.host,
        scan_time=f"{duration:.2f}s",
        total_vulns=len(results),
        critical=severity_counts.get("critical", 0),
        high=severity_counts.get("high", 0),
        medium=severity_counts.get("medium", 0),
        low=severity_counts.get("low", 0),
        results=[
            VulnResultResponse(
                vuln_id=r.vuln_id,
                name=r.name,
                severity=r.severity,
                description=r.description,
                host=r.host,
                port=r.port,
                details=r.details,
            )
            for r in results
        ],
    )


@router.get("/types")
async def list_vuln_types():
    return {"vulnerabilities": COMMON_VULNS}
