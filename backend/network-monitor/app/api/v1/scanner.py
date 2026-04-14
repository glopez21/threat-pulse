from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel
from typing import Optional, List
from datetime import datetime
import socket

from app.scanners.port_scanner import PortScanner, PortResult, COMMON_PORTS

router = APIRouter()


class ScanRequest(BaseModel):
    host: str
    ports: Optional[str] = None
    port_range: Optional[str] = None
    quick: bool = False
    full: bool = False
    timeout: float = 1.0


class PortResultResponse(BaseModel):
    port: int
    is_open: bool
    service: str
    banner: Optional[str] = None


class ScanResponse(BaseModel):
    host: str
    scan_time: str
    total_ports_scanned: int
    open_ports: int
    results: List[PortResultResponse]


@router.post("/scan", response_model=ScanResponse)
async def scan_ports(request: ScanRequest):
    if not request.host:
        raise HTTPException(status_code=400, detail="Host is required")

    try:
        resolved_ip = socket.gethostbyname(request.host)
    except socket.gaierror:
        raise HTTPException(
            status_code=400,
            detail=f"Cannot resolve host: {request.host}. "
            f"If scanning your local network, ensure the service is running with host network access.",
        )

    scanner = PortScanner(timeout=request.timeout)

    start_time = datetime.now()

    ports = None
    if request.quick:
        ports = list(COMMON_PORTS.keys())
    elif request.port_range:
        ports = None
    elif request.ports:
        ports = [int(p.strip()) for p in request.ports.split(",")]
    else:
        ports = list(COMMON_PORTS.keys())

    if request.full:
        results = scanner.full_scan(request.host)
    else:
        results = scanner.scan(request.host, ports=ports, port_range=request.port_range)

    end_time = datetime.now()
    duration = (end_time - start_time).total_seconds()

    open_results = [r for r in results if r.is_open]

    return ScanResponse(
        host=f"{request.host} ({resolved_ip})" if resolved_ip != request.host else request.host,
        scan_time=f"{duration:.2f}s",
        total_ports_scanned=len(ports) if ports else (1024 if request.full else len(COMMON_PORTS)),
        open_ports=len(open_results),
        results=[
            PortResultResponse(port=r.port, is_open=r.is_open, service=r.service, banner=r.banner)
            for r in open_results
        ],
    )


@router.get("/services")
async def list_services():
    return {"services": COMMON_PORTS}


def is_valid_host(host: str) -> bool:
    try:
        socket.gethostbyname(host)
        return True
    except socket.gaierror:
        return False
