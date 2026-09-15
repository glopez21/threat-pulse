from app.scanners.threat_detector import ThreatDetector
from fastapi import APIRouter
from pydantic import BaseModel

router = APIRouter()

_detector = ThreatDetector()


class AnalyzeLogRequest(BaseModel):
    log_line: str
    source_ip: str | None = "unknown"


class AnalyzeFlowRequest(BaseModel):
    source_ip: str
    destination_ip: str
    destination_port: int
    bytes_out: int = 0
    bytes_in: int = 0


class ThreatResponse(BaseModel):
    threat_id: str
    name: str
    severity: str
    source_ip: str
    details: str
    timestamp: str


class AnalyzeResponse(BaseModel):
    detected: bool
    threat: ThreatResponse | None = None


@router.post("/analyze/log", response_model=AnalyzeResponse)
async def analyze_log(request: AnalyzeLogRequest):
    alert = _detector.analyze_log(request.log_line, request.source_ip)

    if alert:
        _detector._alerts.append(alert)
        return AnalyzeResponse(
            detected=True,
            threat=ThreatResponse(
                threat_id=alert.threat_id,
                name=alert.name,
                severity=alert.severity,
                source_ip=alert.source_ip,
                details=alert.details,
                timestamp=alert.timestamp.isoformat(),
            ),
        )

    return AnalyzeResponse(detected=False)


@router.post("/analyze/flow", response_model=AnalyzeResponse)
async def analyze_flow(request: AnalyzeFlowRequest):
    alert = _detector.analyze_flow(request.__dict__)

    if alert:
        _detector._alerts.append(alert)
        return AnalyzeResponse(
            detected=True,
            threat=ThreatResponse(
                threat_id=alert.threat_id,
                name=alert.name,
                severity=alert.severity,
                source_ip=alert.source_ip,
                details=alert.details,
                timestamp=alert.timestamp.isoformat(),
            ),
        )

    return AnalyzeResponse(detected=False)


@router.get("/alerts", response_model=list[ThreatResponse])
async def get_alerts(severity: str | None = None, limit: int = 50):
    return _detector.get_alerts(severity=severity, limit=limit)


@router.get("/types")
async def get_threat_types():
    return {"threats": _detector.get_threat_types()}
