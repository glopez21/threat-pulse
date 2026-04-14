from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from typing import List, Optional, Dict, Any
from datetime import datetime, timedelta
import random


router = APIRouter()


class CorrelateRequest(BaseModel):
    indicator: str
    indicator_type: str


class CorrelationResult(BaseModel):
    source: str
    match_type: str
    details: str
    severity: str
    timestamp: str


class CorrelateResponse(BaseModel):
    indicator: str
    indicator_type: str
    total_matches: int
    results: List[CorrelationResult]


MOCK_SIEM_EVENTS = [
    {
        "source": "SIEM-Firewall",
        "event_type": "blocked_ip",
        "details": "IP blocked due to policy",
        "severity": "high",
    },
    {
        "source": "SIEM-Auth",
        "event_type": "failed_login",
        "details": "Multiple failed login attempts",
        "severity": "medium",
    },
    {
        "source": "SIEM-IDS",
        "event_type": "intrusion_alert",
        "details": "Suspicious traffic pattern detected",
        "severity": "high",
    },
    {
        "source": "SIEM-DLP",
        "event_type": "data_leak",
        "details": "Large data transfer detected",
        "severity": "critical",
    },
    {
        "source": "SIEM-EDR",
        "event_type": "malware",
        "details": "Suspicious process executed",
        "severity": "critical",
    },
]


async def get_siem_correlation(indicator: str) -> List[Dict[str, Any]]:
    await asyncio.sleep(0.1)
    matches = []
    for event in MOCK_SIEM_EVENTS:
        matches.append(
            {
                "source": event["source"],
                "match_type": event["event_type"],
                "details": event["details"],
                "severity": event["severity"],
                "timestamp": datetime.now().isoformat(),
            }
        )
    return matches


@router.post("/correlate", response_model=CorrelateResponse)
async def correlate_indicator(request: CorrelateRequest):
    if not request.indicator:
        raise HTTPException(status_code=400, detail="Indicator is required")

    import asyncio

    matches = await get_siem_correlation(request.indicator)

    results = [CorrelationResult(**m) for m in matches]

    return CorrelateResponse(
        indicator=request.indicator,
        indicator_type=request.indicator_type,
        total_matches=len(results),
        results=results,
    )


@router.get("/siem/events")
async def get_siem_events(
    source: Optional[str] = None, severity: Optional[str] = None, limit: int = 20
):
    events = MOCK_SIEM_EVENTS.copy()
    if source:
        events = [e for e in events if source.lower() in e["source"].lower()]
    if severity:
        events = [e for e in events if e["severity"] == severity.lower()]

    return {"events": events[:limit], "total": len(events)}


@router.get("/correlation-types")
async def get_correlation_types():
    return {
        "types": [
            {"id": "ip", "name": "IP Address", "description": "Correlate by source/destination IP"},
            {"id": "domain", "name": "Domain", "description": "Correlate by domain"},
            {"id": "hash", "name": "File Hash", "description": "Correlate by file hash"},
            {"id": "url", "name": "URL", "description": "Correlate by URL"},
            {"id": "user", "name": "Username", "description": "Correlate by username"},
        ]
    }


import asyncio
