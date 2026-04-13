from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from typing import Optional, List
from datetime import datetime
from enum import Enum
import os
import httpx

app = FastAPI(
    title="Threat Intelligence Service",
    description="Threat intelligence aggregation and lookup service",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class ThreatType(str, Enum):
    ip = "ip"
    domain = "domain"
    hash = "hash"
    url = "url"
    email = "email"


class ThreatIntelEntry(BaseModel):
    id: str
    type: ThreatType
    value: str
    threat_type: str
    confidence: int = Field(ge=0, le=100)
    source: str
    first_seen: datetime
    last_seen: datetime
    tags: List[str] = []
    details: Optional[dict] = None


class PaginatedResponse(BaseModel):
    data: List[ThreatIntelEntry]
    total: int
    page: int
    per_page: int
    total_pages: int


fake_threat_db = [
    {
        "id": "1",
        "type": "ip",
        "value": "192.168.1.100",
        "threat_type": "C2 Server",
        "confidence": 95,
        "source": "MISP",
        "first_seen": datetime(2024, 1, 10),
        "last_seen": datetime(2024, 1, 15),
        "tags": ["malware", "apt", "c2"],
    },
    {
        "id": "2",
        "type": "domain",
        "value": "malicious-example.com",
        "threat_type": "Phishing",
        "confidence": 88,
        "source": "VirusTotal",
        "first_seen": datetime(2024, 1, 8),
        "last_seen": datetime(2024, 1, 14),
        "tags": ["phishing", "credential-theft"],
    },
    {
        "id": "3",
        "type": "hash",
        "value": "a1b2c3d4e5f67890abcdef",
        "threat_type": "Malware",
        "confidence": 99,
        "source": "ThreatFox",
        "first_seen": datetime(2024, 1, 5),
        "last_seen": datetime(2024, 1, 15),
        "tags": ["ransomware", "apt"],
    },
]


@app.get("/health")
async def health():
    return {"status": "healthy", "service": "threat-intel"}


@app.get("/api/threatintel/entries", response_model=PaginatedResponse)
async def list_entries(
    page: int = Query(1, ge=1),
    per_page: int = Query(20, ge=1, le=100),
    type: Optional[ThreatType] = None,
    search: Optional[str] = None,
):
    entries = fake_threat_db.copy()
    if type:
        entries = [e for e in entries if e["type"] == type]
    if search:
        entries = [e for e in entries if search.lower() in e["value"].lower()]

    total = len(entries)
    total_pages = (total + per_page - 1) // per_page
    start = (page - 1) * per_page
    end = start + per_page

    return PaginatedResponse(
        data=[ThreatIntelEntry(**e) for e in entries[start:end]],
        total=total,
        page=page,
        per_page=per_page,
        total_pages=total_pages,
    )


@app.get("/api/threatintel/lookup/{ioc}", response_model=ThreatIntelEntry)
async def lookup_ioc(ioc: str):
    for entry in fake_threat_db:
        if entry["value"] == ioc:
            return ThreatIntelEntry(**entry)
    raise HTTPException(status_code=404, detail="IOC not found")


@app.post("/api/threatintel/notify")
async def receive_threat_notification(entry: dict):
    fake_threat_db.append(
        {
            "id": str(len(fake_threat_db) + 1),
            **entry,
            "first_seen": datetime.now(),
            "last_seen": datetime.now(),
        }
    )
    return {"status": "registered"}


@app.get("/api/threatintel/stats")
async def get_stats():
    return {
        "total_entries": len(fake_threat_db),
        "by_type": {
            "ip": len([e for e in fake_threat_db if e["type"] == "ip"]),
            "domain": len([e for e in fake_threat_db if e["type"] == "domain"]),
            "hash": len([e for e in fake_threat_db if e["type"] == "hash"]),
        },
        "by_source": {
            "MISP": len([e for e in fake_threat_db if e["source"] == "MISP"]),
            "VirusTotal": len(
                [e for e in fake_threat_db if e["source"] == "VirusTotal"]
            ),
            "ThreatFox": len([e for e in fake_threat_db if e["source"] == "ThreatFox"]),
        },
    }


@app.get("/metrics")
async def metrics():
    from prometheus_client import generate_latest

    return generate_latest()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=8000)
