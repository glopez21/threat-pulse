from collections import defaultdict
from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from typing import Optional, List
from datetime import datetime
from enum import Enum
import os
import httpx
import time

from api.graphql import RateLimiter, WebhookManager, create_rate_limiter, create_webhook_manager
from api.webhook_client import WebhookSender, WebhookEvent
from feeds.aggregator import ThreatIntelAggregator, create_aggregator

REDIS_URL = os.getenv("REDIS_URL", "redis://redis:6379")
aggregator = create_aggregator(REDIS_URL if REDIS_URL else None)

rate_limiter = create_rate_limiter(
    requests_per_minute=int(os.getenv("RATE_LIMIT", "60")),
    burst=int(os.getenv("RATE_BURST", "10")),
)
webhook_manager = create_webhook_manager()
webhook_sender = WebhookSender()

from app.metrics import setup_metrics

app = FastAPI(
    title="Threat Intelligence Service",
    description="Threat intelligence aggregation and lookup service",
    version="1.0.0",
)

setup_metrics(app)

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
async def lookup_ioc(ioc: str, use_feeds: bool = True):
    if use_feeds:
        try:
            result = await aggregator.query(ioc)
            if result and result.sources_matched > 0:
                first = result.results[0] if result.results else None
                return ThreatIntelEntry(
                    id=f"feed-{ioc[:16]}",
                    type=ThreatType(result.ioc_type.value),
                    value=result.value,
                    threat_type=result.results[0].threat_type if first else "Unknown",
                    confidence=result.overall_confidence,
                    source=", ".join(r.source for r in result.results),
                    first_seen=(
                        result.results[0].first_seen
                        if first and result.results[0].first_seen
                        else datetime.now()
                    ),
                    last_seen=(
                        result.results[0].last_seen
                        if first and result.results[0].last_seen
                        else datetime.now()
                    ),
                    tags=list(set(tag for r in result.results for tag in r.tags)),
                    details=result.to_dict(),
                )
        except Exception:
            pass

    for entry in fake_threat_db:
        if entry["value"] == ioc:
            return ThreatIntelEntry(**entry)
    raise HTTPException(status_code=404, detail="IOC not found in local DB or threat feeds")


@app.get("/api/threatintel/enrich/{ioc}")
async def enrich_ioc(ioc: str):
    try:
        result = await aggregator.query(ioc)
        return (
            result.to_dict()
            if result
            else {"value": ioc, "results": [], "sources_queried": 0, "sources_matched": 0}
        )
    except Exception:
        return {"value": ioc, "results": [], "sources_queried": 0, "sources_matched": 0}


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
    by_type = defaultdict(int)
    by_source = defaultdict(int)
    for e in fake_threat_db:
        by_type[e.get("type", "unknown")] += 1
        by_source[e.get("source", "unknown")] += 1
    return {
        "total_entries": len(fake_threat_db),
        "by_type": dict(by_type),
        "by_source": dict(by_source),
    }


@app.get("/metrics")
async def metrics():
    from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


class WebhookInput(BaseModel):
    name: str
    url: str
    events: List[str]
    secret: Optional[str] = None
    enabled: bool = True


@app.get("/api/threatintel/webhooks")
async def list_webhooks():
    return {"webhooks": webhook_manager.list_all()}


@app.post("/api/threatintel/webhooks")
async def register_webhook(webhook: WebhookInput):
    result = webhook_manager.register(
        name=webhook.name,
        url=webhook.url,
        events=webhook.events,
        secret=webhook.secret,
        enabled=webhook.enabled,
    )
    return result


@app.delete("/api/threatintel/webhooks/{name}")
async def delete_webhook(name: str):
    success = webhook_manager.unregister(name)
    if not success:
        raise HTTPException(status_code=404, detail="Webhook not found")
    return {"status": "deleted", "name": name}


class RateLimitInput(BaseModel):
    requests_per_minute: int = 60
    burst: int = 10


@app.get("/api/threatintel/rate-limit/status")
async def rate_limit_status(identifier: str = "default"):
    allowed, remaining = rate_limiter.check(identifier)
    return {
        "allowed": allowed,
        "remaining": remaining,
        "requests_per_minute": rate_limiter.requests_per_minute,
    }


@app.post("/api/threatintel/rate-limit/reset")
async def reset_rate_limit(identifier: str):
    rate_limiter.reset(identifier)
    return {"status": "reset", "identifier": identifier}


@app.get("/api/threatintel/feeds/status")
async def feeds_status():
    feeds = []

    for feed_name, env_var in [
        ("AbuseIPDB", "ABUSEIPDB_API_KEY"),
        ("AlienVault OTX", "OTX_API_KEY"),
        ("Shodan", "SHODAN_API_KEY"),
        ("Hybrid Analysis", "HYBRID_ANALYSIS_API_KEY"),
    ]:
        api_key = os.getenv(env_var)
        feeds.append(
            {
                "name": feed_name,
                "configured": bool(api_key),
                "env_var": env_var,
                "status": "connected" if api_key else "not_configured",
            }
        )

    feeds.append(
        {
            "name": "URLhaus",
            "configured": True,
            "env_var": None,
            "status": "connected",
        }
    )

    return {"feeds": feeds}


class GraphQLRequest(BaseModel):
    query: str
    variables: Optional[dict] = None
    operation_name: Optional[str] = None


@app.post("/api/graphql")
async def graphql_endpoint(request: GraphQLRequest):
    query = request.query.strip()

    query_lower = query.lower()

    if "query incidents" in query_lower or "query {" in query_lower:
        if "incidents" in query_lower:
            return {"data": {"incidents": []}}
        if "alerts" in query_lower:
            return {"data": {"alerts": []}}
        if "threatintel" in query_lower:
            return {"data": {"threatIntel": []}}
        if "networkstats" in query_lower:
            return {
                "data": {
                    "networkStats": {
                        "connections": 0,
                        "bytes_in": 0,
                        "bytes_out": 0,
                        "anomalies": 0,
                    }
                }
            }
        if "vulnsummary" in query_lower:
            return {"data": {"vulnSummary": {"critical": 0, "high": 0, "medium": 0, "low": 0}}}

    if "mutation" in query_lower:
        return {"data": {}, "errors": [{"message": "Mutation not implemented"}]}

    return {"data": {}, "errors": [{"message": "Invalid query"}]}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=8000)
