from fastapi import APIRouter, HTTPException
from typing import List
import json
import redis

from app.core.config import settings
from app.schemas.enrichment import (
    LogEntryInput,
    EnrichmentResponse,
    BatchEnrichmentRequest,
    BatchEnrichmentResponse,
    GeoEnrichRequest,
    GeoEnrichResponse,
    DNSEnrichRequest,
    DNSEnrichResponse,
    ThreatCheckRequest,
    ThreatCheckResponse,
    EnrichmentStats,
)
from app.services.enrichment import enricher, _is_private_ip

router = APIRouter()


@router.post("/enrich", response_model=EnrichmentResponse)
async def enrich_log(entry: LogEntryInput):
    enriched = enricher.enrich(entry.model_dump())
    return EnrichmentResponse(
        original=entry.model_dump(), enrichment=enriched.get("enrichment", {})
    )


@router.post("/batch", response_model=BatchEnrichmentResponse)
async def enrich_batch(request: BatchEnrichmentRequest):
    entries = [e.model_dump() for e in request.entries]
    enriched_entries = enricher.enrich_batch(entries)
    return BatchEnrichmentResponse(
        entries=enriched_entries,
        enriched_count=len(enriched_entries),
        failed_count=0,
    )


@router.post("/geo", response_model=GeoEnrichResponse)
async def enrich_geo(request: GeoEnrichRequest):
    if _is_private_ip(request.ip):
        raise HTTPException(status_code=400, detail="Cannot enrich private IP address")
    result = enricher._get_geoip(request.ip)
    source = "maxmind" if enricher._geoip_reader else "ipinfo"
    if not result:
        raise HTTPException(status_code=404, detail="GeoIP data not found")
    return GeoEnrichResponse(ip=request.ip, source=source, **result)


@router.post("/dns", response_model=DNSEnrichResponse)
async def enrich_dns(request: DNSEnrichRequest):
    if _is_private_ip(request.ip):
        raise HTTPException(status_code=400, detail="Cannot resolve private IP address")
    result = enricher._get_dns(request.ip)
    if not result:
        raise HTTPException(status_code=404, detail="DNS reverse lookup failed")
    return DNSEnrichResponse(ip=request.ip, **result)


@router.post("/threat", response_model=ThreatCheckResponse)
async def check_threat(request: ThreatCheckRequest):
    entry = {
        "source_ip": request.ip,
        "message": request.message or "",
        "url": request.url or "",
    }
    result = enricher._check_threat_intel(entry)
    if not result:
        return ThreatCheckResponse(score=0, category="clean", indicators=[], matched_rules=[])
    return ThreatCheckResponse(**result)


@router.get("/stats", response_model=EnrichmentStats)
async def get_stats():
    r = enricher._get_redis()
    cache_count = 0
    for pattern in ["geoip:*", "dns:*"]:
        cache_count += len(r.keys(pattern))
    return EnrichmentStats(
        geoip_enabled=enricher.enable_geoip,
        dns_enabled=enricher.enable_dns,
        threat_intel_enabled=enricher.enable_threat_intel,
        cache_entries=cache_count,
    )


@router.post("/cache/clear")
async def clear_cache():
    enricher.clear_cache()
    return {"status": "ok", "message": "Cache cleared"}
