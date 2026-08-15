"""Enrichment API endpoints — now part of correlation service."""

from fastapi import APIRouter, HTTPException

from app.services.enrichment import enricher, is_private_ip

router = APIRouter()


@router.post("/enrich")
async def enrich_entry(entry: dict):
    enriched = enricher.enrich(entry)
    return {"original": entry, "enrichment": enriched.get("enrichment", {})}


@router.post("/enrich/batch")
async def enrich_batch(body: dict):
    entries = body.get("entries", [])
    enriched = enricher.enrich_batch(entries)
    return {"entries": enriched, "enriched_count": len(enriched), "failed_count": 0}


@router.post("/enrich/geo")
async def enrich_geo(body: dict):
    ip = body.get("ip", "")
    if is_private_ip(ip):
        raise HTTPException(status_code=400, detail="Cannot enrich private IP")
    result = enricher._get_geoip(ip)
    if not result:
        raise HTTPException(status_code=404, detail="GeoIP data not found")
    return {"ip": ip, **result}


@router.post("/enrich/dns")
async def enrich_dns(body: dict):
    ip = body.get("ip", "")
    if is_private_ip(ip):
        raise HTTPException(status_code=400, detail="Cannot resolve private IP")
    result = enricher._get_dns(ip)
    if not result:
        raise HTTPException(status_code=404, detail="DNS lookup failed")
    return {"ip": ip, **result}


@router.post("/enrich/threat")
async def check_threat(body: dict):
    entry = {"source_ip": body.get("ip", ""), "message": body.get("message", "")}
    result = enricher._check_threat(entry)
    if not result:
        return {"score": 0, "category": "clean", "indicators": [], "matched_rules": []}
    return result


@router.get("/enrich/stats")
async def get_enrich_stats():
    return enricher.get_stats()


@router.post("/enrich/cache/clear")
async def clear_enrich_cache():
    enricher.clear_cache()
    return {"status": "ok", "message": "Cache cleared"}
