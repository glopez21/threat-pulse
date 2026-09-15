from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.correlator import ThreatIntelligenceCorrelator
from app.core.database import get_db
from app.models.threat import ThreatLookup
from app.schemas.threat import ThreatEnrichRequest, ThreatEnrichResponse, ThreatHistoryResponse

router = APIRouter(tags=["threat-intel"])


@router.post("/api/v1/enrich", response_model=ThreatEnrichResponse)
async def enrich(
    request: ThreatEnrichRequest,
    db: AsyncSession = Depends(get_db),
):
    api_keys = {
        "virustotal": settings.vt_api_key,
        "abuseipdb": settings.abuseipdb_api_key,
        "misp": settings.misp_api_key,
        "otx": settings.otx_api_key,
        "threatfox": settings.threatfox_api_key,
        "hybrid_analysis": settings.hybrid_analysis_api_key,
        "ipinfo": settings.ipinfo_api_key,
    }

    async with ThreatIntelligenceCorrelator(api_keys=api_keys) as correlator:
        result = await correlator.enrich(request.observable, request.observable_type)

    lookup = ThreatLookup(
        observable=result.observable,
        observable_type=result.observable_type,
        malicious=result.malicious,
        confidence=result.confidence,
        sources=result.sources,
        threat_names=result.threat_names,
        raw_data=result.raw_data,
    )
    db.add(lookup)
    await db.commit()

    return ThreatEnrichResponse(
        observable=result.observable,
        observable_type=result.observable_type,
        malicious=result.malicious,
        confidence=result.confidence,
        sources=result.sources,
        threat_names=result.threat_names,
        recommendations=result.recommendations,
    )


@router.get("/api/v1/history", response_model=list[ThreatHistoryResponse])
async def list_history(
    skip: int = 0,
    limit: int = 50,
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(ThreatLookup).order_by(ThreatLookup.created_at.desc()).offset(skip).limit(limit)
    )
    return result.scalars().all()
