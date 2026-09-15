from app.database import get_db
from app.models.extracted_ioc import ExtractedIOC
from app.schemas.iocs import IOCFeedResponse, IOCResponse
from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

router = APIRouter(prefix="/iocs", tags=["iocs"])


@router.get("", response_model=list[IOCResponse])
async def list_iocs(
    ioc_type: str = Query(default=""),
    severity: str = Query(default=""),
    limit: int = Query(default=100, le=500),
    db: AsyncSession = Depends(get_db),
):
    query = select(ExtractedIOC).order_by(ExtractedIOC.extracted_at.desc()).limit(limit)
    if ioc_type:
        query = query.where(ExtractedIOC.ioc_type == ioc_type)
    if severity:
        query = query.where(ExtractedIOC.severity == severity)
    result = await db.execute(query)
    return result.scalars().all()


@router.get("/feed", response_model=list[IOCFeedResponse])
async def ioc_feed(format: str = Query(default="json"), db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(ExtractedIOC).order_by(ExtractedIOC.extracted_at.desc()).limit(200)
    )
    iocs = result.scalars().all()
    return [
        IOCFeedResponse(
            type=i.ioc_type,
            value=i.value,
            severity=i.severity,
            source=i.source,
            extracted_at=i.extracted_at,
        )
        for i in iocs
    ]


@router.get("/stats")
async def ioc_stats(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(ExtractedIOC))
    iocs = result.scalars().all()
    by_type: dict[str, int] = {}
    for ioc in iocs:
        by_type[ioc.ioc_type] = by_type.get(ioc.ioc_type, 0) + 1
    return {"total": len(iocs), "by_type": by_type}
