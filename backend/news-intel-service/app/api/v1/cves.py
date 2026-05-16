from typing import list

from app.database import get_db
from app.models.cve_mention import CVEMention
from app.schemas.cves import CVEResponse
from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

router = APIRouter(prefix="/cves", tags=["cves"])


@router.get("", response_model=list[CVEResponse])
async def list_cves(
    severity: str = Query(default=""), limit: int = Query(default=100, le=500),
    db: AsyncSession = Depends(get_db)
):
    query = select(CVEMention).order_by(CVEMention.mentioned_at.desc()).limit(limit)
    if severity:
        query = query.where(CVEMention.severity == severity)
    result = await db.execute(query)
    return result.scalars().all()


@router.get("/{cve_id}", response_model=list[CVEResponse])
async def get_cve(cve_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(CVEMention).where(CVEMention.cve_id == cve_id)
        .order_by(CVEMention.mentioned_at.desc())
    )
    return result.scalars().all()


@router.get("/stats/summary")
async def cve_summary(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(CVEMention))
    cves = result.scalars().all()
    by_severity: dict[str, int] = {}
    unique_cves = set()
    for cve in cves:
        by_severity[cve.severity] = by_severity.get(cve.severity, 0) + 1
        unique_cves.add(cve.cve_id)
    return {"total": len(cves), "unique_cves": len(unique_cves), "by_severity": by_severity}
