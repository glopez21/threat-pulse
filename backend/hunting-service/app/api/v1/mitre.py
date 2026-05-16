from typing import list

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.sigma_rule import SigmaRule
from app.schemas.mitre import MITREMatrixResponse
from app.services.mitre_mapper import MITREMapper

router = APIRouter(prefix="/mitre", tags=["mitre"])


@router.get("/matrix", response_model=MITREMatrixResponse)
async def get_mitre_matrix():
    return MITREMatrixResponse(tactics=MITREMapper.get_matrix())


@router.get("/coverage", response_model=list[dict])
async def get_coverage(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(SigmaRule))
    rules = result.scalars().all()
    rule_dicts = [{"mitre_techniques": r.mitre_techniques} for r in rules]
    return MITREMapper.coverage_stats(rule_dicts)


@router.get("/search")
async def search_mitre(query: str = Query(default="", description="Search techniques by name or ID")):
    if not query:
        return {"results": []}
    return {"results": MITREMapper.search(query)}


@router.get("/tactics")
async def list_tactics():
    return {"tactics": MITREMapper.get_tactics()}
