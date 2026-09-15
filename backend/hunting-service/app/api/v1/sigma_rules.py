from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.sigma_rule import SigmaRule
from app.schemas.sigma_rules import SigmaRuleCreate, SigmaRuleResponse
from app.services.sigma_engine import SigmaEngine

router = APIRouter(prefix="/rules/sigma", tags=["sigma_rules"])


@router.get("", response_model=list[SigmaRuleResponse])
async def list_sigma_rules(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(SigmaRule).order_by(SigmaRule.created_at.desc()))
    return result.scalars().all()


@router.post("", response_model=SigmaRuleResponse, status_code=status.HTTP_201_CREATED)
async def create_sigma_rule(data: SigmaRuleCreate, db: AsyncSession = Depends(get_db)):
    rule = SigmaRule(
        name=data.name,
        description=data.description,
        rule_content=data.rule_content,
        mitre_tactics=data.mitre_tactics,
        mitre_techniques=data.mitre_techniques,
        severity=data.severity,
        log_source=data.log_source,
    )
    db.add(rule)
    await db.commit()
    await db.refresh(rule)
    return rule


@router.get("/{rule_id}", response_model=SigmaRuleResponse)
async def get_sigma_rule(rule_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(SigmaRule).where(SigmaRule.id == rule_id))
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sigma rule not found")
    return rule


@router.post("/{rule_id}/convert")
async def convert_sigma_rule(
    rule_id: int, backend: str = "splunk", db: AsyncSession = Depends(get_db)
):
    result = await db.execute(select(SigmaRule).where(SigmaRule.id == rule_id))
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sigma rule not found")
    query = SigmaEngine.convert(rule.rule_content, backend)
    return {"rule_id": rule_id, "backend": backend, "query": query}


@router.delete("/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_sigma_rule(rule_id: int, db: AsyncSession = Depends(get_db)):
    await db.execute(delete(SigmaRule).where(SigmaRule.id == rule_id))
    await db.commit()
