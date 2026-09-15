from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.yara_rule import YaraRule
from app.schemas.yara_rules import YaraMatchRequest, YaraRuleCreate, YaraRuleResponse
from app.services.yara_engine import YaraEngine

router = APIRouter(prefix="/rules/yara", tags=["yara_rules"])


@router.get("", response_model=list[YaraRuleResponse])
async def list_yara_rules(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(YaraRule).order_by(YaraRule.created_at.desc()))
    return result.scalars().all()


@router.post("", response_model=YaraRuleResponse, status_code=status.HTTP_201_CREATED)
async def create_yara_rule(data: YaraRuleCreate, db: AsyncSession = Depends(get_db)):
    rule = YaraRule(
        name=data.name,
        description=data.description,
        rule_content=data.rule_content,
        mitre_techniques=data.mitre_techniques,
        category=data.category,
        severity=data.severity,
    )
    db.add(rule)
    await db.commit()
    await db.refresh(rule)
    return rule


@router.get("/{rule_id}", response_model=YaraRuleResponse)
async def get_yara_rule(rule_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(YaraRule).where(YaraRule.id == rule_id))
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="YARA rule not found")
    return rule


@router.post("/{rule_id}/match")
async def match_yara_rule(
    rule_id: int, request: YaraMatchRequest, db: AsyncSession = Depends(get_db)
):
    result = await db.execute(select(YaraRule).where(YaraRule.id == rule_id))
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="YARA rule not found")
    matches = YaraEngine.match(rule.rule_content, request.file_content)
    return {
        "rule_id": rule_id,
        "rule_name": rule.name,
        "matches": matches,
        "matched": len(matches) > 0,
    }


@router.delete("/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_yara_rule(rule_id: int, db: AsyncSession = Depends(get_db)):
    await db.execute(delete(YaraRule).where(YaraRule.id == rule_id))
    await db.commit()
