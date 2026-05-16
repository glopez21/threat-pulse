from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from typing import List
import re

from app.core.database import get_db
from app.schemas.siem import (
    DetectionRuleCreate,
    DetectionRuleResponse,
    RuleTestRequest,
    RuleTestResponse,
)
from app.models.security import DetectionRule

router = APIRouter()


@router.get("", response_model=List[DetectionRuleResponse])
async def list_rules(enabled_only: bool = False, db: AsyncSession = Depends(get_db)):
    stmt = select(DetectionRule)
    if enabled_only:
        stmt = stmt.where(DetectionRule.is_enabled == True)
    stmt = stmt.order_by(DetectionRule.severity.desc())
    result = await db.execute(stmt)
    return result.scalars().all()


@router.post(
    "", response_model=DetectionRuleResponse, status_code=status.HTTP_201_CREATED
)
async def create_rule(rule_data: DetectionRuleCreate, db: AsyncSession = Depends(get_db)):
    rule = DetectionRule(**rule_data.model_dump())
    db.add(rule)
    await db.commit()
    await db.refresh(rule)
    return rule


@router.get("/{rule_id}", response_model=DetectionRuleResponse)
async def get_rule(rule_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(DetectionRule).where(DetectionRule.id == rule_id))
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Rule not found"
        )
    return rule


@router.put("/{rule_id}", response_model=DetectionRuleResponse)
async def update_rule(
    rule_id: int, rule_data: DetectionRuleCreate, db: AsyncSession = Depends(get_db)
):
    result = await db.execute(select(DetectionRule).where(DetectionRule.id == rule_id))
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Rule not found"
        )

    for key, value in rule_data.model_dump().items():
        setattr(rule, key, value)

    await db.commit()
    await db.refresh(rule)
    return rule


@router.delete("/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_rule(rule_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(DetectionRule).where(DetectionRule.id == rule_id))
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Rule not found"
        )
    await db.delete(rule)
    await db.commit()


@router.post("/{rule_id}/test", response_model=RuleTestResponse)
async def test_rule(
    rule_id: int, test_data: RuleTestRequest, db: AsyncSession = Depends(get_db)
):
    result = await db.execute(select(DetectionRule).where(DetectionRule.id == rule_id))
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Rule not found"
        )

    log_data = test_data.log_data
    message = log_data.get("message", "")
    matched_fields = []
    confidence = 0

    if rule.pattern:
        try:
            if re.search(rule.pattern, message, re.IGNORECASE):
                matched_fields.append("pattern")
                confidence += 70
        except:
            pass

    if rule.conditions:
        conditions = rule.conditions

        if conditions.get("level") and log_data.get("level") == conditions["level"]:
            matched_fields.append("level")
            confidence += 20

        if (
            conditions.get("category")
            and log_data.get("category") == conditions["category"]
        ):
            matched_fields.append("category")
            confidence += 10

    matched = len(matched_fields) > 0

    return RuleTestResponse(
        matched=matched, matched_fields=matched_fields, confidence=min(confidence, 100)
    )


@router.patch("/{rule_id}/toggle")
async def toggle_rule(rule_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(DetectionRule).where(DetectionRule.id == rule_id))
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Rule not found"
        )

    rule.is_enabled = not rule.is_enabled
    await db.commit()
    return {"status": "updated", "is_enabled": rule.is_enabled}
