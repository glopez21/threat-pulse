from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from typing import List, Optional

from app.core.database import get_db
from app.models.correlation import CorrelationRule
from app.schemas.correlation import (
    CorrelationRuleCreate,
    CorrelationRuleUpdate,
    CorrelationRuleResponse,
)

router = APIRouter()


@router.get("", response_model=List[CorrelationRuleResponse])
async def list_rules(
    enabled_only: bool = False,
    correlation_type: Optional[str] = None,
    severity: Optional[str] = None,
    db: Session = Depends(get_db),
):
    query = db.query(CorrelationRule)
    if enabled_only:
        query = query.filter(CorrelationRule.is_enabled == True)
    if correlation_type:
        query = query.filter(CorrelationRule.correlation_type == correlation_type)
    if severity:
        query = query.filter(CorrelationRule.severity == severity)
    return query.order_by(CorrelationRule.severity.desc()).all()


@router.post("", response_model=CorrelationRuleResponse, status_code=status.HTTP_201_CREATED)
async def create_rule(rule_data: CorrelationRuleCreate, db: Session = Depends(get_db)):
    existing = db.query(CorrelationRule).filter(CorrelationRule.name == rule_data.name).first()
    if existing:
        raise HTTPException(status_code=409, detail=f"Rule '{rule_data.name}' already exists")
    rule = CorrelationRule(**rule_data.model_dump())
    db.add(rule)
    db.commit()
    db.refresh(rule)
    return rule


@router.get("/{rule_id}", response_model=CorrelationRuleResponse)
async def get_rule(rule_id: int, db: Session = Depends(get_db)):
    rule = db.query(CorrelationRule).filter(CorrelationRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    return rule


@router.put("/{rule_id}", response_model=CorrelationRuleResponse)
async def update_rule(
    rule_id: int, rule_data: CorrelationRuleUpdate, db: Session = Depends(get_db)
):
    rule = db.query(CorrelationRule).filter(CorrelationRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    update_data = rule_data.model_dump(exclude_unset=True)
    for key, value in update_data.items():
        setattr(rule, key, value)
    db.commit()
    db.refresh(rule)
    return rule


@router.delete("/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_rule(rule_id: int, db: Session = Depends(get_db)):
    rule = db.query(CorrelationRule).filter(CorrelationRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    db.delete(rule)
    db.commit()


@router.patch("/{rule_id}/toggle")
async def toggle_rule(rule_id: int, db: Session = Depends(get_db)):
    rule = db.query(CorrelationRule).filter(CorrelationRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    rule.is_enabled = not rule.is_enabled
    db.commit()
    return {"status": "updated", "is_enabled": rule.is_enabled}
