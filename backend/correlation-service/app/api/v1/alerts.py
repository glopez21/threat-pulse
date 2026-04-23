from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from typing import List, Optional
from datetime import datetime, timedelta

from app.core.database import get_db
from app.models.correlation import CorrelationAlert
from app.schemas.correlation import CorrelationAlertResponse, CorrelationAlertStats

router = APIRouter()


@router.get("", response_model=List[CorrelationAlertResponse])
async def list_alerts(
    severity: Optional[str] = None,
    status: Optional[str] = None,
    rule_name: Optional[str] = None,
    kill_chain_stage: Optional[str] = None,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    skip: int = 0,
    limit: int = 50,
    db: Session = Depends(get_db),
):
    query = db.query(CorrelationAlert)
    if severity:
        query = query.filter(CorrelationAlert.severity == severity)
    if status:
        query = query.filter(CorrelationAlert.status == status)
    if rule_name:
        query = query.filter(CorrelationAlert.rule_name == rule_name)
    if kill_chain_stage:
        query = query.filter(CorrelationAlert.kill_chain_stage == kill_chain_stage)
    if start_time:
        query = query.filter(CorrelationAlert.created_at >= start_time)
    if end_time:
        query = query.filter(CorrelationAlert.created_at <= end_time)
    return query.order_by(CorrelationAlert.created_at.desc()).offset(skip).limit(limit).all()


@router.get("/stats", response_model=CorrelationAlertStats)
async def get_alert_stats(
    hours: int = Query(default=24, ge=1, le=168),
    db: Session = Depends(get_db),
):
    start_time = datetime.utcnow() - timedelta(hours=hours)
    alerts = db.query(CorrelationAlert).filter(CorrelationAlert.created_at >= start_time).all()
    by_severity = {}
    by_rule = {}
    open_count = 0
    ack_count = 0
    resolved_count = 0
    attack_phases = {}
    for alert in alerts:
        by_severity[alert.severity] = by_severity.get(alert.severity, 0) + 1
        by_rule[alert.rule_name] = by_rule.get(alert.rule_name, 0) + 1
        if alert.status == "open":
            open_count += 1
        elif alert.status == "acknowledged":
            ack_count += 1
        elif alert.status == "resolved":
            resolved_count += 1
        phase = alert.attack_phase or "unknown"
        attack_phases[phase] = attack_phases.get(phase, 0) + 1
    top_phases = [
        {"phase": k, "count": v}
        for k, v in sorted(attack_phases.items(), key=lambda x: x[1], reverse=True)[:5]
    ]
    return CorrelationAlertStats(
        total=len(alerts),
        open=open_count,
        acknowledged=ack_count,
        resolved=resolved_count,
        by_severity=by_severity,
        by_rule=by_rule,
        top_attack_phases=top_phases,
    )


@router.get("/{alert_id}", response_model=CorrelationAlertResponse)
async def get_alert(alert_id: int, db: Session = Depends(get_db)):
    alert = db.query(CorrelationAlert).filter(CorrelationAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


@router.patch("/{alert_id}/acknowledge", response_model=CorrelationAlertResponse)
async def acknowledge_alert(alert_id: int, db: Session = Depends(get_db)):
    alert = db.query(CorrelationAlert).filter(CorrelationAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.status = "acknowledged"
    db.commit()
    db.refresh(alert)
    return alert


@router.patch("/{alert_id}/resolve", response_model=CorrelationAlertResponse)
async def resolve_alert(alert_id: int, db: Session = Depends(get_db)):
    alert = db.query(CorrelationAlert).filter(CorrelationAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.status = "resolved"
    db.commit()
    db.refresh(alert)
    return alert
