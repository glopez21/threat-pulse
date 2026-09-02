from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from typing import List, Optional
from datetime import datetime, timedelta, timezone

import httpx

from app.core.database import get_db
from app.core.config import settings
from app.models.correlation import CorrelationAlert
from app.schemas.correlation import (
    CorrelationAlertResponse,
    CorrelationAlertStats,
    CorrelationAlertAnalyzeRequest,
    CorrelationAlertForwardRequest,
)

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
    db: AsyncSession = Depends(get_db),
):
    stmt = select(CorrelationAlert)
    if severity:
        stmt = stmt.where(CorrelationAlert.severity == severity)
    if status:
        stmt = stmt.where(CorrelationAlert.status == status)
    if rule_name:
        stmt = stmt.where(CorrelationAlert.rule_name == rule_name)
    if kill_chain_stage:
        stmt = stmt.where(CorrelationAlert.kill_chain_stage == kill_chain_stage)
    if start_time:
        stmt = stmt.where(CorrelationAlert.created_at >= start_time)
    if end_time:
        stmt = stmt.where(CorrelationAlert.created_at <= end_time)
    result = await db.execute(
        stmt.order_by(CorrelationAlert.created_at.desc()).offset(skip).limit(limit)
    )
    return result.scalars().all()


@router.get("/stats", response_model=CorrelationAlertStats)
async def get_alert_stats(
    hours: int = Query(default=24, ge=1, le=168),
    db: AsyncSession = Depends(get_db),
):
    start_time = datetime.now(timezone.utc) - timedelta(hours=hours)
    result = await db.execute(
        select(CorrelationAlert).where(CorrelationAlert.created_at >= start_time)
    )
    alerts = result.scalars().all()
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
async def get_alert(alert_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(CorrelationAlert).where(CorrelationAlert.id == alert_id)
    )
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


@router.patch("/{alert_id}/acknowledge", response_model=CorrelationAlertResponse)
async def acknowledge_alert(alert_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(CorrelationAlert).where(CorrelationAlert.id == alert_id)
    )
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.status = "acknowledged"
    await db.commit()
    await db.refresh(alert)
    return alert


@router.patch("/{alert_id}/resolve", response_model=CorrelationAlertResponse)
async def resolve_alert(alert_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(CorrelationAlert).where(CorrelationAlert.id == alert_id)
    )
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.status = "resolved"
    await db.commit()
    await db.refresh(alert)
    return alert


@router.patch("/{alert_id}/analyze", response_model=CorrelationAlertResponse)
async def analyze_alert(
    alert_id: int,
    body: CorrelationAlertAnalyzeRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Mark a correlation alert as reviewed by an analyst.
    """
    result = await db.execute(
        select(CorrelationAlert).where(CorrelationAlert.id == alert_id)
    )
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    alert.status = body.status
    alert.analyst = body.analyst
    alert.analyst_notes = body.notes or alert.analyst_notes
    alert.analyzed_at = datetime.now(timezone.utc)

    await db.commit()
    await db.refresh(alert)
    return alert


@router.post("/{alert_id}/forward-augur", response_model=CorrelationAlertResponse)
async def forward_alert_to_augur(
    alert_id: int,
    body: CorrelationAlertForwardRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Forward a correlation alert to the Augur tier-2 hub.
    """
    result = await db.execute(
        select(CorrelationAlert).where(CorrelationAlert.id == alert_id)
    )
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    if not settings.AUGUR_WEBHOOK_URL:
        raise HTTPException(
            status_code=404, detail="Augur webhook URL not configured"
        )

    payload = {
        "event_type": "threatpulse_correlation_alert",
        "severity": alert.severity,
        "source": alert.rule_name,
        "agent_id": "threatpulse-correlation",
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f"),
        "title": alert.message[:512],
        "payload": {
            "rule_name": alert.rule_name,
            "attack_phase": alert.attack_phase,
            "kill_chain_stage": alert.kill_chain_stage,
            "risk_score": alert.risk_score,
            "confidence": alert.confidence,
            "matched_events": alert.matched_events,
            "notes": body.notes or "",
        },
        "context": {"alert_id": alert.id, "rule_id": alert.rule_id},
        "tags": ["threatpulse", "correlation", alert.severity],
    }
    if body.analyst:
        payload["payload"]["analyst"] = body.analyst

    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.post(settings.AUGUR_WEBHOOK_URL, json=payload)
            if not 200 <= resp.status_code < 300:
                raise HTTPException(
                    status_code=502,
                    detail=f"Augur rejected payload: {resp.status_code} {resp.text[:200]}",
                )
    except httpx.HTTPError as e:
        raise HTTPException(
            status_code=502, detail=f"Failed to forward to Augur: {e}"
        )

    alert.forwarded_to_augur = True
    alert.augur_forwarded_at = datetime.now(timezone.utc)
    if body.analyst:
        alert.analyst = body.analyst or alert.analyst
    if body.notes:
        alert.analyst_notes = body.notes

    await db.commit()
    await db.refresh(alert)
    return alert
