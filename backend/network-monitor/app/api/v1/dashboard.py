from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from datetime import datetime, timedelta

from app.core.database import get_db
from app.schemas.network import NetworkDashboard
from app.models.network import NetworkFlow, IntrusionAlert, PortScanDetection
from collections import defaultdict

router = APIRouter()


@router.get("/summary", response_model=NetworkDashboard)
async def get_dashboard_summary(db: Session = Depends(get_db)):
    now = datetime.utcnow()
    last_24h = now - timedelta(hours=24)

    flows_24h = db.query(NetworkFlow).filter(NetworkFlow.start_time >= last_24h).count()
    alerts_24h = (
        db.query(IntrusionAlert).filter(IntrusionAlert.created_at >= last_24h).count()
    )
    critical_alerts = (
        db.query(IntrusionAlert)
        .filter(IntrusionAlert.severity == "critical", IntrusionAlert.status == "open")
        .count()
    )
    port_scans = (
        db.query(PortScanDetection)
        .filter(PortScanDetection.created_at >= last_24h)
        .count()
    )

    alerts = (
        db.query(IntrusionAlert).filter(IntrusionAlert.created_at >= last_24h).all()
    )
    attack_sources = defaultdict(int)
    protocol_dist = defaultdict(int)

    for alert in alerts:
        if alert.source_ip:
            attack_sources[alert.source_ip] += 1

    flows = db.query(NetworkFlow).filter(NetworkFlow.start_time >= last_24h).all()
    for flow in flows:
        protocol_dist[flow.protocol] += 1

    top_attack_sources = [
        {"ip": ip, "count": count}
        for ip, count in sorted(
            attack_sources.items(), key=lambda x: x[1], reverse=True
        )[:5]
    ]

    return NetworkDashboard(
        total_flows_24h=flows_24h,
        total_alerts_24h=alerts_24h,
        critical_alerts=critical_alerts,
        port_scans_detected=port_scans,
        top_attack_sources=top_attack_sources,
        protocol_distribution=dict(protocol_dist),
    )
