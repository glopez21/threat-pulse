from collections import defaultdict
from datetime import UTC, datetime, timedelta

from app.core.database import get_db
from app.models.network import IntrusionAlert, NetworkFlow, PortScanDetection
from app.schemas.network import NetworkDashboard
from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

router = APIRouter()


@router.get("/summary", response_model=NetworkDashboard)
async def get_dashboard_summary(db: AsyncSession = Depends(get_db)):
    now = datetime.now(UTC)
    last_24h = now - timedelta(hours=24)

    result = await db.execute(
        select(func.count()).select_from(NetworkFlow).where(NetworkFlow.start_time >= last_24h)
    )
    flows_24h = result.scalar()

    result = await db.execute(
        select(func.count())
        .select_from(IntrusionAlert)
        .where(IntrusionAlert.created_at >= last_24h)
    )
    alerts_24h = result.scalar()

    result = await db.execute(
        select(func.count())
        .select_from(IntrusionAlert)
        .where(
            IntrusionAlert.severity == "critical",
            IntrusionAlert.status == "open",
        )
    )
    critical_alerts = result.scalar()

    result = await db.execute(
        select(func.count())
        .select_from(PortScanDetection)
        .where(PortScanDetection.created_at >= last_24h)
    )
    port_scans = result.scalar()

    result = await db.execute(select(IntrusionAlert).where(IntrusionAlert.created_at >= last_24h))
    alerts = result.scalars().all()

    attack_sources: defaultdict[str, int] = defaultdict(int)
    protocol_dist: defaultdict[str, int] = defaultdict(int)

    for alert in alerts:
        if alert.source_ip:
            attack_sources[alert.source_ip] += 1

    result = await db.execute(select(NetworkFlow).where(NetworkFlow.start_time >= last_24h))
    flows = result.scalars().all()
    for flow in flows:
        protocol_dist[flow.protocol] += 1

    top_attack_sources = [
        {"ip": ip, "count": count}
        for ip, count in sorted(attack_sources.items(), key=lambda x: x[1], reverse=True)[:5]
    ]

    return NetworkDashboard(
        total_flows_24h=flows_24h,
        total_alerts_24h=alerts_24h,
        critical_alerts=critical_alerts,
        port_scans_detected=port_scans,
        top_attack_sources=top_attack_sources,
        protocol_distribution=dict(protocol_dist),
    )
