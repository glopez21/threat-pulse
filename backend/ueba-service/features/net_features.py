from datetime import datetime, timedelta
from typing import Dict, List

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ueba_service.db.database import async_session_factory
from ueba_service.db.models import NetEvent
from ueba_service.features.beaconing import BeaconingDetector


class NetFeatureEngine:
    async def compute_features(self, host_id: str, window_hours: int = 1) -> Dict[str, float]:
        since = datetime.utcnow() - timedelta(hours=window_hours)
        events = await self._fetch_events(host_id, since)
        return self._extract(events)

    async def _fetch_events(self, host_id: str, since: datetime) -> List[NetEvent]:
        async with async_session_factory() as session:
            stmt = (
                select(NetEvent)
                .where(NetEvent.host_id == host_id, NetEvent.timestamp >= since)
                .order_by(NetEvent.timestamp)
            )
            result = await session.execute(stmt)
            return list(result.scalars().all())

    def _extract(self, events: List[NetEvent]) -> Dict[str, float]:
        total = len(events)
        if total == 0:
            return {
                "unique_destinations": 0.0,
                "bytes_sent": 0.0,
                "bytes_received": 0.0,
                "unique_ports": 0.0,
                "protocol_diversity": 0.0,
                "dns_query_count": 0.0,
                "beaconing_score": 0.0,
            }

        destinations = set()
        ports = set()
        protocols = set()
        total_bytes_sent = 0
        total_bytes_recv = 0
        dns_queries = 0
        timestamps = []

        for e in events:
            if e.dst_ip:
                destinations.add(e.dst_ip)
            if e.dst_port:
                ports.add(e.dst_port)
            if e.protocol:
                protocols.add(e.protocol)
            total_bytes_sent += e.bytes_sent or 0
            total_bytes_recv += e.bytes_received or 0
            if e.dns_query:
                dns_queries += 1
            if e.timestamp:
                timestamps.append(e.timestamp.timestamp())

        beaconing_score = 0.0
        if timestamps:
            detector = BeaconingDetector()
            beaconing_score = detector.detect_periodicity(timestamps)

        return {
            "unique_destinations": float(len(destinations)),
            "bytes_sent": float(total_bytes_sent),
            "bytes_received": float(total_bytes_recv),
            "unique_ports": float(len(ports)),
            "protocol_diversity": float(len(protocols)),
            "dns_query_count": float(dns_queries),
            "beaconing_score": float(beaconing_score),
        }
