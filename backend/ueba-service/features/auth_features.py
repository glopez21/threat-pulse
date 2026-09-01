import math
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Dict, List

from sqlalchemy import select

from db.database import async_session_factory
from db.models import AuthEvent


class AuthFeatureEngine:
    def __init__(self):
        self.off_hours_start = 20
        self.off_hours_end = 6

    async def compute_features(self, user_id: str, window_hours: int = 1) -> Dict[str, float]:
        since = datetime.now(timezone.utc) - timedelta(hours=window_hours)
        events = await self._fetch_events(user_id, since)
        return self._extract(events)

    async def attacker_ip(self, user_id: str, window_hours: int = 1) -> str | None:
        """Dominant source IP among failed logons for this user (the likely attacker)."""
        since = datetime.now(timezone.utc) - timedelta(hours=window_hours)
        async with async_session_factory() as session:
            stmt = (
                select(AuthEvent.source_ip)
                .where(
                    AuthEvent.user_id == user_id,
                    AuthEvent.timestamp >= since,
                    AuthEvent.success.is_(False),
                )
            )
            result = await session.execute(stmt)
            ips = [r for r in result.scalars().all() if r]
        if not ips:
            return None
        return Counter(ips).most_common(1)[0][0]

    async def _fetch_events(self, user_id: str, since: datetime) -> List[AuthEvent]:
        async with async_session_factory() as session:
            stmt = (
                select(AuthEvent)
                .where(AuthEvent.user_id == user_id, AuthEvent.timestamp >= since)
                .order_by(AuthEvent.timestamp)
            )
            result = await session.execute(stmt)
            return list(result.scalars().all())

    def _extract(self, events: List[AuthEvent]) -> Dict[str, float]:
        total = len(events)
        if total == 0:
            return {
                "logon_count": 0.0,
                "unique_geos": 0.0,
                "unique_devices": 0.0,
                "geo_distance_from_prev": 0.0,
                "failed_logon_ratio": 0.0,
                "off_hours_ratio": 0.0,
                "hour_entropy": 0.0,
            }

        geos = set()
        devices = set()
        failed = 0
        off_hours = 0
        hours = []

        for e in events:
            geo_key = f"{e.geo_lat}_{e.geo_lon}" if e.geo_lat and e.geo_lon else "unknown"
            geos.add(geo_key)
            if e.device_id:
                devices.add(e.device_id)
            if not e.success:
                failed += 1
            if e.timestamp:
                h = e.timestamp.hour
                hours.append(h)
                if h >= self.off_hours_start or h < self.off_hours_end:
                    off_hours += 1

        geo_dist = 0.0
        geo_coords = [(e.geo_lat, e.geo_lon) for e in events if e.geo_lat and e.geo_lon]
        if len(geo_coords) >= 2:
            lat1, lon1 = geo_coords[0]
            lat2, lon2 = geo_coords[-1]
            geo_dist = self._haversine(lat1, lon1, lat2, lon2)

        hour_entropy = 0.0
        if hours:
            counts = Counter(hours)
            total_h = len(hours)
            hour_entropy = -sum((c / total_h) * math.log2(c / total_h) for c in counts.values())

        return {
            "logon_count": float(total),
            "unique_geos": float(len(geos)),
            "unique_devices": float(len(devices)),
            "geo_distance_from_prev": float(geo_dist),
            "failed_logon_ratio": float(failed / total),
            "off_hours_ratio": float(off_hours / total),
            "hour_entropy": float(hour_entropy),
        }

    @staticmethod
    def _haversine(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
        R = 6371.0
        dlat = math.radians(lat2 - lat1)
        dlon = math.radians(lon2 - lon1)
        a = math.sin(dlat / 2) ** 2 + math.cos(math.radians(lat1)) * math.cos(math.radians(lat2)) * math.sin(dlon / 2) ** 2
        c = 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))
        return R * c
