from datetime import datetime, timedelta
from typing import Dict, List

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ueba_service.db.database import async_session_factory
from ueba_service.db.models import DataEvent


class DataFeatureEngine:
    async def compute_features(self, user_id: str, window_hours: int = 1) -> Dict[str, float]:
        since = datetime.utcnow() - timedelta(hours=window_hours)
        events = await self._fetch_events(user_id, since)
        return self._extract(events)

    async def _fetch_events(self, user_id: str, since: datetime) -> List[DataEvent]:
        async with async_session_factory() as session:
            stmt = (
                select(DataEvent)
                .where(DataEvent.user_id == user_id, DataEvent.timestamp >= since)
                .order_by(DataEvent.timestamp)
            )
            result = await session.execute(stmt)
            return list(result.scalars().all())

    def _extract(self, events: List[DataEvent]) -> Dict[str, float]:
        total = len(events)
        if total == 0:
            return {
                "files_accessed": 0.0,
                "bytes_read": 0.0,
                "bytes_written": 0.0,
                "unique_resources": 0.0,
                "sensitive_access_count": 0.0,
                "download_volume": 0.0,
            }

        resources = set()
        sensitive = 0
        total_bytes_read = 0
        total_bytes_written = 0
        download_vol = 0

        for e in events:
            if e.resource_path:
                resources.add(e.resource_path)
            if e.is_sensitive:
                sensitive += 1
            total_bytes_read += e.bytes_read or 0
            total_bytes_written += e.bytes_written or 0
            if e.operation == "download" or e.operation == "write":
                download_vol += e.bytes_written or 0

        return {
            "files_accessed": float(total),
            "bytes_read": float(total_bytes_read),
            "bytes_written": float(total_bytes_written),
            "unique_resources": float(len(resources)),
            "sensitive_access_count": float(sensitive),
            "download_volume": float(download_vol),
        }
