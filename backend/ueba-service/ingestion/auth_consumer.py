import uuid
from datetime import datetime
from typing import Any, Dict, Optional

from ueba_service.db.models import AuthEvent
from ueba_service.ingestion.consumer import BaseEventConsumer


class AuthEventConsumer(BaseEventConsumer):
    STREAM_KEY = "stream:auth"

    async def validate(self, payload: Any) -> None:
        if not payload.user_id:
            raise ValueError("user_id is required")
        if not payload.event_type:
            raise ValueError("event_type is required")

    async def enrich(self, payload: Any) -> Any:
        if payload.source_ip and not payload.geo_lat:
            geo = await self._geo_lookup(payload.source_ip)
            if geo:
                payload.geo_city = geo.get("city")
                payload.geo_country = geo.get("country")
                payload.geo_lat = geo.get("lat")
                payload.geo_lon = geo.get("lon")
        return payload

    async def to_orm(self, payload: Any) -> AuthEvent:
        return AuthEvent(
            id=uuid.uuid4(),
            timestamp=payload.timestamp or datetime.utcnow(),
            user_id=payload.user_id,
            event_type=payload.event_type,
            source_ip=payload.source_ip,
            geo_city=payload.geo_city,
            geo_country=payload.geo_country,
            geo_lat=payload.geo_lat,
            geo_lon=payload.geo_lon,
            device_id=payload.device_id,
            user_agent=payload.user_agent,
            success=1 if payload.success else 0,
            failure_reason=payload.failure_reason,
            auth_method=payload.auth_method,
            raw_event=payload.raw_event,
        )

    async def _geo_lookup(self, ip: str) -> Optional[Dict[str, Any]]:
        if ip in ("127.0.0.1", "::1", "localhost"):
            return {"city": "localhost", "country": "local", "lat": 0.0, "lon": 0.0}
        return None
