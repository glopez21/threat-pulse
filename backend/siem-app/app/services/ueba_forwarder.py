import logging
from datetime import datetime, timezone
from typing import Any, Dict, Optional

import httpx

from app.core.config import settings

logger = logging.getLogger(__name__)

_ueba_client: Optional[httpx.AsyncClient] = None

AUTH_EVENTS = {"login", "logout", "lockout", "authentication", "auth"}
NETWORK_EVENTS = {"connection", "network", "traffic", "dns", "firewall"}
DATA_EVENTS = {"data_access", "file", "download", "upload", "data_transfer"}


async def _get_client() -> Optional[httpx.AsyncClient]:
    global _ueba_client
    if _ueba_client is None or _ueba_client.is_closed:
        try:
            _ueba_client = httpx.AsyncClient(
                base_url=settings.UEBA_SERVICE_URL,
                timeout=5.0,
            )
        except Exception as e:
            logger.warning("Failed to create UEBA client: %s", e)
            return None
    return _ueba_client


async def forward_to_ueba(log) -> None:
    client = await _get_client()
    if client is None:
        return

    category = (log.category or "").lower()
    event_type = (log.level or "").lower()

    try:
        if category in AUTH_EVENTS or "auth" in (log.message or "").lower():
            payload = _build_auth_event(log)
            await client.post("/api/v1/ingest/auth", json=payload)
        elif category in NETWORK_EVENTS:
            payload = _build_net_event(log)
            await client.post("/api/v1/ingest/network", json=payload)
        elif category in DATA_EVENTS:
            payload = _build_data_event(log)
            await client.post("/api/v1/ingest/data", json=payload)
    except Exception as e:
        logger.debug("Failed to forward event to UEBA: %s", e)


def _build_auth_event(log) -> Dict[str, Any]:
    return {
        "user_id": log.user or "unknown",
        "timestamp": log.timestamp.isoformat() if log.timestamp else datetime.now(timezone.utc).isoformat(),
        "event_type": "login" if "login" in (log.message or "").lower() else log.category or "login",
        "source_ip": log.ip_address,
        "success": "fail" not in (log.message or "").lower(),
        "failure_reason": None if "fail" not in (log.message or "").lower() else "invalid_credentials",
        "auth_method": None,
        "raw_event": log.raw_data,
    }


def _build_net_event(log) -> Dict[str, Any]:
    raw = log.raw_data or {}
    return {
        "host_id": log.source_name or "unknown",
        "timestamp": log.timestamp.isoformat() if log.timestamp else datetime.now(timezone.utc).isoformat(),
        "src_ip": log.ip_address,
        "dst_ip": raw.get("dest_ip"),
        "dst_port": raw.get("dest_port"),
        "protocol": raw.get("protocol"),
        "bytes_sent": raw.get("bytes_sent", 0),
        "bytes_received": raw.get("bytes_received", 0),
        "dns_query": raw.get("dns_query"),
        "conn_state": raw.get("conn_state"),
        "raw_event": raw,
    }


def _build_data_event(log) -> Dict[str, Any]:
    raw = log.raw_data or {}
    return {
        "user_id": log.user or "unknown",
        "timestamp": log.timestamp.isoformat() if log.timestamp else datetime.now(timezone.utc).isoformat(),
        "resource_path": raw.get("resource_path"),
        "resource_type": raw.get("resource_type"),
        "operation": raw.get("operation", "read"),
        "bytes_read": raw.get("bytes_read", 0),
        "bytes_written": raw.get("bytes_written", 0),
        "is_sensitive": raw.get("is_sensitive", False),
        "classification_label": raw.get("classification_label"),
        "app_name": raw.get("app_name"),
        "raw_event": raw,
    }
