"""Normalize spine events into the side-bus event schema.

Schema (OPERATIONS_STRATEGY.md Phase 0.4): ``timestamp, source, kind, entity,
dims`` where ``dims`` carries per-event one-hot observability features.  Each
source maps 1:1 onto a topic (``topic-per-source``).
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

from app.core.config import settings

KIND_BY_CHANNEL = {
    "alert:new": "alert",
    "correlation:alerts": "correlation",
    "threatintel:hits": "threatintel",
    "ueba:alerts": "ueba",
}

SEVERITIES = ("info", "low", "medium", "high", "critical")


def topic_for(channel: str, prefix: str = settings.TOPIC_PREFIX) -> str:
    """Topic-per-source for a spine channel."""
    kind = KIND_BY_CHANNEL.get(channel, "misc")
    return f"{prefix}.{kind}"


def _parse_payload(raw) -> dict:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", errors="replace")
    if isinstance(raw, str):
        try:
            data = json.loads(raw)
        except (ValueError, TypeError):
            return {}
        return data if isinstance(data, dict) else {}
    return {}


def _first(*values):
    for value in values:
        if value not in (None, "", []):
            return value
    return None


def _dims(payload: dict) -> dict:
    severity = str(payload.get("severity") or "info").lower()
    metadata = payload.get("metadata")
    metadata = metadata if isinstance(metadata, dict) else {}

    return {
        "severity": severity,
        **{f"sev_{sev}": int(severity == sev) for sev in SEVERITIES},
        "has_srcip": int(bool(payload.get("source_ip"))),
        "has_user": int(bool(payload.get("user"))),
        "rule_level": metadata.get("rule_level"),
        "event_count": payload.get("event_count"),
    }


def normalize(channel: str, raw, prefix: str = settings.TOPIC_PREFIX) -> dict:
    """Build a normalized side-bus event from a spine channel message."""
    payload = _parse_payload(raw)
    kind = KIND_BY_CHANNEL.get(channel, "misc")

    entity = _first(
        payload.get("entity"),
        payload.get("agent_name"),
        payload.get("user"),
        payload.get("source_ip"),
        payload.get("alert_id"),
        payload.get("id"),
        payload.get("title"),
    )

    event = {
        "timestamp": datetime.now(UTC).isoformat(timespec="milliseconds"),
        "source": payload.get("source") or kind,
        "kind": kind,
        "entity": entity,
        "dims": _dims(payload),
        "channel": channel,
    }
    if payload:
        event["payload"] = payload
    return event
