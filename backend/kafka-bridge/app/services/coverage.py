"""Verification-lane high-water marks for the side bus.

Counts what the bridge published and what the in-process lens consumed back
from Kafka, per topic, so the deployed lane can prove it delivers everything
the Redis spine saw (delivered_pct).
"""

from __future__ import annotations

import threading
from datetime import UTC, datetime
from typing import Any

from app.core.config import settings


class Coverage:
    """Thread-safe in-process coverage counters keyed by topic."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.started_at = datetime.now(UTC).isoformat(timespec="seconds")
        self.produced: dict[str, dict[str, Any]] = {}
        self.consumed: dict[str, dict[str, Any]] = {}
        self.latest_produced: dict[str, Any] | None = None
        self.errors = 0

    @staticmethod
    def _bucket(store: dict, topic: str) -> dict:
        return store.setdefault(topic, {"message_count": 0, "last_seen": None})

    def record_produced(self, topic: str, event: dict) -> None:
        with self._lock:
            bucket = self._bucket(self.produced, topic)
            bucket["message_count"] += 1
            bucket["last_seen"] = event["timestamp"]
            self.latest_produced = event

    def record_consumed(self, topic: str) -> None:
        with self._lock:
            bucket = self._bucket(self.consumed, topic)
            bucket["message_count"] += 1
            bucket["last_seen"] = datetime.now(UTC).isoformat(timespec="milliseconds")

    def record_error(self) -> None:
        with self._lock:
            self.errors += 1

    def snapshot(self) -> dict:
        with self._lock:
            produced_total = sum(bucket["message_count"] for bucket in self.produced.values())
            consumed_total = sum(bucket["message_count"] for bucket in self.consumed.values())
            delivered_pct = (
                round(consumed_total / produced_total * 100, 2) if produced_total else None
            )
            return {
                "started_at": self.started_at,
                "topics": sorted(
                    {
                        f"{settings.TOPIC_PREFIX}.{kind}"
                        for kind in ("alert", "correlation", "threatintel", "ueba")
                    }
                ),
                "produced": {"per_topic": dict(self.produced), "total": produced_total},
                "consumed": {"per_topic": dict(self.consumed), "total": consumed_total},
                "delivered_pct": delivered_pct,
                "errors": self.errors,
            }
