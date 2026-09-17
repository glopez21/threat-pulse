"""Windows Event Log collector for threatpulse-agent."""

import asyncio
import logging
from typing import Any

logger = logging.getLogger(__name__)


class WindowsLogCollector:
    """Collects Windows Event Log entries for forwarding to ThreatPulse."""

    def __init__(self, source: str):
        self.source = source
        try:
            import win32evtlog

            self._win32evtlog = win32evtlog
            self._available = True
        except ImportError:
            self._available = False
            logger.warning("pywin32 not installed — Windows Event Log collection disabled")

    async def collect(self) -> list[dict[str, Any]]:
        if not self._available:
            return []
        return await asyncio.to_thread(self._collect_sync)

    def _collect_sync(self) -> list[dict[str, Any]]:
        entries = []
        logs = ["Security", "System", "Application"]

        for log_name in logs:
            try:
                hand = self._win32evtlog.OpenEventLog(None, log_name)
                flags = (
                    self._win32evtlog.EVENTLOG_BACKWARDS_READ
                    | self._win32evtlog.EVENTLOG_SEQUENTIAL_READ
                )
                events = self._win32evtlog.ReadEventLog(hand, flags, 0)

                for event in events[:50]:
                    entries.append(
                        {
                            "timestamp": (
                                event.TimeGenerated.isoformat()
                                if hasattr(event.TimeGenerated, "isoformat")
                                else str(event.TimeGenerated)
                            ),
                            "level": self._map_level(event.EventType),
                            "source": self.source,
                            "message": str(event.StringInserts or event.EventID)[:2000],
                            "category": "windows_event",
                            "raw_data": {
                                "event_id": event.EventID,
                                "category": event.EventCategory,
                                "type": event.EventType,
                                "source": f"Windows/{log_name}",
                            },
                        }
                    )
                self._win32evtlog.CloseEventLog(hand)
            except Exception as e:
                logger.debug("Error reading Windows event log %s: %s", log_name, e)

        return entries

    def _map_level(self, event_type: int) -> str:
        mapping = {1: "error", 2: "warning", 4: "info", 8: "critical"}
        return mapping.get(event_type, "info")
