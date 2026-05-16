"""Linux log collector for threatpulse-agent."""

import asyncio
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

LOG_FILES = [
    "/var/log/auth.log",
    "/var/log/syslog",
    "/var/log/kern.log",
    "/var/log/dpkg.log",
    "/var/log/messages",
]

AUDIT_LOG = "/var/log/audit/audit.log"


class LinuxLogCollector:
    """Collects system logs from a Linux host."""

    def __init__(self, source: str, log_dir: str = "/var/log"):
        self.source = source
        self.log_dir = log_dir
        self._positions: dict[str, int] = {}

    async def collect(self) -> list[dict[str, Any]]:
        """Collect new log entries from standard Linux log files."""
        entries = []
        for path_str in LOG_FILES:
            path = Path(path_str)
            if not path.exists():
                continue
            try:
                entries.extend(self._tail_file(path))
            except Exception as e:
                logger.debug("Error reading %s: %s", path, e)

        audit_path = Path(AUDIT_LOG)
        if audit_path.exists():
            try:
                entries.extend(self._tail_file(audit_path))
            except Exception:
                pass

        return entries

    def _tail_file(self, path: Path) -> list[dict[str, Any]]:
        """Read new lines from a file (tail behavior)."""
        entries = []
        current_size = path.stat().st_size
        last_pos = self._positions.get(str(path), 0)

        if current_size < last_pos:
            last_pos = 0

        if current_size == last_pos:
            return entries

        with open(path, "r", errors="replace") as f:
            f.seek(last_pos)
            for line in f:
                line = line.strip()
                if not line:
                    continue
                entries.append(self._make_entry(path.name, line))

        self._positions[str(path)] = f.tell()
        return entries

    def _make_entry(self, source_name: str, message: str) -> dict[str, Any]:
        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": "info",
            "source": self.source,
            "source_name": source_name,
            "message": message[:2000],
            "category": "system",
            "raw_data": message[:5000],
        }
