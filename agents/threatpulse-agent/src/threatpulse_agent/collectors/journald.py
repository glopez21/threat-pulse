"""systemd journal collector using journalctl."""

import json
import logging
import subprocess
from collections.abc import Sequence
from datetime import datetime, timezone
from typing import Any

from threatpulse_agent.collectors.base import BaseCollector

logger = logging.getLogger(__name__)

JOURNALCTL = "/usr/bin/journalctl"

LEVEL_MAP = {
    0: "emerg",
    1: "alert",
    2: "crit",
    3: "error",
    4: "warning",
    5: "notice",
    6: "info",
    7: "debug",
}


class JournaldCollector(BaseCollector):
    """Collects logs from systemd journal via journalctl.

    Uses cursor-based tracking to only read new entries.
    Falls back to --since if cursor not available.
    """

    def __init__(self, source: str, units: list[str] | None = None):
        self.source = source
        self.units = units or []
        self._cursor: str | None = None
        self._since: str | None = None

    def collect(self) -> Sequence[dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        try:
            output = self._run_journalctl()
            if not output:
                return entries
            for line in output.strip().split("\n"):
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue
                entry = self._parse_record(record)
                if entry:
                    entries.append(entry)
        except Exception as e:
            logger.warning("journald collect error: %s", e)
        return entries

    def _run_journalctl(self) -> str:
        cmd = [JOURNALCTL, "--output", "json", "--no-pager", "-n", "500"]
        if self._cursor:
            cmd.extend(["--cursor", self._cursor, "--after-cursor", self._cursor])
        elif self._since:
            cmd.extend(["--since", self._since])
        else:
            cmd.extend(["--since", "5 minutes ago"])

        for unit in self.units:
            cmd.extend(["-u", unit])

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            if result.returncode != 0:
                logger.warning("journalctl exited %d: %s", result.returncode, result.stderr[:200])
                return ""
            return result.stdout
        except FileNotFoundError:
            logger.debug("journalctl not found on this system")
            return ""
        except subprocess.TimeoutExpired:
            logger.warning("journalctl timed out")
            return ""

    def _parse_record(self, record: dict) -> dict[str, Any] | None:
        pri = record.get("PRIORITY")
        if pri is not None:
            pri = int(pri)
        level = LEVEL_MAP.get(pri, "info") if pri is not None else "info"

        msg = record.get("MESSAGE", "")
        if not msg:
            return None

        ts_str = record.get("__REALTIME_TIMESTAMP", "")
        ts: str
        if ts_str:
            try:
                ts = datetime.fromtimestamp(int(ts_str) / 1_000_000, tz=timezone.utc).isoformat()
            except (ValueError, OSError):
                ts = datetime.now(timezone.utc).isoformat()
        else:
            ts = datetime.now(timezone.utc).isoformat()

        cursor = record.get("__CURSOR", "")
        if cursor:
            self._cursor = cursor

        return {
            "timestamp": ts,
            "level": level,
            "source": self.source,
            "message": msg[:2000],
            "category": "journald",
            "raw_data": {
                "unit": record.get("_SYSTEMD_UNIT", ""),
                "pid": record.get("_PID", ""),
                "comm": record.get("_COMM", ""),
            },
        }
