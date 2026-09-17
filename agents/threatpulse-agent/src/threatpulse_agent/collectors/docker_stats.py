"""Docker container stats collector.

Collects real-time resource usage (CPU, memory, network, block I/O)
from Docker containers and emits them as structured events.
Folds the stats functionality previously in container-monitor into the agent.
"""

import json
import logging
import subprocess
from collections.abc import Sequence
from datetime import datetime, timezone
from typing import Any

from threatpulse_agent.collectors.base import BaseCollector

logger = logging.getLogger(__name__)

_UNITS = {"B": 1, "KiB": 1024, "MiB": 1024**2, "GiB": 1024**3, "TiB": 1024**4}


def _parse_bytes(s: str) -> int:
    s = s.strip()
    for unit in sorted(_UNITS, key=len, reverse=True):
        if s.endswith(unit):
            try:
                return int(float(s[: -len(unit)].strip()) * _UNITS[unit])
            except (ValueError, TypeError):
                return 0
    try:
        return int(s)
    except (ValueError, TypeError):
        return 0


class DockerStatsCollector(BaseCollector):
    """Collects container resource stats via Docker CLI.

    Emits a stats event per container per poll cycle with CPU, memory,
    network I/O, and block I/O metrics.
    """

    def __init__(self, source: str):
        self.source = source
        self._seen: set[str] = set()

    def collect(self) -> Sequence[dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        try:
            raw = subprocess.run(
                ["docker", "stats", "--no-stream", "--format", "{{json .}}"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            for line in raw.stdout.strip().split("\n"):
                line = line.strip()
                if not line:
                    continue
                try:
                    stat = json.loads(line)
                    entries.append(self._make_entry(stat))
                except (json.JSONDecodeError, KeyError) as e:
                    logger.debug("Failed to parse docker stats line: %s", e)
        except FileNotFoundError:
            logger.debug("docker CLI not found for stats")
        except subprocess.TimeoutExpired:
            logger.warning("docker stats timed out")
        except Exception as e:
            logger.warning("Docker stats collection error: %s", e)
        return entries

    def _make_entry(self, stat: dict[str, Any]) -> dict[str, Any]:
        cid = stat.get("Container", stat.get("ID", "unknown"))[:12]
        name = stat.get("Name", cid).lstrip("/")

        cpu_str = stat.get("CPUPerc", "0%").replace("%", "")
        try:
            cpu_percent = float(cpu_str)
        except (ValueError, TypeError):
            cpu_percent = 0.0

        mem_usage_str = stat.get("MemUsage", "0B / 0B")
        parts = mem_usage_str.split("/")
        mem_usage = _parse_bytes(parts[0]) if parts else 0
        mem_limit = _parse_bytes(parts[1]) if len(parts) > 1 else 0
        mem_percent_str = stat.get("MemPerc", "0%").replace("%", "")
        try:
            mem_percent = float(mem_percent_str)
        except (ValueError, TypeError):
            mem_percent = 0.0

        net_io_str = stat.get("NetIO", "0B / 0B")
        net_parts = net_io_str.split("/")
        net_rx = _parse_bytes(net_parts[0]) if net_parts else 0
        net_tx = _parse_bytes(net_parts[1]) if len(net_parts) > 1 else 0

        block_io_str = stat.get("BlockIO", "0B / 0B")
        block_parts = block_io_str.split("/")
        block_read = _parse_bytes(block_parts[0]) if block_parts else 0
        block_write = _parse_bytes(block_parts[1]) if len(block_parts) > 1 else 0

        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source": self.source,
            "level": "info",
            "message": f"Container {name} stats: CPU {cpu_percent:.1f}% MEM {mem_percent:.1f}%",
            "category": "container_stats",
            "container_id": cid,
            "container_name": name,
            "container_stats": {
                "cpu_percent": round(cpu_percent, 1),
                "memory_usage": mem_usage,
                "memory_limit": mem_limit,
                "memory_percent": round(mem_percent, 1),
                "network_rx": net_rx,
                "network_tx": net_tx,
                "block_read": block_read,
                "block_write": block_write,
            },
        }
