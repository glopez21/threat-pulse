"""Docker container log collector.

Reads container logs via the Docker API (either Unix socket or TCP).
Supports both the Docker SDK (if available) and a fallback via `docker logs` CLI.
"""

import asyncio
import json
import logging
import subprocess
from collections.abc import Sequence
from datetime import datetime, timezone
from typing import Any

from threatpulse_agent.collectors.base import BaseCollector

logger = logging.getLogger(__name__)


class DockerCollector(BaseCollector):
    """Collects container stdout/stderr logs via Docker API.

    Uses the Docker SDK for Python if available, with a CLI fallback.
    Tracks last-read timestamps per container to avoid duplicates.
    """

    def __init__(self, source: str, socket_path: str = "unix:///var/run/docker.sock", tail: int = 100):
        self.source = source
        self.socket_path = socket_path
        self.tail = tail
        self._since: dict[str, str] = {}
        self._client = None
        self._init_client()

    def _init_client(self):
        try:
            import docker
            self._client = docker.DockerClient(base_url=self.socket_path)
            self._client.ping()
            logger.info("Docker SDK connected")
        except Exception as e:
            logger.debug("Docker SDK unavailable (%s), using CLI fallback", e)
            self._client = None

    def collect(self) -> Sequence[dict[str, Any]]:
        if self._client:
            return self._collect_sdk()
        return self._collect_cli()

    def _collect_sdk(self) -> list[dict[str, Any]]:
        entries = []
        try:
            containers = self._client.containers.list()
        except Exception as e:
            logger.warning("Failed to list containers: %s", e)
            return entries

        for container in containers:
            try:
                since = self._since.get(container.id)
                logs = container.logs(
                    tail=self.tail,
                    since=since,
                    timestamps=True,
                    stderr=True,
                )
                if isinstance(logs, bytes):
                    logs = logs.decode("utf-8", errors="replace")
                latest_ts: str | None = None
                for line in logs.split("\n"):
                    line = line.strip()
                    if not line:
                        continue
                    ts = self._extract_timestamp(line)
                    if ts and (latest_ts is None or ts > latest_ts):
                        latest_ts = ts
                    entries.append(self._make_entry(container.name, line))
                if latest_ts:
                    self._since[container.id] = latest_ts
            except Exception as e:
                logger.debug("Failed to get logs for %s: %s", container.name, e)

        return entries

    def _collect_cli(self) -> list[dict[str, Any]]:
        entries = []
        try:
            result = subprocess.run(
                ["docker", "ps", "--format", "{{.ID}}\t{{.Names}}"],
                capture_output=True, text=True, timeout=10,
            )
            for line in result.stdout.strip().split("\n"):
                if not line or "\t" not in line:
                    continue
                cid, name = line.split("\t", 1)
                try:
                    logs = subprocess.run(
                        ["docker", "logs", "--tail", str(self.tail), "--timestamps", cid],
                        capture_output=True, text=True, timeout=10,
                    )
                    for log_line in logs.stdout.strip().split("\n"):
                        log_line = log_line.strip()
                        if not log_line:
                            continue
                        entries.append(self._make_entry(name, log_line))
                except Exception as e:
                    logger.debug("Failed to get logs for %s: %s", cid, e)
        except FileNotFoundError:
            logger.debug("docker CLI not found")
        except Exception as e:
            logger.warning("Docker CLI collect error: %s", e)

        return entries

    @staticmethod
    def _extract_timestamp(line: str) -> str | None:
        if line.startswith("20") and len(line) > 30:
            parts = line.split(" ", 1)
            if len(parts) == 2 and parts[0].replace("-", "").replace(":", "").replace("T", "").replace("Z", "").isdigit():
                return parts[0]
        return None

    def _make_entry(self, container_name: str, line: str) -> dict[str, Any]:
        ts = datetime.now(timezone.utc).isoformat()
        message = line
        line_ts = self._extract_timestamp(line)
        if line_ts:
            ts = line_ts
            message = line.split(" ", 1)[1]

        return {
            "timestamp": ts,
            "level": "info",
            "source": self.source,
            "message": message[:2000],
            "category": "container",
            "raw_data": {"container": container_name, "message": message[:5000]},
        }
