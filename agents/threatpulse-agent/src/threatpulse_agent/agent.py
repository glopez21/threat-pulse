"""ThreatPulse Agent — main collection and shipping loop."""

import asyncio
import logging
import os
import re
import signal
import sys
import time
from collections.abc import Sequence
from typing import Any

from threatpulse_agent.api_client import ThreatPulseAPIClient
from threatpulse_agent.collectors.base import BaseCollector
from threatpulse_agent.collectors.docker import DockerCollector
from threatpulse_agent.collectors.docker_stats import DockerStatsCollector
from threatpulse_agent.collectors.file import FileCollector
from threatpulse_agent.collectors.linux import LinuxLogCollector
from threatpulse_agent.collectors.windows import WindowsLogCollector
from threatpulse_agent.config import AgentConfig
from threatpulse_agent.queue.disk_queue import DiskQueue

try:
    from threatpulse_agent.collectors.journald import JournaldCollector
except ImportError:
    JournaldCollector = None

logger = logging.getLogger(__name__)


class ThreatPulseAgent:
    """Main agent loop: collect → enqueue → ship to API."""

    def __init__(self, config: AgentConfig):
        self.config = config
        self._running = False
        self._stats = {"collected": 0, "dropped": 0, "sent": 0, "failed": 0}
        self._exclude_res = [
            re.compile(p.strip(), re.IGNORECASE)
            for p in config.exclude_patterns_csv.split(",")
            if p.strip()
        ]

        self.client = ThreatPulseAPIClient(
            api_url=config.api_url,
            token=config.token,
            tls_verify=config.tls_verify,
            rate_limit=config.rate_limit,
        )

        self.queue = DiskQueue(
            path=config.queue_path,
            max_retries=config.queue_max_retries,
        )

        self.collectors: list[BaseCollector] = []
        self._setup_collectors()

    def _setup_collectors(self):
        if sys.platform == "win32":
            self.collectors.append(WindowsLogCollector(self.config.source))
        else:
            self.collectors.append(
                LinuxLogCollector(
                    source=self.config.source,
                    log_dir=self.config.log_dir,
                    registry_path=str(self.config.queue_path).replace("queue.db", "registry.json"),
                )
            )
            if JournaldCollector is not None:
                self.collectors.append(
                    JournaldCollector(
                        source=self.config.source,
                        units=self.config.journald_units,
                    )
                )
            self.collectors.append(
                DockerCollector(
                    source=self.config.source,
                    socket_path=self.config.docker_socket,
                    tail=self.config.docker_log_tail,
                )
            )
            if self.config.docker_stats_enabled:
                try:
                    self.collectors.append(DockerStatsCollector(source=self.config.source))
                except Exception as e:
                    logger.warning("Failed to init DockerStatsCollector: %s", e)

    def _excluded(self, entry: dict[str, Any]) -> bool:
        message = entry.get("message", "")
        return any(rx.search(message) for rx in self._exclude_res)

    async def collect_once(self) -> int:
        total = 0
        for collector in self.collectors:
            try:
                entries = collector.collect()
                if entries:
                    if self._exclude_res:
                        kept = [e for e in entries if not self._excluded(e)]
                        self._stats["dropped"] += len(entries) - len(kept)
                        entries = kept
                    if entries:
                        self.queue.put_batch(entries)
                        total += len(entries)
            except Exception as e:
                logger.error("Collector %s failed: %s", type(collector).__name__, e)
        self._stats["collected"] += total
        return total

    async def ship_once(self) -> int:
        """Drain up to max_batches_per_cycle batches. Returns total shipped."""
        total_shipped = 0
        for _ in range(self.config.max_batches_per_cycle):
            batch = self.queue.claim(batch_size=self.config.batch_size)
            if not batch:
                break

            entries = [b["payload"] for b in batch]
            ids = [b["id"] for b in batch]

            ingested = await self.client.send_batch(entries)
            if ingested > 0:
                self.queue.ack_batch(ids[:ingested])
                self._stats["sent"] += ingested
                total_shipped += ingested

            if ingested < len(entries):
                failed_ids = ids[ingested:]
                failures = [(fid, "API rejected") for fid in failed_ids]
                self.queue.fail_batch(failures)
                self._stats["failed"] += len(failed_ids)
                break

            if len(batch) < self.config.batch_size:
                break

        return total_shipped

    async def _run_loop(self):
        self._running = True
        logger.info(
            "Agent starting — api=%s collectors=%d batch=%d batches/cycle=%d queue=%s max_depth=%d excludes=%d",
            self.config.api_url,
            len(self.collectors),
            self.config.batch_size,
            self.config.max_batches_per_cycle,
            self.config.queue_path,
            self.config.queue_max_depth,
            len(self._exclude_res),
        )
        healthy = await self.client.check_health()
        if not healthy:
            logger.warning("Cannot reach ThreatPulse API at %s", self.config.api_url)

        heartbeat_cycle = 0

        while self._running:
            try:
                await self.collect_once()
            except Exception as e:
                logger.error("Collection cycle failed: %s", e)

            try:
                await self.ship_once()
            except Exception as e:
                logger.error("Shipping cycle failed: %s", e)

            try:
                self.queue.sweep(max_depth=self.config.queue_max_depth)
            except Exception as e:
                logger.error("Queue sweep failed: %s", e)

            logger.info(
                "cycle — collected: %d, dropped: %d, sent: %d, failed: %d, queued: %d, dead: %d",
                self._stats["collected"],
                self._stats["dropped"],
                self._stats["sent"],
                self._stats["failed"],
                self.queue.depth(),
                self.queue.dead_letters(),
            )

            heartbeat_cycle += 1
            if heartbeat_cycle % 5 == 0:
                await self.client.send_heartbeat(self.config.auth_url)

            for _ in range(self.config.interval):
                if not self._running:
                    break
                await asyncio.sleep(1)

        await self._shutdown()

    async def _shutdown(self):
        logger.info("Shutting down — flushing queue...")
        for _ in range(10):
            shipped = await self.ship_once()
            if shipped == 0:
                break
        self.queue.close()
        await self.client.close()
        logger.info(
            "Final stats — collected: %d, dropped: %d, sent: %d, failed: %d, queued: %d",
            self._stats["collected"],
            self._stats["dropped"],
            self._stats["sent"],
            self._stats["failed"],
            self.queue.depth(),
        )

    def run(self, daemon: bool = False):
        if daemon:
            self._daemonize()

        try:
            asyncio.run(self._run_loop())
        except KeyboardInterrupt:
            logger.info("Received shutdown signal")
            self.stop()

    def _daemonize(self):
        pid = os.fork()
        if pid > 0:
            sys.exit(0)
        os.setsid()
        pid = os.fork()
        if pid > 0:
            sys.exit(0)
        sys.stdout.flush()
        sys.stderr.flush()
        with open("/dev/null", "r") as f:
            os.dup2(f.fileno(), sys.stdin.fileno())
        logfile = "/var/log/threatpulse-agent.log"
        with open(logfile, "a") as f:
            os.dup2(f.fileno(), sys.stdout.fileno())
            os.dup2(f.fileno(), sys.stderr.fileno())
        pidfile = "/var/run/threatpulse-agent.pid"
        with open(pidfile, "w") as f:
            f.write(str(os.getpid()))

    def stop(self):
        self._running = False
