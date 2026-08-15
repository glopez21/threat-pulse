"""Main ThreatPulse Agent — collects and forwards logs."""

import asyncio
import logging
import os
import signal
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table
from rich.live import Live
from rich.layout import Layout
from rich.panel import Panel

from threatpulse_agent.core.api_client import ThreatPulseAPIClient
from threatpulse_agent.collectors.linux import LinuxLogCollector
from threatpulse_agent.collectors.windows import WindowsLogCollector

logger = logging.getLogger(__name__)
console = Console()


class ThreatPulseAgent:
    """Agent that collects system logs and forwards them to ThreatPulse."""

    def __init__(
        self,
        api_url: str = "",
        token: str = "",
        source: str = "",
        log_dir: str = "/var/log",
        interval: int = 30,
        tls_verify: bool = True,
        rate_limit: int = 100,
        auth_url: str = "",
    ):
        self.api_url = api_url
        self.auth_url = auth_url or api_url.replace("/api/siem", "/api/auth")
        self.token = token
        self.source = source or os.uname().nodename
        self.log_dir = log_dir
        self.interval = interval
        self.client = ThreatPulseAPIClient(api_url, token, tls_verify, rate_limit)
        self._running = False
        self._stats = {"sent": 0, "failed": 0, "batches": 0}
        self._collectors = []
        self._heartbeat_counter = 0

    def _setup_collectors(self):
        if sys.platform == "win32":
            self._collectors.append(WindowsLogCollector(self.source))
        else:
            self._collectors.append(LinuxLogCollector(self.source, self.log_dir))

    async def _collect_and_send(self):
        for collector in self._collectors:
            entries = await collector.collect()
            if entries:
                ingested = await self.client.send_batch(entries)
                self._stats["sent"] += ingested
                self._stats["failed"] += len(entries) - ingested
                self._stats["batches"] += 1

    async def _run_async(self):
        self._setup_collectors()
        self._running = True

        healthy = await self.client.check_health()
        if not healthy:
            logger.warning("Cannot reach ThreatPulse API at %s — will retry", self.api_url)

        while self._running:
            try:
                await self._collect_and_send()
            except Exception as e:
                logger.error("Collection error: %s", e)
                self._stats["failed"] += 1

            self._heartbeat_counter += 1
            if self._heartbeat_counter % 5 == 0:
                await self.client.send_heartbeat(self.auth_url)

            for _ in range(self.interval):
                if not self._running:
                    break
                await asyncio.sleep(1)

        await self.client.close()

    def _display_status(self):
        layout = Layout()
        layout.split_column(
            Layout(Panel(f"ThreatPulse Agent — {self.source}", style="bold green")),
            Layout(
                Panel(
                    f"Sent: {self._stats['sent']}  |  Failed: {self._stats['failed']}  |  "
                    f"Batches: {self._stats['batches']}  |  Interval: {self.interval}s"
                )
            ),
        )
        console.clear()
        console.print(layout)

    def run(self, daemon: bool = False):
        """Run the agent, optionally as a daemon."""
        if daemon:
            self._run_daemon()
        else:
            console.print(f"[bold green]ThreatPulse Agent[/] — source: {self.source}")
            console.print(f"  API: {self.api_url}")
            console.print(f"  Interval: {self.interval}s")
            console.print("  Press Ctrl+C to stop\n")

            try:
                asyncio.run(self._run_async())
            except KeyboardInterrupt:
                pass

    def _run_daemon(self):
        """Daemonize the process."""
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
        with open("/var/log/threatpulse-agent.log", "a") as f:
            os.dup2(f.fileno(), sys.stdout.fileno())
            os.dup2(f.fileno(), sys.stderr.fileno())

        asyncio.run(self._run_async())

    def stop(self):
        self._running = False
