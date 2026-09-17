"""UDP syslog ingest for the SIEM.

Listens for RFC3164/RFC5424 syslog datagrams (e.g. rsyslog forwarded from
managed hosts) and feeds them through the same detection pipeline as the
HTTP ingest endpoints.

The host port is typically 5514 so it does not clash with LogSentry's
syslog listener on 514.
"""

import asyncio
import logging
import re
from datetime import datetime

from app.api.v1.logs import _process_log_entry
from app.core.config import settings
from app.core.database import async_session_factory
from app.schemas.siem import LogEntryCreate

logger = logging.getLogger(__name__)

_RFC5424 = re.compile(r"^<(\d+)>\S+\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+-\s+-\s+(.*)$")
_RFC3164 = re.compile(r"^<(\d+)>(\w+\s+\d+\s+\d+:\d+:\d+)\s+(\S+)\s+(\S+):\s+(.*)$")
_IP = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")
_USER = re.compile(r"\b(?:user|for)\s+([A-Za-z0-9_.-]+)\b")

_SEVERITY_LEVELS = {
    0: "emergency",
    1: "alert",
    2: "critical",
    3: "error",
    4: "warning",
    5: "notice",
    6: "info",
    7: "debug",
}


def parse_syslog_line(line: str) -> LogEntryCreate | None:
    """Parse a single syslog line into a LogEntryCreate (or None)."""
    line = line.strip()
    if not line:
        return None

    pri, timestamp, host, app, content = None, None, None, None, None

    m = _RFC5424.match(line)
    if m:
        pri, timestamp, host, app, _procid, content = m.groups()
    else:
        m = _RFC3164.match(line)
        if m:
            pri, timestamp, host, app, content = m.groups()

    if not content:
        content = line

    severity = _SEVERITY_LEVELS.get(int(pri) & 0x07, "info") if pri else "info"
    level = {
        "emergency": "critical",
        "alert": "critical",
        "critical": "critical",
        "error": "error",
        "warning": "warn",
        "notice": "info",
        "info": "info",
        "debug": "debug",
    }.get(severity, "info")

    ts: datetime | None = None
    if timestamp:
        try:
            ts = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        except ValueError:
            ts = None

    ip_match = _IP.search(content)
    ip = ip_match.group(0) if ip_match else None

    user_match = _USER.search(content)
    user = user_match.group(1) if user_match else None

    return LogEntryCreate(
        timestamp=ts,
        level=level,
        source=host or "syslog",
        message=content,
        category="syslog",
        ip_address=ip,
        user=user,
        raw_data={"syslog_priority": pri, "host": host, "process": app},
    )


class SyslogListener:
    """Async UDP syslog server feeding the SIEM detection pipeline."""

    def __init__(self, host: str = "0.0.0.0", port: int | None = None, max_queue: int = 5000):
        self.host = host
        self.port: int = port or int(getattr(settings, "SYSLOG_PORT", 5514))
        self.max_queue = max_queue
        self._transport: asyncio.DatagramTransport | None = None
        self._queue: asyncio.Queue | None = None
        self._worker: asyncio.Task | None = None

    async def start(self) -> None:
        self._queue = asyncio.Queue(maxsize=self.max_queue)
        assert self._queue is not None
        queue = self._queue
        loop = asyncio.get_running_loop()
        self._transport, _ = await loop.create_datagram_endpoint(
            lambda: _SyslogProtocol(queue),
            local_addr=(self.host, self.port),
        )
        self._worker = asyncio.ensure_future(self._run_worker())
        logger.info("Syslog listener started on udp://%s:%s", self.host, self.port)

    async def stop(self) -> None:
        if self._transport:
            self._transport.close()
        if self._worker:
            self._worker.cancel()
            try:
                await self._worker
            except asyncio.CancelledError:
                pass

    async def _run_worker(self) -> None:
        assert self._queue is not None
        while True:
            line = await self._queue.get()
            try:
                await self._process(line)
            except Exception as e:
                logger.debug("syslog ingest error: %s", e)
            finally:
                self._queue.task_done()

    async def _process(self, line: str) -> None:
        entry = parse_syslog_line(line)
        if entry is None:
            return
        async with async_session_factory() as db:
            await _process_log_entry(entry, db)


class _SyslogProtocol(asyncio.DatagramProtocol):
    def __init__(self, queue: asyncio.Queue):
        self._queue = queue

    def datagram_received(self, data: bytes, addr) -> None:
        for line in data.decode("utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            if self._queue.full():
                try:
                    self._queue.get_nowait()
                    self._queue.task_done()
                except asyncio.QueueEmpty:
                    pass
            try:
                self._queue.put_nowait(line)
            except asyncio.QueueFull:
                pass

    def error_received(self, exc) -> None:
        logger.debug("syslog transport error: %s", exc)
