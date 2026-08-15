"""Linux log collector for threatpulse-agent — delegates to file collector."""

import logging
from pathlib import Path
from typing import Any

from threatpulse_agent.collectors.file import FileCollector

logger = logging.getLogger(__name__)

LOG_FILES = [
    "auth.log",
    "syslog",
    "kern.log",
    "dpkg.log",
    "messages",
]

AUDIT_LOG = "audit/audit.log"


class LinuxLogCollector(FileCollector):
    """Collects system logs from a standard Linux host.

    Wraps FileCollector with the standard Linux log file set.
    """

    def __init__(self, source: str, log_dir: str = "/var/log", registry_path: str = "/var/lib/threatpulse-agent/registry.json"):
        super().__init__(source=source, log_dir=log_dir, registry_path=registry_path)
        for name in LOG_FILES:
            self.add_file(name)
        self.add_file(AUDIT_LOG)
