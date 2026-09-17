"""File-based log collector with rotation-aware tailing."""

import json
import logging
import os
import re
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from threatpulse_agent.collectors.base import BaseCollector

logger = logging.getLogger(__name__)


class FileRegistry:
    """Tracks file positions and inodes for rotation detection.

    Persisted as JSON so positions survive agent restarts.
    """

    def __init__(self, path: str | Path = "/var/lib/threatpulse-agent/registry.json"):
        self._path = Path(path)
        self._data: dict[str, dict] = {}
        self._load()

    def _load(self):
        if self._path.exists():
            try:
                self._data = json.loads(self._path.read_text())
            except Exception as e:
                logger.warning("Failed to load registry: %s", e)
                self._data = {}

    def _save(self):
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._path.write_text(json.dumps(self._data))

    def get_position(self, path: str) -> int:
        entry = self._data.get(path, {})
        current_inode = self._get_inode(path)
        saved_inode = entry.get("inode")
        if saved_inode is not None and saved_inode != current_inode:
            return 0
        return int(entry.get("position", 0))

    def set_position(self, path: str, position: int):
        self._data[path] = {
            "position": position,
            "inode": self._get_inode(path),
            "updated": datetime.now(timezone.utc).isoformat(),
        }
        self._save()

    def _get_inode(self, path: str) -> int | None:
        try:
            return os.stat(path).st_ino
        except OSError:
            return None

    def reset(self, path: str):
        self._data.pop(path, None)
        self._save()


class FileCollector(BaseCollector):
    """Tails log files with rotation-aware position tracking."""

    def __init__(
        self,
        source: str,
        log_dir: str | Path = "/var/log",
        registry_path: str | Path = "/var/lib/threatpulse-agent/registry.json",
    ):
        self.source = source
        self.log_dir = Path(log_dir)
        self.registry = FileRegistry(registry_path)
        self._files: list[Path] = []

    def add_file(self, name: str):
        self._files.append(self.log_dir / name)

    def add_glob(self, pattern: str):
        for p in self.log_dir.glob(pattern):
            if p.is_file():
                self._files.append(p)

    def collect(self) -> Sequence[dict[str, Any]]:
        entries = []
        for path in self._files:
            if not path.exists():
                continue
            try:
                entries.extend(self._tail(path))
            except Exception as e:
                logger.debug("Error reading %s: %s", path, e)
        return entries

    def _tail(self, path: Path) -> list[dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        try:
            stat = path.stat()
            current_size = stat.st_size
        except OSError:
            return entries

        key = str(path.resolve())
        last_pos = self.registry.get_position(key)

        if current_size < last_pos:
            last_pos = 0

        if current_size == last_pos:
            return entries

        try:
            with open(path, "r", errors="replace") as f:
                f.seek(last_pos)
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    entries.append(self._make_entry(path.name, line))
                self.registry.set_position(key, f.tell())
        except Exception as e:
            logger.warning("Failed to tail %s: %s", path, e)

        return entries

    def _make_entry(self, source_name: str, message: str) -> dict[str, Any]:
        level = "info"
        if re.search(r"\b(error|fail|critical|emerg)\b", message, re.IGNORECASE):
            level = "error"
        elif re.search(r"\b(warn|warning)\b", message, re.IGNORECASE):
            level = "warning"

        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": level,
            "source": self.source,
            "message": message[:2000],
            "category": "system",
            "raw_data": {"raw": message[:5000], "file": source_name},
        }
