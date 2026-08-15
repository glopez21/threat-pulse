"""Base collector interface for threatpulse-agent."""

from abc import ABC, abstractmethod
from collections.abc import Sequence
from typing import Any


class BaseCollector(ABC):
    """Abstract base for all log collectors."""

    @abstractmethod
    def collect(self) -> Sequence[dict[str, Any]]:
        """Collect and return new log entries since last call.

        Each entry should have at minimum:
          - timestamp: ISO-8601 string
          - message: log content (truncated to 2000 chars)
          - source: hostname or source identifier
          - level: info/warning/error/critical
          - category: log category (system, security, audit, etc.)
        """
