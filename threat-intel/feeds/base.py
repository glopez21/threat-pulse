from abc import ABC, abstractmethod
from enum import Enum
from typing import Optional, Any
from dataclasses import dataclass, field
from datetime import datetime
import asyncio


class IOCType(str, Enum):
    IP = "ip"
    DOMAIN = "domain"
    HASH = "hash"
    URL = "url"
    EMAIL = "email"


class ThreatLevel(str, Enum):
    UNKNOWN = "unknown"
    BENIGN = "benign"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"
    CRITICAL = "critical"


@dataclass
class IOCResult:
    value: str
    ioc_type: IOCType
    threat_level: ThreatLevel
    confidence: int
    source: str
    threat_type: Optional[str] = None
    tags: list[str] = field(default_factory=list)
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    details: Optional[dict] = None
    raw_response: Optional[dict] = None

    def to_dict(self) -> dict:
        return {
            "value": self.value,
            "type": self.ioc_type.value,
            "threat_level": self.threat_level.value,
            "confidence": self.confidence,
            "source": self.source,
            "threat_type": self.threat_type,
            "tags": self.tags,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "details": self.details,
        }


class ThreatFeed(ABC):
    def __init__(self, api_key: Optional[str] = None, cache_ttl: int = 3600):
        self.api_key = api_key
        self.cache_ttl = cache_ttl
        self._cache: dict[str, tuple[IOCResult, float]] = {}

    @property
    @abstractmethod
    def name(self) -> str:
        pass

    @property
    @abstractmethod
    def supported_types(self) -> list[IOCType]:
        pass

    @abstractmethod
    async def query(self, ioc: str, ioc_type: IOCType) -> Optional[IOCResult]:
        pass

    async def query_with_cache(self, ioc: str, ioc_type: IOCType) -> Optional[IOCResult]:
        cache_key = f"{ioc_type.value}:{ioc}"
        if cache_key in self._cache:
            result, timestamp = self._cache[cache_key]
            if asyncio.get_event_loop().time() - timestamp < self.cache_ttl:
                return result
        result = await self.query(ioc, ioc_type)
        if result:
            self._cache[cache_key] = (result, asyncio.get_event_loop().time())
        return result

    def clear_cache(self):
        self._cache.clear()

    async def get_status(self) -> dict:
        return {"name": self.name, "status": "operational"}
