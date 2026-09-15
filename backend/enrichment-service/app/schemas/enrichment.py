from datetime import datetime
from typing import Any

from pydantic import BaseModel


class LogEntryInput(BaseModel):
    timestamp: datetime | None = None
    source: str
    level: str = "info"
    message: str
    source_ip: str | None = None
    user: str | None = None
    category: str | None = None
    raw_data: dict[str, Any] | None = None


class EnrichmentResponse(BaseModel):
    original: dict[str, Any]
    enrichment: dict[str, Any]


class BatchEnrichmentRequest(BaseModel):
    entries: list[LogEntryInput]


class BatchEnrichmentResponse(BaseModel):
    entries: list[dict[str, Any]]
    enriched_count: int
    failed_count: int


class GeoEnrichRequest(BaseModel):
    ip: str


class GeoEnrichResponse(BaseModel):
    ip: str
    country: str | None = None
    city: str | None = None
    latitude: float | None = None
    longitude: float | None = None
    continent: str | None = None
    timezone: str | None = None
    source: str


class DNSEnrichRequest(BaseModel):
    ip: str


class DNSEnrichResponse(BaseModel):
    ip: str
    hostname: str | None = None
    resolution_time_ms: float | None = None


class ThreatCheckRequest(BaseModel):
    ip: str | None = None
    message: str | None = None
    url: str | None = None


class ThreatCheckResponse(BaseModel):
    score: int
    category: str
    indicators: list[str]
    matched_rules: list[str]


class EnrichmentStats(BaseModel):
    geoip_enabled: bool
    dns_enabled: bool
    threat_intel_enabled: bool
    cache_entries: int
