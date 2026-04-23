from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any
from datetime import datetime


class LogEntryInput(BaseModel):
    timestamp: Optional[datetime] = None
    source: str
    level: str = "info"
    message: str
    source_ip: Optional[str] = None
    user: Optional[str] = None
    category: Optional[str] = None
    raw_data: Optional[Dict[str, Any]] = None


class EnrichmentResponse(BaseModel):
    original: Dict[str, Any]
    enrichment: Dict[str, Any]


class BatchEnrichmentRequest(BaseModel):
    entries: List[LogEntryInput]


class BatchEnrichmentResponse(BaseModel):
    entries: List[Dict[str, Any]]
    enriched_count: int
    failed_count: int


class GeoEnrichRequest(BaseModel):
    ip: str


class GeoEnrichResponse(BaseModel):
    ip: str
    country: Optional[str] = None
    city: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    continent: Optional[str] = None
    timezone: Optional[str] = None
    source: str


class DNSEnrichRequest(BaseModel):
    ip: str


class DNSEnrichResponse(BaseModel):
    ip: str
    hostname: Optional[str] = None
    resolution_time_ms: Optional[float] = None


class ThreatCheckRequest(BaseModel):
    ip: Optional[str] = None
    message: Optional[str] = None
    url: Optional[str] = None


class ThreatCheckResponse(BaseModel):
    score: int
    category: str
    indicators: List[str]
    matched_rules: List[str]


class EnrichmentStats(BaseModel):
    geoip_enabled: bool
    dns_enabled: bool
    threat_intel_enabled: bool
    cache_entries: int
