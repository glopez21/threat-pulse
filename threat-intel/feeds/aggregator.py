import os
import asyncio
from typing import Optional
from dataclasses import dataclass, field
from datetime import datetime
import redis.asyncio as redis

from .base import ThreatFeed, IOCResult, IOCType, ThreatLevel
from .abuseipdb import AbuseIPDBFeed
from .otx import AlienVaultOTXFeed
from .urlhaus import URLhausFeed
from .hybrid_analysis import HybridAnalysisFeed
from .shodan import ShodanFeed


@dataclass
class AggregatedResult:
    value: str
    ioc_type: IOCType
    overall_threat_level: ThreatLevel
    overall_confidence: int
    sources_queried: int
    sources_matched: int
    results: list[IOCResult] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "value": self.value,
            "type": self.ioc_type.value,
            "threat_level": self.overall_threat_level.value,
            "confidence": self.overall_confidence,
            "sources_queried": self.sources_queried,
            "sources_matched": self.sources_matched,
            "results": [r.to_dict() for r in self.results],
            "recommendations": self.recommendations,
        }


class ThreatIntelAggregator:
    def __init__(self, redis_client: Optional[redis.Redis] = None):
        self.redis = redis_client
        self.feeds: list[ThreatFeed] = []
        self._initialize_feeds()

    def _initialize_feeds(self):
        abuseipdb_key = os.getenv("ABUSEIPDB_API_KEY")
        if abuseipdb_key:
            self.feeds.append(AbuseIPDBFeed(api_key=abuseipdb_key))

        otx_key = os.getenv("OTX_API_KEY")
        if otx_key:
            self.feeds.append(AlienVaultOTXFeed(api_key=otx_key))

        shodan_key = os.getenv("SHODAN_API_KEY")
        if shodan_key:
            self.feeds.append(ShodanFeed(api_key=shodan_key))

        hybrid_key = os.getenv("HYBRID_ANALYSIS_API_KEY")
        if hybrid_key:
            self.feeds.append(HybridAnalysisFeed(api_key=hybrid_key))

        self.feeds.append(URLhausFeed())

    def _detect_ioc_type(self, ioc: str) -> Optional[IOCType]:
        import ipaddress
        import re

        url_pattern = re.compile(r"^https?://", re.IGNORECASE)
        if url_pattern.match(ioc):
            return IOCType.URL

        hash_patterns = [
            r"^[a-fA-F0-9]{32}$",
            r"^[a-fA-F0-9]{40}$",
            r"^[a-fA-F0-9]{64}$",
        ]
        for pattern in hash_patterns:
            import re

            if re.match(pattern, ioc):
                return IOCType.HASH

        email_pattern = re.compile(r"^[\w\.-]+@[\w\.-]+\.\w+$")
        if email_pattern.match(ioc):
            return IOCType.EMAIL

        try:
            ipaddress.ip_address(ioc)
            return IOCType.IP
        except ValueError:
            pass

        domain_pattern = re.compile(
            r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
        )
        if domain_pattern.match(ioc):
            return IOCType.DOMAIN

        return None

    def _aggregate_confidence(self, results: list[IOCResult]) -> tuple[ThreatLevel, int]:
        if not results:
            return ThreatLevel.UNKNOWN, 0

        weighted_sum = 0
        total_weight = 0
        threat_counts = {
            ThreatLevel.CRITICAL: 0,
            ThreatLevel.MALICIOUS: 0,
            ThreatLevel.SUSPICIOUS: 0,
            ThreatLevel.BENIGN: 0,
        }

        for result in results:
            weight = result.confidence / 100.0
            weighted_sum += result.confidence * weight
            total_weight += weight
            threat_counts[result.threat_level] += 1

        if total_weight > 0:
            avg_confidence = int(weighted_sum / total_weight)
        else:
            avg_confidence = 0

        if threat_counts[ThreatLevel.CRITICAL] > 0:
            return ThreatLevel.CRITICAL, min(100, avg_confidence + 10)
        elif threat_counts[ThreatLevel.MALICIOUS] >= 2:
            return ThreatLevel.MALICIOUS, min(95, avg_confidence + 5)
        elif threat_counts[ThreatLevel.MALICIOUS] > 0:
            return ThreatLevel.MALICIOUS, avg_confidence
        elif threat_counts[ThreatLevel.SUSPICIOUS] > 0:
            return ThreatLevel.SUSPICIOUS, avg_confidence
        elif threat_counts[ThreatLevel.BENIGN] == len(results):
            return ThreatLevel.BENIGN, 100 - avg_confidence
        else:
            return ThreatLevel.UNKNOWN, avg_confidence

    def _generate_recommendations(self, results: list[IOCResult], ioc_type: IOCType) -> list[str]:
        recommendations = []

        critical_results = [r for r in results if r.threat_level == ThreatLevel.CRITICAL]
        malicious_results = [r for r in results if r.threat_level == ThreatLevel.MALICIOUS]

        if critical_results:
            recommendations.append("Block at perimeter firewall")
            recommendations.append("Notify SOC immediately")
            if ioc_type == IOCType.IP:
                recommendations.append("Investigate source and target systems")

        if malicious_results:
            recommendations.append("Add to blocklist")
            recommendations.append("Create detection rule")

        if ioc_type == IOCType.IP:
            for r in results:
                if r.source == "AbuseIPDB" and r.confidence > 50:
                    recommendations.append("Report to AbuseIPDB")
                    break

        if ioc_type in [IOCType.DOMAIN, IOCType.URL]:
            for r in results:
                if r.source == "URLhaus":
                    recommendations.append("Block domain at DNS level")
                    break

        if ioc_type == IOCType.HASH:
            recommendations.append("YARA rule for detection")
            recommendations.append("Quarantine file if found")

        return list(set(recommendations))

    async def query(self, ioc: str) -> AggregatedResult:
        ioc_type = self._detect_ioc_type(ioc)
        if not ioc_type:
            return AggregatedResult(
                value=ioc,
                ioc_type=IOCType.IP,
                overall_threat_level=ThreatLevel.UNKNOWN,
                overall_confidence=0,
                sources_queried=0,
                sources_matched=0,
            )

        if self.redis:
            cached = await self.redis.get(f"threat:{ioc}")
            if cached:
                import json

                data = json.loads(cached)
                return AggregatedResult(**data)

        results: list[IOCResult] = []
        tasks = []

        for feed in self.feeds:
            if ioc_type in feed.supported_types:
                tasks.append(self._query_feed(feed, ioc, ioc_type))

        feed_results = await asyncio.gather(*tasks, return_exceptions=True)

        for result in feed_results:
            if isinstance(result, IOCResult):
                results.append(result)

        threat_level, confidence = self._aggregate_confidence(results)
        recommendations = self._generate_recommendations(results, ioc_type)

        aggregated = AggregatedResult(
            value=ioc,
            ioc_type=ioc_type,
            overall_threat_level=threat_level,
            overall_confidence=confidence,
            sources_queried=len(tasks),
            sources_matched=len(results),
            results=results,
            recommendations=recommendations,
        )

        if self.redis:
            import json

            await self.redis.setex(
                f"threat:{ioc}",
                3600,
                json.dumps(aggregated.to_dict()),
            )

        return aggregated

    async def _query_feed(
        self, feed: ThreatFeed, ioc: str, ioc_type: IOCType
    ) -> Optional[IOCResult]:
        try:
            return await feed.query(ioc, ioc_type)
        except Exception:
            return None

    async def get_status(self) -> dict:
        statuses = []
        for feed in self.feeds:
            try:
                status = await feed.get_status()
                statuses.append(status)
            except Exception:
                statuses.append({"name": feed.name, "status": "error"})
        return {"feeds": statuses, "total": len(self.feeds)}


def create_aggregator(redis_url: Optional[str] = None) -> ThreatIntelAggregator:
    redis_client = None
    if redis_url:
        redis_client = redis.from_url(redis_url)
    return ThreatIntelAggregator(redis_client)
