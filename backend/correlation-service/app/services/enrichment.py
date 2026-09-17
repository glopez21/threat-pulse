"""Data enrichment for correlation engine — GeoIP, DNS, threat intel."""

import json
import logging
import re
import socket
import time
from datetime import UTC, datetime
from typing import Any

import redis
import requests

from app.core.config import settings

logger = logging.getLogger(__name__)

PRIVATE_IP_PREFIXES = (
    "127.",
    "10.",
    "192.168.",
    "172.16.",
    "172.31.",
    "169.254.",
    "localhost",
    "::1",
    "fe80:",
    "fc00:",
)

SUSPICIOUS_TLDS = {
    "xyz",
    "top",
    "gq",
    "tk",
    "ml",
    "ga",
    "cf",
    "cc",
    "pw",
    "ws",
    "su",
    "racing",
    "download",
    "work",
}

THREAT_KEYWORDS = [
    "ransomware",
    "malware",
    "trojan",
    "backdoor",
    "keylogger",
    "botnet",
    "c2",
    "command and control",
    "payload",
    "exploit",
    "phishing",
    "scam",
    "fraud",
    "fake",
    "malicious",
]


def is_private_ip(ip: str) -> bool:
    if not ip:
        return True
    return ip.startswith(PRIVATE_IP_PREFIXES) or ip == "localhost"


class DataEnricher:
    """Enriches events with GeoIP, DNS, and threat intelligence data."""

    def __init__(self):
        self.enable_geoip = settings.ENABLE_GEOIP
        self.enable_dns = settings.ENABLE_DNS
        self.enable_threat_intel = settings.ENABLE_THREAT_INTEL
        self.dns_timeout = settings.DNS_TIMEOUT
        self.cache_ttl = settings.CACHE_TTL
        self.ipinfo_token = settings.IPINFO_TOKEN
        self._redis_client: redis.Redis | None = None
        self._geoip_reader = None
        self._init_geoip()

    def _get_redis(self) -> redis.Redis:
        if self._redis_client is None:
            self._redis_client = redis.from_url(settings.REDIS_URL, decode_responses=True)
        return self._redis_client

    def _init_geoip(self):
        if not self.enable_geoip:
            return
        try:
            import geoip2.database

            try:
                self._geoip_reader = geoip2.database.Reader(settings.GEOIP_DB_PATH)
            except FileNotFoundError:
                logger.warning("GeoIP DB not found at %s", settings.GEOIP_DB_PATH)
        except ImportError:
            logger.warning("geoip2 not installed, using IPInfo API fallback")

    def enrich(self, entry: dict[str, Any]) -> dict[str, Any]:
        enriched = entry.copy()
        ip = entry.get("source_ip") or entry.get("ip")
        if not ip or is_private_ip(ip):
            return enriched

        enriched["enrichment"] = {}
        if self.enable_geoip and ip:
            geo = self._get_geoip(ip)
            if geo:
                enriched["enrichment"]["geo"] = geo
        if self.enable_dns and ip:
            dns = self._get_dns(ip)
            if dns:
                enriched["enrichment"]["dns"] = dns
        if self.enable_threat_intel:
            threat = self._check_threat(entry)
            if threat:
                enriched["enrichment"]["threat"] = threat
        enriched["enrichment"]["enriched_at"] = datetime.now(UTC).isoformat()
        return enriched

    def enrich_batch(self, entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [self.enrich(e) for e in entries]

    def _get_geoip(self, ip: str) -> dict | None:
        r = self._get_redis()
        cached = r.get(f"geoip:{ip}")
        if cached:
            return json.loads(cached)
        result = self._lookup_geoip(ip)
        if result:
            r.setex(f"geoip:{ip}", self.cache_ttl, json.dumps(result))
        return result

    def _lookup_geoip(self, ip: str) -> dict | None:
        result = {}
        if self._geoip_reader:
            try:
                response = self._geoip_reader.city(ip)
                result = {
                    "country": response.country.name or "",
                    "city": response.city.name or "",
                    "latitude": response.location.latitude or 0.0,
                    "longitude": response.location.longitude or 0.0,
                    "continent": response.continent.code or "",
                    "timezone": response.location.time_zone or "",
                }
            except Exception:
                pass
        if not result:
            result = self._lookup_ipinfo(ip)
        return result if result else None

    def _lookup_ipinfo(self, ip: str) -> dict | None:
        try:
            url = f"https://ipinfo.io/{ip}/json"
            if self.ipinfo_token:
                url += f"?token={self.ipinfo_token}"
            resp = requests.get(url, timeout=3)
            if resp.status_code == 200:
                data = resp.json()
                coords = data.get("loc", "").split(",") if data.get("loc") else []
                return {
                    "country": data.get("country", ""),
                    "city": data.get("city", ""),
                    "latitude": float(coords[0]) if len(coords) >= 1 else 0.0,
                    "longitude": float(coords[1]) if len(coords) >= 2 else 0.0,
                    "timezone": data.get("timezone", ""),
                }
        except Exception:
            pass
        return None

    def _get_dns(self, ip: str) -> dict | None:
        r = self._get_redis()
        cached = r.get(f"dns:{ip}")
        if cached:
            return json.loads(cached)
        if is_private_ip(ip):
            return None
        start = time.time()
        try:
            hostname, _, _ = socket.gethostbyaddr(ip)
            result = {
                "hostname": hostname,
                "resolution_time_ms": round((time.time() - start) * 1000, 2),
            }
            r.setex(f"dns:{ip}", self.cache_ttl, json.dumps(result))
            return result
        except (socket.herror, socket.gaierror, OSError):
            return None

    def _check_threat(self, entry: dict[str, Any]) -> dict | None:
        ip = entry.get("source_ip") or entry.get("ip", "")
        message = entry.get("message", "").lower()
        result: dict[str, Any] = {"score": 0, "indicators": [], "matched_rules": []}
        if ip and not is_private_ip(ip):
            if self._check_feodo(ip):
                result["score"] += 50
                result["indicators"].append("abusech_feodo")
                result["matched_rules"].append("Feodo Tracker")
        tld = self._check_suspicious_tld(message)
        if tld:
            result["score"] += 20
            result["indicators"].append(f"suspicious_tld:{tld}")
            result["matched_rules"].append("Suspicious TLD")
        keywords = self._check_keywords(message)
        if keywords:
            result["score"] += 30 * min(len(keywords), 3)
            result["indicators"].extend(keywords[:3])
            result["matched_rules"].append("Threat Keywords")
        result["category"] = (
            "malicious"
            if result["score"] >= 30
            else "suspicious" if result["score"] >= 10 else "clean"
        )
        return result if result["indicators"] else None

    def _check_feodo(self, ip: str) -> bool:
        try:
            resp = requests.get(
                "https://feodotracker.abuse.ch/downloads/ipblocklist.json", timeout=5
            )
            if resp.status_code == 200:
                return any(e.get("ip_address") == ip for e in resp.json().get("botnetcc", []))
        except Exception:
            pass
        return False

    def _check_suspicious_tld(self, message: str) -> str | None:
        m = re.search(r"https?://[^/]+\.([a-z]{2,})(?:\/|$)", message, re.IGNORECASE)
        return m.group(1).lower() if m and m.group(1).lower() in SUSPICIOUS_TLDS else None

    def _check_keywords(self, message: str) -> list[str]:
        return [kw for kw in THREAT_KEYWORDS if kw in message]

    def clear_cache(self):
        r = self._get_redis()
        for pattern in ["geoip:*", "dns:*"]:
            keys = r.keys(pattern)
            if keys:
                r.delete(*keys)

    def get_stats(self) -> dict:
        r = self._get_redis()
        count = sum(len(r.keys(p)) for p in ["geoip:*", "dns:*"])
        return {
            "geoip_enabled": self.enable_geoip,
            "dns_enabled": self.enable_dns,
            "threat_intel_enabled": self.enable_threat_intel,
            "cache_entries": count,
        }


enricher = DataEnricher()
