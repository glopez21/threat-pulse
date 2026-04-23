import socket
import time
import logging
import requests
from datetime import datetime
from typing import Optional, Dict, Any, List
from dataclasses import dataclass, field
import json
import redis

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


def _is_private_ip(ip: str) -> bool:
    if not ip:
        return True
    return ip.startswith(PRIVATE_IP_PREFIXES) or ip == "localhost"


class DataEnricher:
    def __init__(self, config: Optional[Dict] = None):
        self.config = config or {}
        self.enable_geoip = self.config.get("enable_geoip", settings.ENABLE_GEOIP)
        self.enable_dns = self.config.get("enable_dns", settings.ENABLE_DNS)
        self.enable_threat_intel = self.config.get(
            "enable_threat_intel", settings.ENABLE_THREAT_INTEL
        )
        self.dns_timeout = self.config.get("dns_timeout", settings.DNS_TIMEOUT)
        self.cache_ttl = self.config.get("cache_ttl", settings.CACHE_TTL)
        self.ipinfo_token = self.config.get("ipinfo_token", settings.IPINFO_TOKEN)

        self._geoip_cache: Dict[str, Dict] = {}
        self._dns_cache: Dict[str, Dict] = {}
        self._redis_client: Optional[redis.Redis] = None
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

            db_path = self.config.get("geoip_db_path", settings.GEOIP_DB_PATH)
            try:
                self._geoip_reader = geoip2.database.Reader(db_path)
            except FileNotFoundError:
                logger.warning("GeoIP database not found at %s, will use IPInfo API", db_path)
        except ImportError:
            logger.warning("geoip2 not installed, GeoIP will use IPInfo API")

    def enrich(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        enriched = entry.copy()
        ip = entry.get("source_ip")

        if not ip or _is_private_ip(ip):
            return enriched

        enriched["enrichment"] = {}

        if self.enable_geoip and ip:
            geo_data = self._get_geoip(ip)
            if geo_data:
                enriched["enrichment"]["geo"] = geo_data

        if self.enable_dns and ip:
            dns_data = self._get_dns(ip)
            if dns_data:
                enriched["enrichment"]["dns"] = dns_data

        if self.enable_threat_intel:
            threat_data = self._check_threat_intel(entry)
            if threat_data:
                enriched["enrichment"]["threat"] = threat_data

        enriched["enrichment"]["enriched_at"] = datetime.utcnow().isoformat()
        return enriched

    def enrich_batch(self, entries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        return [self.enrich(entry) for entry in entries]

    def _get_geoip(self, ip: str) -> Optional[Dict]:
        cache_key = f"geoip:{ip}"
        r = self._get_redis()
        cached = r.get(cache_key)
        if cached:
            return json.loads(cached)
        result = self._lookup_geoip(ip)
        if result:
            r.setex(cache_key, self.cache_ttl, json.dumps(result))
        return result

    def _lookup_geoip(self, ip: str) -> Optional[Dict]:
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
            result = self._lookup_ipinfo_fallback(ip)
        return result if result else None

    def _lookup_ipinfo_fallback(self, ip: str) -> Optional[Dict]:
        try:
            url = f"https://ipinfo.io/{ip}/json"
            if self.ipinfo_token:
                url = f"https://ipinfo.io/{ip}/json?token={self.ipinfo_token}"
            response = requests.get(url, timeout=3)
            if response.status_code == 200:
                data = response.json()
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

    def _get_dns(self, ip: str) -> Optional[Dict]:
        cache_key = f"dns:{ip}"
        r = self._get_redis()
        cached = r.get(cache_key)
        if cached:
            return json.loads(cached)
        result = self._lookup_dns(ip)
        if result:
            r.setex(cache_key, self.cache_ttl, json.dumps(result))
        return result

    def _lookup_dns(self, ip: str) -> Optional[Dict]:
        if _is_private_ip(ip):
            return None
        start = time.time()
        try:
            hostname, _, _ = socket.gethostbyaddr(ip)
            resolution_time = time.time() - start
            return {
                "hostname": hostname,
                "resolution_time_ms": round(resolution_time * 1000, 2),
            }
        except (socket.herror, socket.gaierror, OSError):
            return None

    def _check_threat_intel(self, entry: Dict[str, Any]) -> Optional[Dict]:
        ip = entry.get("source_ip")
        message = entry.get("message", "").lower()
        category = entry.get("category", "")
        result = {"score": 0, "indicators": [], "matched_rules": []}
        if ip and not _is_private_ip(ip):
            if self._check_abusech_feodo(ip):
                result["score"] += 50
                result["indicators"].append("abusech_feodo")
                result["matched_rules"].append("Feodo Tracker")
        tld_match = self._check_suspicious_tld(message)
        if tld_match:
            result["score"] += 20
            result["indicators"].append(f"suspicious_tld:{tld_match}")
            result["matched_rules"].append("Suspicious TLD")
        threat_keywords = self._check_threat_keywords(message)
        if threat_keywords:
            result["score"] += 30 * len(threat_keywords[:3])
            result["indicators"].extend(threat_keywords[:3])
            result["matched_rules"].append("Threat Keywords")
        result["category"] = (
            "malicious"
            if result["score"] >= 30
            else "suspicious"
            if result["score"] >= 10
            else "clean"
        )
        return result if result["indicators"] else None

    def _check_abusech_feodo(self, ip: str) -> bool:
        try:
            response = requests.get(
                "https://feodotracker.abuse.ch/downloads/ipblocklist.json", timeout=5
            )
            if response.status_code == 200:
                data = response.json()
                for entry in data.get("botnetcc", []):
                    if entry.get("ip_address") == ip:
                        return True
        except Exception:
            pass
        return False

    def _check_suspicious_tld(self, message: str) -> Optional[str]:
        import re

        url_pattern = re.compile(r"https?://[^/]+/([a-z]{2,})(?:\/|$)", re.IGNORECASE)
        matches = url_pattern.findall(message)
        for tld in matches:
            if tld.lower() in SUSPICIOUS_TLDS:
                return tld
        return None

    def _check_threat_keywords(self, message: str) -> List[str]:
        matched = []
        for keyword in THREAT_KEYWORDS:
            if keyword in message:
                matched.append(keyword)
        return matched

    def clear_cache(self):
        r = self._get_redis()
        keys = []
        for pattern in ["geoip:*", "dns:*"]:
            keys.extend(r.keys(pattern))
        if keys:
            r.delete(*keys)
        self._geoip_cache.clear()
        self._dns_cache.clear()


enricher = DataEnricher()
