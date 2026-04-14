import httpx
from typing import Optional
from datetime import datetime
from .base import ThreatFeed, IOCResult, IOCType, ThreatLevel


class URLhausFeed(ThreatFeed):
    """URLhaus threat feed for malware URLs."""

    BASE_URL = "https://urlhaus-api.abuse.ch"

    @property
    def name(self) -> str:
        return "URLhaus"

    @property
    def supported_types(self) -> list[IOCType]:
        return [IOCType.URL, IOCType.DOMAIN]

    async def query(self, ioc: str, ioc_type: IOCType) -> Optional[IOCResult]:
        if ioc_type == IOCType.IP:
            endpoint = f"{self.BASE_URL}/json/host/{ioc}"
        elif ioc_type == IOCType.DOMAIN:
            endpoint = f"{self.BASE_URL}/json/host/{ioc}"
        elif ioc_type == IOCType.URL:
            endpoint = f"{self.BASE_URL}/json/url/{ioc}"
        else:
            return None

        async with httpx.AsyncClient() as client:
            try:
                response = await client.get(endpoint, timeout=10.0)
                if response.status_code != 200:
                    return None

                data = response.json()
                if data.get("query_status") == "no_results":
                    return None

                urlhaus_results = data.get("urls", []) if "urls" in data else [data]

                if not urlhaus_results:
                    return None

                first_result = urlhaus_results[0]

                threat_types = set()
                tags = []
                malware_names = []

                for result in urlhaus_results:
                    if result.get("threat"):
                        threat_types.add(result.get("threat"))
                    if result.get("tags"):
                        tags.extend(result.get("tags", []))
                    if result.get("malware_sublime"):
                        malware_names.append(result.get("malware_sublime"))

                url_status = first_result.get("url_status", "unknown")

                if url_status == "offline":
                    threat_level = ThreatLevel.SUSPICIOUS
                    confidence = 60
                elif url_status == "online":
                    threat_level = ThreatLevel.MALICIOUS
                    confidence = 90
                elif first_result.get("urlhaus_link"):
                    threat_level = ThreatLevel.MALICIOUS
                    confidence = 75
                else:
                    threat_level = ThreatLevel.SUSPICIOUS
                    confidence = 50

                threat_type_str = (
                    ", ".join(threat_types) if threat_types else "Malware Distribution"
                )

                return IOCResult(
                    value=ioc,
                    ioc_type=ioc_type,
                    threat_level=threat_level,
                    confidence=confidence,
                    source=self.name,
                    threat_type=threat_type_str,
                    tags=list(set(tags))[:10],
                    details={
                        "url_status": url_status,
                        "payloads": urlhaus_results[:5],
                        "first_seen": first_result.get("date_added"),
                        "last_updated": first_result.get("last_updated"),
                        "malware_names": list(set(malware_names))[:5],
                        "urlhaus_reference": first_result.get("urlhaus_link"),
                    },
                    raw_response=urlhaus_results,
                )
            except Exception:
                return None
