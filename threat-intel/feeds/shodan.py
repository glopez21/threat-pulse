import httpx
from typing import Optional
from .base import ThreatFeed, IOCResult, IOCType, ThreatLevel


class ShodanFeed(ThreatFeed):
    """Shodan internet scanning feed for device exposure assessment."""

    BASE_URL = "https://api.shodan.io"

    @property
    def name(self) -> str:
        return "Shodan"

    @property
    def supported_types(self) -> list[IOCType]:
        return [IOCType.IP, IOCType.DOMAIN]

    async def query(self, ioc: str, ioc_type: IOCType) -> Optional[IOCResult]:
        if not self.api_key:
            return None

        async with httpx.AsyncClient() as client:
            try:
                response = await client.get(
                    f"{self.BASE_URL}/shodan/host/{ioc}",
                    params={"key": self.api_key},
                )
                if response.status_code != 200:
                    return None

                data = response.json()
                if "error" in data:
                    return None

                tags = []
                if data.get("tags"):
                    tags = [t.get("name") for t in data.get("tags", [])]

                vulns = data.get("vulns", [])
                if vulns:
                    threat_level = ThreatLevel.CRITICAL
                    confidence = min(95, 50 + len(vulns) * 10)
                    threat_type = f"Vulnerabilities: {len(vulns)}"
                elif data.get("isp", "").lower() in ["cloud provider", "hosting"]:
                    threat_level = ThreatLevel.SUSPICIOUS
                    confidence = 40
                    threat_type = "Cloud/Hosting"
                else:
                    threat_level = ThreatLevel.BENIGN
                    confidence = 20
                    threat_type = "Internet-exposed device"

                ports = data.get("ports", [])[:10]
                domains = data.get("domains", [])[:5]
                os_info = data.get("os", "Unknown")
                asn = data.get("asn", "")

                return IOCResult(
                    value=ioc,
                    ioc_type=ioc_type,
                    threat_level=threat_level,
                    confidence=confidence,
                    source=self.name,
                    threat_type=threat_type,
                    tags=tags,
                    details={
                        "ports": ports,
                        "protocols": data.get("protocols", []),
                        "services": [s.get("product") for s in data.get("data", [])[:5]],
                        "domains": domains,
                        "os": os_info,
                        "asn": asn,
                        "isp": data.get("isp"),
                        "org": data.get("org"),
                        "country": data.get("country_name"),
                        "city": data.get("city"),
                        "vulnerabilities": vulns,
                    },
                    raw_response=data,
                )
            except Exception:
                return None
