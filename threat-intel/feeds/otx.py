import httpx
from typing import Optional
from datetime import datetime
from .base import ThreatFeed, IOCResult, IOCType, ThreatLevel


class AlienVaultOTXFeed(ThreatFeed):
    """AlienVault OTX (Open Threat Exchange) feed."""

    BASE_URL = "https://otx.alienvault.com/api/v1"

    @property
    def name(self) -> str:
        return "AlienVault OTX"

    @property
    def supported_types(self) -> list[IOCType]:
        return [IOCType.IP, IOCType.DOMAIN, IOCType.HASH, IOCType.URL]

    async def query(self, ioc: str, ioc_type: IOCType) -> Optional[IOCResult]:
        if not self.api_key:
            return None

        headers = {"X-OTX-API-KEY": self.api_key}

        endpoint_map = {
            IOCType.IP: "IPv4",
            IOCType.DOMAIN: "domain",
            IOCType.HASH: "file",
            IOCType.URL: "url",
        }

        endpoint = endpoint_map.get(ioc_type)
        if not endpoint:
            return None

        async with httpx.AsyncClient() as client:
            try:
                response = await client.get(
                    f"{self.BASE_URL}/indicators/{endpoint}/{ioc}",
                    headers=headers,
                )
                if response.status_code != 200:
                    return None

                data = response.json()
                result = data.get("result", {})

                pulse_count = len(result.get("pulse", []))
                if pulse_count == 0:
                    return None

                threat_types = set()
                tags = []
                malware_families = []

                for pulse in result.get("pulse", []):
                    for tag in pulse.get("tags", []):
                        tags.append(tag)
                    for indicator in pulse.get("indicators", []):
                        if indicator.get("type") == ioc_type.value:
                            threat_types.add(indicator.get("threat_type_name", "unknown"))
                    for family in pulse.get("malware_families", []):
                        malware_families.append(family.get("name", ""))

                threat_type_str = ", ".join(threat_types) if threat_types else "Unknown"

                if pulse_count >= 5:
                    threat_level = ThreatLevel.CRITICAL
                    confidence = min(95, 50 + pulse_count * 5)
                elif pulse_count >= 2:
                    threat_level = ThreatLevel.MALICIOUS
                    confidence = min(85, 40 + pulse_count * 10)
                else:
                    threat_level = ThreatLevel.SUSPICIOUS
                    confidence = min(70, 30 + pulse_count * 15)

                return IOCResult(
                    value=ioc,
                    ioc_type=ioc_type,
                    threat_level=threat_level,
                    confidence=confidence,
                    source=self.name,
                    threat_type=threat_type_str,
                    tags=list(set(tags))[:10],
                    details={
                        "pulse_count": pulse_count,
                        "pulse_names": [p.get("name") for p in result.get("pulse", [])[:5]],
                        "malware_families": list(set(malware_families))[:5],
                        "created": result.get("created"),
                        "modified": result.get("modified"),
                    },
                    raw_response=result,
                )
            except Exception:
                return None
