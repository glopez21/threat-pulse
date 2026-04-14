import httpx
from typing import Optional
from .base import ThreatFeed, IOCResult, IOCType, ThreatLevel


class AbuseIPDBFeed(ThreatFeed):
    """AbuseIPDB threat feed for IP reputation data."""

    BASE_URL = "https://api.abuseipdb.com/api/v2"

    @property
    def name(self) -> str:
        return "AbuseIPDB"

    @property
    def supported_types(self) -> list[IOCType]:
        return [IOCType.IP]

    async def query(self, ioc: str, ioc_type: IOCType) -> Optional[IOCResult]:
        if not self.api_key:
            return None

        headers = {"Key": self.api_key, "Accept": "application/json"}
        params = {"ipAddress": ioc, "maxAgeInDays": 90, "verbose": ""}

        async with httpx.AsyncClient() as client:
            try:
                response = await client.get(
                    f"{self.BASE_URL}/check", headers=headers, params=params
                )
                if response.status_code != 200:
                    return None

                data = response.json().get("data", {})
                abuse_confidence = data.get("abuseConfidenceScore", 0)
                isp = data.get("isp", "Unknown")
                country_code = data.get("countryCode", "")
                usage_type = data.get("usageType", "Unknown")
                is_whitelisted = data.get("isWhitelisted", False)

                if is_whitelisted:
                    threat_level = ThreatLevel.BENIGN
                    confidence = 0
                elif abuse_confidence >= 80:
                    threat_level = ThreatLevel.CRITICAL
                    confidence = abuse_confidence
                elif abuse_confidence >= 50:
                    threat_level = ThreatLevel.MALICIOUS
                    confidence = abuse_confidence
                elif abuse_confidence >= 25:
                    threat_level = ThreatLevel.SUSPICIOUS
                    confidence = abuse_confidence
                else:
                    threat_level = ThreatLevel.BENIGN
                    confidence = abuse_confidence

                tags = []
                if usage_type != "Unknown":
                    tags.append(f"isp:{usage_type}")

                return IOCResult(
                    value=ioc,
                    ioc_type=IOCType.IP,
                    threat_level=threat_level,
                    confidence=confidence,
                    source=self.name,
                    threat_type=f"IP reputation ({abuse_confidence}%)",
                    tags=tags,
                    details={
                        "isp": isp,
                        "country": country_code,
                        "usage_type": usage_type,
                        "total_reports": data.get("totalReports", 0),
                        "num_distinct_users": data.get("numDistinctUsers", 0),
                        "last_reported_at": data.get("lastReportedAt"),
                        "public\_proxy\_ VPS": data.get("isPublic", False)
                        or data.get("vps", False),
                    },
                    raw_response=data,
                )
            except Exception:
                return None
