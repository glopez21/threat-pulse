import httpx
from typing import Optional
from .base import ThreatFeed, IOCResult, IOCType, ThreatLevel


class HybridAnalysisFeed(ThreatFeed):
    """Hybrid Analysis (CAPEv2) sandbox feed."""

    BASE_URL = "https://www.hybrid-analysis.com/api/v2"

    @property
    def name(self) -> str:
        return "Hybrid Analysis"

    @property
    def supported_types(self) -> list[IOCType]:
        return [IOCType.HASH, IOCType.URL]

    async def query(self, ioc: str, ioc_type: IOCType) -> Optional[IOCResult]:
        if not self.api_key:
            return None

        if ioc_type == IOCType.HASH:
            return await self._query_by_hash(ioc)

        if ioc_type == IOCType.URL:
            return await self._query_by_url(ioc)

        return None

    async def _query_by_hash(self, ioc: str) -> Optional[IOCResult]:
        headers = {
            "api-key": self.api_key,
            "Content-Type": "application/json",
        }

        async with httpx.AsyncClient() as client:
            try:
                response = await client.post(
                    f"{self.BASE_URL}/search/hash",
                    headers=headers,
                    json={"hash": ioc},
                )
                if response.status_code != 200:
                    return None

                data = response.json()
                if not data or len(data) == 0:
                    return None

                first_result = data[0]
                verdict = first_result.get("verdict", "")
                threat_level = self._map_verdict(verdict)

                return IOCResult(
                    value=ioc,
                    ioc_type=IOCType.HASH,
                    threat_level=threat_level,
                    confidence=first_result.get("threat_score", 0),
                    source=self.name,
                    threat_type=first_result.get("detection_name", "Unknown"),
                    tags=first_result.get("tags", []),
                    details={
                        "verdict": verdict,
                        "sha256": first_result.get("sha256"),
                        "environment": first_result.get("environmentDescription"),
                        "submit_date": first_result.get("submit_date"),
                    },
                    raw_response=first_result,
                )
            except Exception:
                return None

    async def _query_by_url(self, ioc: str) -> Optional[IOCResult]:
        headers = {
            "api-key": self.api_key,
            "Content-Type": "application/json",
        }

        async with httpx.AsyncClient() as client:
            try:
                response = await client.post(
                    f"{self.BASE_URL}/search/url",
                    headers=headers,
                    json={"url": ioc},
                )
                if response.status_code != 200:
                    return None

                data = response.json()
                if not data or len(data) == 0:
                    return None

                first_result = data[0]
                verdict = first_result.get("verdict", "")

                if verdict == "malicious":
                    threat_level = ThreatLevel.MALICIOUS
                    confidence = 85
                elif verdict == "suspicious":
                    threat_level = ThreatLevel.SUSPICIOUS
                    confidence = 60
                else:
                    threat_level = ThreatLevel.BENIGN
                    confidence = 20

                return IOCResult(
                    value=ioc,
                    ioc_type=IOCType.URL,
                    threat_level=threat_level,
                    confidence=confidence,
                    source=self.name,
                    threat_type="Malware URL",
                    details={
                        "verdict": verdict,
                        "domain_screenshot": first_result.get("screenshot"),
                        "last_submission": first_result.get("last_submit"),
                    },
                    raw_response=first_result,
                )
            except Exception:
                return None

    def _map_verdict(self, verdict: str) -> ThreatLevel:
        mapping = {
            "malicious": ThreatLevel.MALICIOUS,
            "suspicious": ThreatLevel.SUSPICIOUS,
            "benign": ThreatLevel.BENIGN,
            "no specific threat": ThreatLevel.BENIGN,
        }
        return mapping.get(verdict, ThreatLevel.UNKNOWN)
