"""Basic C2 (Command & Control) infrastructure heuristics — Community Edition.

This is a deliberately simplified build of ThreatPulse's preemptive C2
detection. It keeps the analysis pipeline and interface intact but limits
detection to well-known, textbook indicators:

- connections to commonly abused ports
- simple DGA-style domain name patterns

The full private edition additionally performs jitter-based beacon interval
analysis, Shannon-entropy DGA scoring, and signature matching for known C2
frameworks (Cobalt Strike, Sliver, Havoc, BruteRatel, Nighthawk, Metasploit).
"""

import re
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any

BEACONING_TIME_WINDOW_HOURS = 24
BEACONING_MIN_EVENTS = 3

# Ports commonly associated with C2 listeners and reverse shells
SUSPICIOUS_PORTS = {4444, 5555, 6666, 7777, 9001, 9002, 10001, 10002, 31337, 44445, 50050}

# Simple heuristic for algorithmically generated domain names
DGA_REGEX = re.compile(
    r"^(https?://)?"
    r"[a-z]{2,5}[0-9]{1,3}[a-z]{0,3}\.(com|net|org|top|xyz|click|work|info)"
    r"(:?\d+)?(/.*)?$",
    re.IGNORECASE,
)


class C2Detector:
    """Detects basic C2 infrastructure indicators from event streams.

    Tracks per-source-IP connection counts and inspects events for
    suspicious destination ports and DGA-style domains.
    """

    def __init__(self):
        self._beacon_tracker: dict[str, list[datetime]] = defaultdict(list)

    def analyze_event(self, event: dict[str, Any]) -> dict[str, Any] | None:
        source_ip = event.get("source_ip") or event.get("src_ip")
        message = event.get("message", "")
        domain = event.get("domain") or self._extract_domain(message)
        dst_port = event.get("destination_port") or event.get("dst_port")
        dst_port_int = int(dst_port) if dst_port else None

        indicators: list[str] = []
        score = 0
        confidence = 0.0

        if dst_port_int and dst_port_int in SUSPICIOUS_PORTS:
            indicators.append(f"suspicious_port:{dst_port_int}")
            score += 15
            confidence = max(confidence, 0.3)

        if domain and DGA_REGEX.search(domain):
            indicators.append(f"dga_pattern:{domain}")
            score += 30
            confidence = max(confidence, 0.5)

        if not indicators:
            return None

        beacon_count = self._count_recent_events(source_ip)
        return {
            "ioc_type": "c2_infrastructure",
            "source_ip": source_ip,
            "domain": domain,
            "indicators": indicators,
            "risk_score": min(score, 100),
            "confidence": round(min(confidence + (beacon_count * 0.05), 1.0), 2),
            "beacon_count": beacon_count,
            "auto_escalate": False,
            "detected_at": datetime.now(UTC).isoformat(),
            "framework_match": None,
        }

    def record_event(self, source_ip: str | None):
        """Record a connection event for the given source IP."""
        if source_ip:
            now = datetime.now(UTC)
            self._beacon_tracker[source_ip].append(now)
            cutoff = now - timedelta(hours=BEACONING_TIME_WINDOW_HOURS)
            self._beacon_tracker[source_ip] = [
                t for t in self._beacon_tracker[source_ip] if t > cutoff
            ]

    def _count_recent_events(self, source_ip: str | None) -> int:
        if not source_ip:
            return 0
        return len(self._beacon_tracker.get(source_ip, []))

    @staticmethod
    def _extract_domain(message: str) -> str | None:
        m = re.search(
            r"(?:https?://)?([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\."
            r"(?:com|net|org|top|xyz|click|work|info|cc|io|co|uk|ru|cn|tk))"
            r"(?:/|:|\s|$)",
            message,
        )
        return m.group(1) if m else None

    def get_stats(self) -> dict[str, Any]:
        return {
            "tracked_ips": len(self._beacon_tracker),
            "active_beacons": sum(
                1 for ts in self._beacon_tracker.values() if len(ts) >= BEACONING_MIN_EVENTS
            ),
        }
