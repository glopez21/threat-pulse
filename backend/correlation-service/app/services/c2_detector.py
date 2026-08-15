"""Preemptive C2 (Command & Control) infrastructure detection.

Detects beaconing, DGA domains, and known C2 framework patterns
before a full compromise occurs. This is the core preemptive capability
that differentiates ThreatPulse from reactive SIEMs.
"""

import math
import re
import statistics
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

C2_FRAMEWORK_PATTERNS: dict[str, list[str]] = {
    "Sliver": [
        r"/[a-z0-9]{16}/[a-z]{4}\.js(?:$|[\s/?])",
        r"/sliver/",
        r"grpc|protobuf.*stager",
    ],
    "Havoc": [
        r"/havoc/",
        r"/api/demon",
        r"/[a-z0-9]{8}\.(?:dll|exe|bin)",
    ],
    "BruteRatel": [
        r"/badger/",
        r"/cobalt/",
        r"bruteratel",
    ],
    "Nighthawk": [
        r"/nighthawk/",
        r"/tasking/",
        r"nighthawk.*c2",
    ],
    "Metasploit": [
        r"/api/v\d+/auth",
        r"/core/version",
        r"/core/channel",
        r"metasploit|meterpreter|shellcode",
    ],
    "Cobalt Strike": [
        r"/[a-z0-9]{4}\.js(?:$|[\s/?])",
        r"/__utm[a-z](?:$|/)",
        r"/[a-z]{2}/\d+\.(?:jpg|png|gif)",
        r"malleable.*C2|malleable.*profile",
    ],
}

DGA_REGEX = re.compile(
    r"^(https?://)?"
    r"[a-z]{2,5}[0-9]{1,3}[a-z]{0,3}\.(com|net|org|top|xyz|click|work|info)"
    r"(:?\d+)?(/.*)?$",
    re.IGNORECASE,
)

BEACONING_TIME_WINDOW = timedelta(hours=24)
BEACONING_MIN_EVENTS = 3
BEACONING_JITTER_THRESHOLD = 0.3



SUSPICIOUS_PORTS = {4444, 5555, 6666, 7777, 9001, 9002, 10001, 10002, 31337, 44445, 50050}
COMMON_PORTS = {22, 25, 53, 80, 443, 8080, 8443, 3306, 5432, 6379, 27017}


class C2Detector:
    """Detects C2 infrastructure indicators from event streams.

    Tracks per-source-IP beacons, performs DGA analysis on domains,
    and matches known C2 framework signatures.
    """

    def __init__(self):
        self._beacon_tracker: dict[str, list[datetime]] = defaultdict(list)
        self._compiled_patterns: dict[str, list[re.Pattern]] = {}
        for framework, patterns in C2_FRAMEWORK_PATTERNS.items():
            self._compiled_patterns[framework] = [
                re.compile(p, re.IGNORECASE) for p in patterns
            ]

    def analyze_event(self, event: dict[str, Any]) -> dict[str, Any] | None:

        source_ip = event.get("source_ip") or event.get("src_ip")
        message = event.get("message", "")
        domain = event.get("domain") or self._extract_domain(message)
        dst_port = event.get("destination_port") or event.get("dst_port")
        dst_port_int = int(dst_port) if dst_port else None
        on_common_port = dst_port_int in COMMON_PORTS if dst_port_int else False

        has_strong_indicator = False
        indicators: list[str] = []
        score = 0
        confidence = 0.0

        beacon = self._check_beacon(source_ip)
        if beacon:
            indicators.append(f"beaconing:{beacon}")
            score += 35
            confidence = max(confidence, 0.6)
            if "high_volume" not in beacon:
                has_strong_indicator = True

        if domain:
            dga_score = self._check_dga(domain)
            if dga_score > 0:
                has_strong_indicator = True
                indicators.append(f"dga:{domain}:{dga_score}")
                score += dga_score * 10
                confidence = max(confidence, 0.5)

        framework_match = self._check_framework(message)
        if framework_match:
            has_strong_indicator = True
            indicators.append(f"c2_framework:{framework_match}")
            score += 40
            confidence = max(confidence, 0.7)

        if dst_port_int and dst_port_int in SUSPICIOUS_PORTS:
            has_strong_indicator = True
            indicators.append(f"suspicious_port:{dst_port_int}")
            score += 15
            confidence = max(confidence, 0.3)

        if not indicators:
            return None

        if not has_strong_indicator:
            return None

        beacon_count = self._count_recent_events(source_ip)
        auto_escalate = self._auto_escalate_check(indicators)
        return {
            "ioc_type": "c2_infrastructure",
            "source_ip": source_ip,
            "domain": domain,
            "indicators": indicators,
            "risk_score": min(score, 100),
            "confidence": round(min(confidence + (beacon_count * 0.05), 1.0), 2),
            "beacon_count": beacon_count,
            "auto_escalate": auto_escalate,
            "detected_at": datetime.now(timezone.utc).isoformat(),
            "framework_match": framework_match,
        }

    def _check_beacon(self, source_ip: str | None) -> str | None:
        if not source_ip:
            return None
        timestamps = self._beacon_tracker.get(source_ip, [])
        if len(timestamps) < BEACONING_MIN_EVENTS:
            return None
        intervals = []
        for i in range(1, len(timestamps)):
            delta = (timestamps[i] - timestamps[i - 1]).total_seconds()
            intervals.append(delta)
        if len(intervals) < 2:
            return None
        mean_interval = statistics.mean(intervals)
        if mean_interval < 1:
            return f"high_volume:count={len(timestamps)}"
        std_dev = statistics.stdev(intervals) if len(intervals) > 1 else 0
        cv = std_dev / mean_interval if mean_interval > 0 else 1.0
        if cv <= BEACONING_JITTER_THRESHOLD:
            return f"low_jitter:mean={mean_interval:.0f}s:cv={cv:.2f}"
        if cv <= BEACONING_JITTER_THRESHOLD * 2:
            return f"moderate_jitter:mean={mean_interval:.0f}s:cv={cv:.2f}"
        return None

    def _check_dga(self, domain: str) -> float:
        dga = DGA_REGEX.search(domain)
        if not dga:
            return 0.0
        name = domain.split(".")[0] if "." in domain else domain
        entropy = self._shannon_entropy(name)
        vowel_ratio = sum(1 for c in name.lower() if c in "aeiou") / max(len(name), 1)
        if entropy > 3.5 and vowel_ratio < 0.25:
            return 0.9
        if entropy > 3.0 and vowel_ratio < 0.3:
            return 0.6
        if entropy > 2.5:
            return 0.3
        return 0.0

    def _check_framework(self, message: str) -> str | None:
        for framework, patterns in self._compiled_patterns.items():
            for pattern in patterns:
                if pattern.search(message):
                    return framework
        return None

    def record_event(self, source_ip: str | None):
        if source_ip:
            self._beacon_tracker[source_ip].append(datetime.now(timezone.utc))
            cutoff = datetime.now(timezone.utc) - BEACONING_TIME_WINDOW
            self._beacon_tracker[source_ip] = [
                t for t in self._beacon_tracker[source_ip] if t > cutoff
            ]

    def _count_recent_events(self, source_ip: str | None) -> int:
        if not source_ip:
            return 0
        return len(self._beacon_tracker.get(source_ip, []))

    def _auto_escalate_check(self, indicators: list[str]) -> bool:
        high_severity = ["c2_framework:", "beaconing:"]
        count = sum(1 for ind in indicators for hs in high_severity if hs in ind)
        return count >= 2

    @staticmethod
    def _extract_domain(message: str) -> str | None:
        m = re.search(
            r"(?:https?://)?([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\."
            r"(?:com|net|org|top|xyz|click|work|info|cc|io|co|uk|ru|cn|tk))"
            r"(?:/|:|\s|$)",
            message,
        )
        return m.group(1) if m else None

    @staticmethod
    def _shannon_entropy(s: str) -> float:
        if not s:
            return 0.0
        s = s.lower()
        freq: dict[str, int] = defaultdict(int)
        for c in s:
            if c.isalnum():
                freq[c] += 1
        ent = 0.0
        length = sum(freq.values())
        for count in freq.values():
            p = count / length
            ent -= p * math.log2(p)
        return ent

    def get_stats(self) -> dict[str, Any]:
        return {
            "tracked_ips": len(self._beacon_tracker),
            "active_beacons": sum(
                1 for ts in self._beacon_tracker.values() if len(ts) >= BEACONING_MIN_EVENTS
            ),
            "c2_frameworks": list(C2_FRAMEWORK_PATTERNS.keys()),
        }
