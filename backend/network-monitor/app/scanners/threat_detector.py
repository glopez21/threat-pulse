import re
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, cast

THREAT_PATTERNS = {
    "sql_injection": {
        "name": "SQL Injection",
        "pattern": r"(SELECT|INSERT|UPDATE|DELETE|DROP|UNION|')",
        "severity": "high",
        "threshold": 3,
        "timeframe": 60,
    },
    "xss_attempt": {
        "name": "XSS Attempt",
        "pattern": r"(<script|javascript:|onerror|=)",
        "severity": "high",
        "threshold": 2,
        "timeframe": 60,
    },
    "brute_force": {
        "name": "Brute Force Attack",
        "pattern": r"(failed|invalid|incorrect).*(password|login|auth)",
        "severity": "high",
        "threshold": 5,
        "timeframe": 120,
    },
    "port_scan": {
        "name": "Port Scan",
        "pattern": r"(port\s+\d+|scanning|probe)",
        "severity": "medium",
        "threshold": 10,
        "timeframe": 60,
    },
    "path_traversal": {
        "name": "Path Traversal",
        "pattern": r"(\.\./|\.\.\\|%2e%2e)",
        "severity": "high",
        "threshold": 3,
        "timeframe": 60,
    },
    "data_exfil": {
        "name": "Data Exfiltration",
        "pattern": r"(large.*outbound|high.*transfer)",
        "severity": "critical",
        "threshold": 1,
        "timeframe": 300,
    },
    "c2_traffic": {
        "name": "C2 Communication",
        "pattern": r"(suspicious.*beacon|long.*connection)",
        "severity": "critical",
        "threshold": 1,
        "timeframe": 600,
    },
}


@dataclass
class ThreatAlert:
    threat_id: str
    name: str
    severity: str
    source_ip: str
    details: str
    timestamp: datetime
    count: int = 1


class ThreatDetector:
    def __init__(self):
        self.threats: dict[str, dict[str, Any]] = THREAT_PATTERNS
        self._event_buffers: dict[str, deque] = defaultdict(lambda: deque(maxlen=1000))
        self._compiled_patterns = {
            key: re.compile(pattern["pattern"], re.IGNORECASE)
            for key, pattern in self.threats.items()
        }
        self._alerts: list[ThreatAlert] = []

    def analyze_log(self, log_line: str, source_ip: str = "unknown") -> ThreatAlert | None:
        for threat_id, pattern in self._compiled_patterns.items():
            match = pattern.search(log_line)
            if match:
                threat = self.threats[threat_id]
                alert = ThreatAlert(
                    threat_id=threat_id,
                    name=threat["name"],
                    severity=threat["severity"],
                    source_ip=source_ip,
                    details=match.group(0)[:100],
                    timestamp=datetime.now(),
                )
                self._event_buffers[threat_id].append(alert)
                return alert
        return None

    def analyze_flow(self, flow_data: dict[str, Any]) -> ThreatAlert | None:
        source_ip = flow_data.get("source_ip", "unknown")
        dst_port = flow_data.get("destination_port")
        bytes_out = flow_data.get("bytes_out", 0)

        if bytes_out > 100 * 1024 * 1024:
            return ThreatAlert(
                threat_id="data_exfil",
                name="Data Exfiltration",
                severity="critical",
                source_ip=source_ip,
                details=f"Large outbound: {bytes_out / 1024 / 1024:.2f} MB",
                timestamp=datetime.now(),
            )

        if dst_port in [4444, 5555, 6666, 8080, 31337]:
            return ThreatAlert(
                threat_id="c2_traffic",
                name="Potential C2 Traffic",
                severity="critical",
                source_ip=source_ip,
                details=f"Common C2 port: {dst_port}",
                timestamp=datetime.now(),
            )

        return None

    def check_threshold(self, threat_id: str) -> bool:
        if threat_id not in self._event_buffers:
            return False

        threat = self.threats[threat_id]
        cutoff = datetime.now() - timedelta(seconds=threat["timeframe"])

        recent_events = [e for e in self._event_buffers[threat_id] if e.timestamp >= cutoff]

        return len(recent_events) >= cast(int, threat["threshold"])

    def get_alerts(self, severity: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        alerts = self._alerts
        if severity:
            alerts = [a for a in alerts if a.severity == severity]
        return [
            {
                "threat_id": a.threat_id,
                "name": a.name,
                "severity": a.severity,
                "source_ip": a.source_ip,
                "details": a.details,
                "timestamp": a.timestamp.isoformat(),
                "count": a.count,
            }
            for a in alerts[-limit:]
        ]

    def get_threat_types(self) -> dict[str, dict[str, Any]]:
        return self.threats


def create_threat_detector() -> ThreatDetector:
    return ThreatDetector()
