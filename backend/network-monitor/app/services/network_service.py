from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session
from collections import defaultdict

from app.models.network import (
    NetworkFlow,
    PortScanDetection,
    IntrusionAlert,
    DetectionSignature,
)


class TrafficAnalyzer:
    @staticmethod
    def analyze_flow(flow_data: Dict[str, Any]) -> Dict[str, Any]:
        analysis = {"suspicious": False, "reasons": []}

        if flow_data.get("bytes_out", 0) > flow_data.get("bytes_in", 0) * 10:
            analysis["suspicious"] = True
            analysis["reasons"].append("High outbound to inbound ratio")

        if flow_data.get("bytes_out", 0) > 100 * 1024 * 1024:
            analysis["suspicious"] = True
            analysis["reasons"].append("Large data exfiltration detected")

        if flow_data.get("destination_port") in [21, 23, 25, 110, 143, 445]:
            analysis["reasons"].append(
                f"Common service port: {flow_data['destination_port']}"
            )

        return analysis

    @staticmethod
    def calculate_stats(db: Session, hours: int = 24) -> Dict[str, Any]:
        start_time = datetime.utcnow() - timedelta(hours=hours)

        flows = db.query(NetworkFlow).filter(NetworkFlow.start_time >= start_time).all()

        total_bytes = sum(f.bytes_in + f.bytes_out for f in flows)
        total_packets = sum(f.packets_in + f.packets_out for f in flows)

        ip_stats = defaultdict(lambda: {"in": 0, "out": 0, "flows": 0})
        protocol_stats = defaultdict(int)

        for flow in flows:
            ip_stats[flow.source_ip]["out"] += flow.bytes_out
            ip_stats[flow.source_ip]["in"] += flow.bytes_in
            ip_stats[flow.source_ip]["flows"] += 1

            ip_stats[flow.destination_ip]["in"] += flow.bytes_in
            ip_stats[flow.destination_ip]["out"] += flow.bytes_out
            ip_stats[flow.destination_ip]["flows"] += 1

            protocol_stats[flow.protocol] += 1

        top_talkers = sorted(
            [{"ip": ip, **stats} for ip, stats in ip_stats.items()],
            key=lambda x: x["in"] + x["out"],
            reverse=True,
        )[:10]

        return {
            "total_flows": len(flows),
            "total_bytes": total_bytes,
            "total_packets": total_packets,
            "top_talkers": top_talkers,
            "protocol_distribution": dict(protocol_stats),
        }


class IntrusionDetector:
    @staticmethod
    def detect_port_scan(
        db: Session, source_ip: str, target_ips: List[str], ports: List[int]
    ) -> Optional[PortScanDetection]:
        recent_time = datetime.utcnow() - timedelta(minutes=5)

        existing = (
            db.query(PortScanDetection)
            .filter(
                PortScanDetection.source_ip == source_ip,
                PortScanDetection.created_at >= recent_time,
            )
            .first()
        )

        if existing:
            return None

        if len(ports) >= 10:
            scan_type = "port_scan"
            if len(target_ips) > 5:
                scan_type = "distributed_scan"

            detection = PortScanDetection(
                source_ip=source_ip,
                target_ips=target_ips,
                ports_scanned=ports,
                scan_type=scan_type,
                packet_count=len(ports),
                time_window=300,
            )
            db.add(detection)
            db.commit()
            return detection

        return None

    @staticmethod
    def check_signatures(
        db: Session, flow_data: Dict[str, Any]
    ) -> List[IntrusionAlert]:
        alerts = []
        signatures = (
            db.query(DetectionSignature)
            .filter(DetectionSignature.is_enabled == True)
            .all()
        )

        for sig in signatures:
            matched = False

            if sig.pattern:
                pattern_lower = sig.pattern.lower()
                src_ip = flow_data.get("source_ip", "")
                dst_ip = flow_data.get("destination_ip", "")
                dst_port = str(flow_data.get("destination_port", ""))

                if (
                    pattern_lower in src_ip.lower()
                    or pattern_lower in dst_ip.lower()
                    or pattern_lower in dst_port
                ):
                    matched = True

            if matched:
                alert = IntrusionAlert(
                    alert_type=sig.name,
                    severity=sig.severity,
                    source_ip=flow_data.get("source_ip"),
                    destination_ip=flow_data.get("destination_ip"),
                    description=f"Matched signature: {sig.description or sig.name}",
                    signature_id=sig.id,
                )
                alerts.append(alert)

        return alerts

    @staticmethod
    def get_default_signatures() -> List[Dict[str, Any]]:
        return [
            {
                "name": "Brute Force SSH",
                "pattern": "ssh",
                "severity": "high",
                "type": "bruteforce",
            },
            {
                "name": "Port Scan",
                "pattern": "scan",
                "severity": "medium",
                "type": "reconnaissance",
            },
            {
                "name": "SQL Injection Attempt",
                "pattern": "sql",
                "severity": "critical",
                "type": "injection",
            },
            {
                "name": "XSS Attempt",
                "pattern": "script",
                "severity": "high",
                "type": "xss",
            },
            {
                "name": "DNS Tunneling",
                "pattern": "dns",
                "severity": "medium",
                "type": "exfiltration",
            },
        ]
