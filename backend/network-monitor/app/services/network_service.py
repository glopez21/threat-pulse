from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any

from app.models.network import (
    DetectionSignature,
    IntrusionAlert,
    NetworkFlow,
    PortScanDetection,
)
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession


class TrafficAnalyzer:
    @staticmethod
    def analyze_flow(flow_data: dict[str, Any]) -> dict[str, Any]:
        analysis: dict[str, Any] = {"suspicious": False, "reasons": []}

        if flow_data.get("bytes_out", 0) > flow_data.get("bytes_in", 0) * 10:
            analysis["suspicious"] = True
            analysis["reasons"].append("High outbound to inbound ratio")

        if flow_data.get("bytes_out", 0) > 100 * 1024 * 1024:
            analysis["suspicious"] = True
            analysis["reasons"].append("Large data exfiltration detected")

        if flow_data.get("destination_port") in [21, 23, 25, 110, 143, 445]:
            analysis["reasons"].append(f"Common service port: {flow_data['destination_port']}")

        return analysis

    @staticmethod
    async def calculate_stats(db: AsyncSession, hours: int = 24) -> dict[str, Any]:
        start_time = datetime.now(UTC) - timedelta(hours=hours)

        result = await db.execute(select(NetworkFlow).where(NetworkFlow.start_time >= start_time))
        flows = result.scalars().all()

        total_bytes = sum(f.bytes_in + f.bytes_out for f in flows)
        total_packets = sum(f.packets_in + f.packets_out for f in flows)

        ip_stats: defaultdict[str, dict[str, int]] = defaultdict(
            lambda: {"in": 0, "out": 0, "flows": 0}
        )
        protocol_stats: defaultdict[str, int] = defaultdict(int)

        for flow in flows:
            ip_stats[flow.source_ip]["out"] += flow.bytes_out
            ip_stats[flow.source_ip]["in"] += flow.bytes_in
            ip_stats[flow.source_ip]["flows"] += 1

            ip_stats[flow.destination_ip]["in"] += flow.bytes_in
            ip_stats[flow.destination_ip]["out"] += flow.bytes_out
            ip_stats[flow.destination_ip]["flows"] += 1

            protocol_stats[flow.protocol] += 1

        items: list[dict[str, Any]] = [{"ip": ip, **stats} for ip, stats in ip_stats.items()]
        top_talkers: list[dict[str, Any]] = sorted(
            items,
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
    async def detect_port_scan(
        db: AsyncSession, source_ip: str, target_ips: list[str], ports: list[int]
    ) -> PortScanDetection | None:
        recent_time = datetime.now(UTC) - timedelta(minutes=5)

        result = await db.execute(
            select(PortScanDetection).where(
                PortScanDetection.source_ip == source_ip,
                PortScanDetection.created_at >= recent_time,
            )
        )
        existing = result.scalar_one_or_none()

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
            await db.commit()
            return detection

        return None

    @staticmethod
    async def check_signatures(db: AsyncSession, flow_data: dict[str, Any]) -> list[IntrusionAlert]:
        alerts = []
        result = await db.execute(select(DetectionSignature).where(DetectionSignature.is_enabled))
        signatures = result.scalars().all()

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
    def get_default_signatures() -> list[dict[str, Any]]:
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
