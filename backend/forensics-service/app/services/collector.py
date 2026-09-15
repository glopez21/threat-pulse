"""Forensic evidence collection service."""

import hashlib
import logging
from datetime import UTC, datetime
from typing import Any

logger = logging.getLogger(__name__)


class EvidenceCollector:
    """Simulates forensic evidence collection from hosts."""

    @staticmethod
    def get_evidence_types() -> dict[str, dict[str, Any]]:
        return {
            "memory_dump": {
                "name": "Memory Dump",
                "platforms": ["linux", "windows"],
                "description": "RAM acquisition",
            },
            "disk_image": {
                "name": "Disk Image",
                "platforms": ["linux", "windows"],
                "description": "Forensic disk image",
            },
            "system_logs": {
                "name": "System Logs",
                "platforms": ["linux", "windows"],
                "description": "OS logs",
            },
            "process_list": {
                "name": "Process List",
                "platforms": ["linux", "windows"],
                "description": "Running processes",
            },
            "network_connections": {
                "name": "Network Connections",
                "platforms": ["linux", "windows"],
                "description": "Active connections",
            },
            "browser_history": {
                "name": "Browser History",
                "platforms": ["linux", "windows"],
                "description": "Browser artifacts",
            },
            "registry": {
                "name": "Registry Hives",
                "platforms": ["windows"],
                "description": "Windows registry",
            },
            "event_logs": {
                "name": "Event Logs",
                "platforms": ["windows"],
                "description": "Windows Event Viewer",
            },
            "bash_history": {
                "name": "Shell History",
                "platforms": ["linux"],
                "description": "Shell command history",
            },
        }

    @staticmethod
    def simulate_collection(
        target_host: str, evidence_types: list[str], collector_type: str = "auto"
    ) -> list[dict[str, Any]]:
        collected = []
        for etype in evidence_types:
            info = EvidenceCollector.get_evidence_types().get(etype, {})
            file_name = f"{target_host}_{etype}_{datetime.now(UTC).strftime('%Y%m%d_%H%M%S')}.bin"
            file_content = (
                f"Simulated {etype} evidence from {target_host} at {datetime.now(UTC).isoformat()}"
            )
            file_hash = hashlib.sha256(file_content.encode()).hexdigest()

            collected.append(
                {
                    "item_id": f"EV-{datetime.now(UTC).strftime('%Y%m%d')}-{hash(file_name) % 10000:04d}",  # noqa: E501
                    "evidence_type": etype,
                    "description": info.get("description", etype),
                    "source_host": target_host,
                    "file_path": f"/forensics/evidence/{target_host}/{file_name}",
                    "hash_sha256": file_hash,
                    "hash_md5": hashlib.md5(file_content.encode()).hexdigest(),
                    "size_bytes": len(file_content),
                    "status": "collected",
                    "collected_by": "system",
                }
            )
        return collected

    @staticmethod
    def generate_report(
        case_id: str, evidence_items: list[dict[str, Any]], custody_records: list[dict[str, Any]]
    ) -> str:
        lines = [
            "=" * 60,
            "INCIDENT RESPONSE REPORT",
            f"Case ID: {case_id}",
            f"Generated: {datetime.now(UTC).isoformat()}",
            "=" * 60,
            "",
            f"Evidence Items: {len(evidence_items)}",
            "-" * 40,
        ]
        for item in evidence_items:
            lines.append(f"  [{item.get('evidence_type', 'unknown')}] {item.get('item_id', '')}")
            lines.append(f"    Source: {item.get('source_host', '')}")
            lines.append(f"    Hash: {item.get('hash_sha256', '')[:16]}...")
            lines.append("")

        lines.append(f"Custody Records: {len(custody_records)}")
        lines.append("-" * 40)
        for record in custody_records:
            lines.append(f"  {record.get('action', '')} by {record.get('custodian', '')}")
            lines.append(f"    Evidence: {record.get('evidence_item_id', '')}")
            lines.append("")

        return "\n".join(lines)
