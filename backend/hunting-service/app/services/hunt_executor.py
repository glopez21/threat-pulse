"""Hunt execution engine — runs Sigma/YARA hunts against data sources."""

import logging
from datetime import UTC, datetime
from typing import Any

from app.services.sigma_engine import SigmaEngine
from app.services.yara_engine import YaraEngine

logger = logging.getLogger(__name__)

HUNT_PLAYBOOKS = {
    "suspicious_powershell": {
        "name": "Suspicious PowerShell Activity",
        "description": "Hunt for suspicious PowerShell execution patterns",
        "type": "sigma",
        "rules": [
            "powershell -e",
            "powershell -enc",
            "powershell -window hidden",
            "IEX",
            "Invoke-Expression",
            "DownloadString",
            "FromBase64String",
        ],
        "mitre_techniques": ["T1059.001"],
    },
    "lateral_movement": {
        "name": "Lateral Movement Detection",
        "description": "Hunt for authentication anomalies indicating lateral movement",
        "type": "sigma",
        "rules": [
            "EventID: 4624",
            "LogonType: 3",
            "LogonType: 9",
            "svchost.exe",
            "wmiprvse.exe",
            "PsExec",
        ],
        "mitre_techniques": ["T1021"],
    },
    "data_exfiltration": {
        "name": "Data Exfiltration Signs",
        "description": "Hunt for large outbound data transfers",
        "type": "sigma",
        "rules": [
            "outbound",
            "large transfer",
            "unusual bytes",
            "DNS TXT",
            "HTTP POST large",
        ],
        "mitre_techniques": ["T1048"],
    },
    "privilege_escalation": {
        "name": "Privilege Escalation",
        "description": "Hunt for privilege escalation attempts",
        "type": "sigma",
        "rules": [
            "EventID: 4672",
            "SeIncreaseQuotaPrivilege",
            "SeTcbPrivilege",
            "whoami /priv",
        ],
        "mitre_techniques": ["T1068"],
    },
    "c2_communication": {
        "name": "C2 Communication",
        "description": "Hunt for command and control beaconing patterns",
        "type": "sigma",
        "rules": [
            "periodic beacon",
            "unusual outbound",
            "non-standard port",
            "DNS query long",
        ],
        "mitre_techniques": ["T1071"],
    },
    "credential_dumping": {
        "name": "Credential Dumping",
        "description": "Hunt for LSASS access and credential dumping",
        "type": "sigma",
        "rules": [
            "lsass.exe",
            "procdump",
            "mimikatz",
            "EventID: 4663",
            "Access: LSASS",
        ],
        "mitre_techniques": ["T1003"],
    },
}


class HuntExecutor:
    """Executes hunt sessions against data sources."""

    @staticmethod
    def get_playbooks() -> dict[str, Any]:
        return HUNT_PLAYBOOKS

    @staticmethod
    async def execute_hunt(
        hunt_name: str,
        hunt_type: str,
        parameters: dict[str, Any],
        rules: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        results = []
        matched_count = 0

        if hunt_type == "sigma":
            for rule in rules or []:
                query = SigmaEngine.convert(rule.get("rule_content", ""), "splunk")
                if query:
                    results.append(
                        {
                            "rule_id": rule.get("id"),
                            "rule_name": rule.get("name", "unknown"),
                            "query": query,
                            "status": "converted",
                        }
                    )

        elif hunt_type == "yara":
            target_data = parameters.get("target_data", "")
            for rule in rules or []:
                matches = YaraEngine.match(rule.get("rule_content", ""), target_data)
                results.append(
                    {
                        "rule_id": rule.get("id"),
                        "rule_name": rule.get("name", "unknown"),
                        "matches": matches,
                        "matched": len(matches) > 0,
                    }
                )
                if matches:
                    matched_count += 1

        return {
            "hunt_name": hunt_name,
            "hunt_type": hunt_type,
            "total_rules": len(rules or []),
            "matched_count": matched_count,
            "results": results,
            "completed_at": datetime.now(UTC).isoformat(),
        }
