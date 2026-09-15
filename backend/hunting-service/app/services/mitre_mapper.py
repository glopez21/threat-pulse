"""MITRE ATT&CK mapping service."""

from typing import Any

# Core ATT&CK matrix data (Enterprise)
ATTACK_MATRIX: dict[str, list[dict[str, str]]] = {
    "Reconnaissance": [
        {
            "id": "T1595",
            "name": "Active Scanning",
            "description": "Scanning systems to identify vulnerabilities or openings",
        },
        {
            "id": "T1592",
            "name": "Gather Victim Host Information",
            "description": "Collecting system information about the victim",
        },
        {
            "id": "T1589",
            "name": "Gather Victim Identity Information",
            "description": "Collecting identity information about the victim",
        },
        {
            "id": "T1590",
            "name": "Gather Victim Network Information",
            "description": "Collecting network information about the victim",
        },
    ],
    "Resource Development": [
        {
            "id": "T1583",
            "name": "Acquire Infrastructure",
            "description": "Acquiring infrastructure for operations",
        },
        {
            "id": "T1588",
            "name": "Obtain Capabilities",
            "description": "Obtaining capabilities to support operations",
        },
        {
            "id": "T1608",
            "name": "Stage Capabilities",
            "description": "Uploading or staging capabilities",
        },
    ],
    "Initial Access": [
        {"id": "T1566", "name": "Phishing", "description": "Targeted phishing emails"},
        {
            "id": "T1190",
            "name": "Exploit Public-Facing Application",
            "description": "Exploiting internet-facing applications",
        },
        {
            "id": "T1078",
            "name": "Valid Accounts",
            "description": "Using valid credentials to access systems",
        },
        {
            "id": "T1133",
            "name": "External Remote Services",
            "description": "Using external remote services for access",
        },
    ],
    "Execution": [
        {
            "id": "T1204",
            "name": "User Execution",
            "description": "User executes malicious file or link",
        },
        {
            "id": "T1059",
            "name": "Command and Scripting Interpreter",
            "description": "Using scripting interpreters for execution",
        },
        {"id": "T1106", "name": "Native API", "description": "Using native OS APIs for execution"},
    ],
    "Persistence": [
        {
            "id": "T1547",
            "name": "Boot or Logon Autostart Execution",
            "description": "Configuring to run at boot or login",
        },
        {
            "id": "T1098",
            "name": "Account Manipulation",
            "description": "Modifying accounts for persistence",
        },
        {
            "id": "T1053",
            "name": "Scheduled Task/Job",
            "description": "Using scheduled tasks for persistence",
        },
    ],
    "Privilege Escalation": [
        {
            "id": "T1548",
            "name": "Abuse Elevation Control Mechanism",
            "description": "Exploiting elevation control mechanisms",
        },
        {
            "id": "T1068",
            "name": "Exploitation for Privilege Escalation",
            "description": "Exploiting vulnerabilities for privilege escalation",
        },
    ],
    "Defense Evasion": [
        {
            "id": "T1562",
            "name": "Impair Defenses",
            "description": "Disabling security tools or logging",
        },
        {
            "id": "T1070",
            "name": "Indicator Removal",
            "description": "Removing indicators of compromise",
        },
        {
            "id": "T1027",
            "name": "Obfuscated Files or Information",
            "description": "Obfuscating files or data",
        },
    ],
    "Credential Access": [
        {
            "id": "T1003",
            "name": "OS Credential Dumping",
            "description": "Dumping credentials from OS",
        },
        {
            "id": "T1110",
            "name": "Brute Force",
            "description": "Attempting to brute force credentials",
        },
        {"id": "T1056", "name": "Input Capture", "description": "Capturing user input"},
    ],
    "Discovery": [
        {
            "id": "T1082",
            "name": "System Information Discovery",
            "description": "Gathering system information",
        },
        {
            "id": "T1046",
            "name": "Network Service Discovery",
            "description": "Scanning for network services",
        },
        {
            "id": "T1083",
            "name": "File and Directory Discovery",
            "description": "Enumerating files and directories",
        },
    ],
    "Lateral Movement": [
        {
            "id": "T1021",
            "name": "Remote Services",
            "description": "Using remote services for lateral movement",
        },
        {
            "id": "T1570",
            "name": "Lateral Tool Transfer",
            "description": "Transferring tools between systems",
        },
    ],
    "Collection": [
        {
            "id": "T1005",
            "name": "Data from Local System",
            "description": "Collecting data from local system",
        },
        {"id": "T1074", "name": "Data Staged", "description": "Staging collected data"},
    ],
    "Command and Control": [
        {
            "id": "T1071",
            "name": "Application Layer Protocol",
            "description": "Using application layer protocols for C2",
        },
        {
            "id": "T1573",
            "name": "Encrypted Channel",
            "description": "Using encrypted channels for C2",
        },
        {
            "id": "T1095",
            "name": "Non-Application Layer Protocol",
            "description": "Using non-application layer protocols for C2",
        },
    ],
    "Exfiltration": [
        {
            "id": "T1048",
            "name": "Exfiltration Over Alternative Protocol",
            "description": "Exfiltrating data over alternative protocols",
        },
        {
            "id": "T1567",
            "name": "Exfiltration Over Web Service",
            "description": "Exfiltrating data via web services",
        },
    ],
    "Impact": [
        {"id": "T1485", "name": "Data Destruction", "description": "Destroying data"},
        {
            "id": "T1490",
            "name": "Inhibit System Recovery",
            "description": "Preventing system recovery",
        },
        {
            "id": "T1486",
            "name": "Data Encrypted for Impact",
            "description": "Encrypting data for ransom",
        },
    ],
}


class MITREMapper:
    """Maps detection rules to MITRE ATT&CK techniques."""

    @staticmethod
    def get_matrix() -> dict[str, list[dict[str, str]]]:
        return ATTACK_MATRIX

    @staticmethod
    def get_technique(technique_id: str) -> dict | None:
        for tactic, techniques in ATTACK_MATRIX.items():
            for tech in techniques:
                if tech["id"] == technique_id:
                    return {**tech, "tactic": tactic}
        return None

    @staticmethod
    def get_tactics() -> list[str]:
        return list(ATTACK_MATRIX.keys())

    @staticmethod
    def search(query: str) -> list[dict[str, str]]:
        query = query.lower()
        results = []
        for tactic, techniques in ATTACK_MATRIX.items():
            for tech in techniques:
                if (
                    query in tech["name"].lower()
                    or query in tech["id"].lower()
                    or query in tactic.lower()
                ):
                    results.append({**tech, "tactic": tactic})
        return results

    @staticmethod
    def coverage_stats(rules: list[dict]) -> dict[str, Any]:
        covered = set()
        for rule in rules:
            for tech_id in rule.get("mitre_techniques", []):
                covered.add(tech_id)
        total_techniques = sum(len(techs) for techs in ATTACK_MATRIX.values())
        return {
            "total_techniques": total_techniques,
            "covered_techniques": len(covered),
            "coverage_percent": (
                round(len(covered) / total_techniques * 100, 1) if total_techniques else 0
            ),
            "covered_ids": sorted(covered),
        }
