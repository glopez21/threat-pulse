from dataclasses import dataclass


@dataclass
class ContainmentAction:
    action: str
    target: str
    where: str
    priority: str
    description: str = ""


RISK_WEIGHTS = {
    "criticality": 0.4,
    "vulnerability_cvss": 0.3,
    "hop_distance": 0.2,
    "alert_severity": 0.1,
}

SEVERITY_MULTIPLIER = {
    "CRITICAL": 1.0,
    "HIGH": 0.8,
    "MEDIUM": 0.5,
    "LOW": 0.3,
    "INFO": 0.1,
    None: 0.0,
}


def score_path(
    path_nodes: list[dict],
    path_rels: list[dict],
    compromised_criticality: float = 0.5,
) -> float:
    risk = 0.0
    for node in path_nodes:
        node_criticality = node.get("criticality", 0.5)
        risk += RISK_WEIGHTS["criticality"] * node_criticality

        vulns = node.get("vulnerabilities", [])
        if vulns:
            avg_cvss = sum(v.get("cvss_score", 0) for v in vulns) / len(vulns)
            risk += RISK_WEIGHTS["vulnerability_cvss"] * (avg_cvss / 10.0)

    hop_penalty = 1.0 / (len(path_nodes))
    risk *= 1 - RISK_WEIGHTS["hop_distance"] * hop_penalty

    for rel in path_rels:
        alert_severity = rel.get("severity", None)
        if alert_severity:
            risk += RISK_WEIGHTS["alert_severity"] * SEVERITY_MULTIPLIER.get(alert_severity, 0)

    return min(risk, 1.0)


def get_containment_actions(entity: str, risk_level: str, entity_type: str = "ip") -> list[dict]:
    actions = []

    if risk_level in ["critical", "high"]:
        actions.append(
            {
                "action": "block_ip" if entity_type == "ip" else "isolate_host",
                "target": entity,
                "where": "perimeter_firewall" if entity_type == "ip" else "switchport",
                "priority": "immediate" if risk_level == "critical" else "high",
                "description": (
                    f"Block {entity} at perimeter" if entity_type == "ip" else f"Isolate {entity}"
                ),
            }
        )

    if risk_level == "critical":
        actions.append(
            {
                "action": "snapshot_forensics",
                "target": entity,
                "where": "memory_disk",
                "priority": "medium",
                "description": f"Capture forensic snapshot of {entity}",
            }
        )
        actions.append(
            {
                "action": "rotate_credentials",
                "target": entity,
                "where": "vault",
                "priority": "high",
                "description": f"Rotate credentials associated with {entity}",
            }
        )

    if risk_level in ["high", "critical"]:
        actions.append(
            {
                "action": "scan_vulnerabilities",
                "target": entity,
                "where": "vuln_scanner",
                "priority": "high",
                "description": f"Scan {entity} for vulnerabilities",
            }
        )

    return actions
