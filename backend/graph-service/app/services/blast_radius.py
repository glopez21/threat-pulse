import logging
from typing import cast

logger = logging.getLogger(__name__)


CONTAINMENT_ACTIONS = {
    "block_ip": {
        "priority": "immediate",
        "description": "Block IP at perimeter firewall",
        "template": "Block {entity} at perimeter firewall",
    },
    "isolate_host": {
        "priority": "high",
        "description": "Isolate host at network switch",
        "template": "Isolate {entity} at switchport",
    },
    "rotate_credentials": {
        "priority": "high",
        "description": "Rotate compromised credentials",
        "template": "Rotate credentials for {entity}",
    },
    "snapshot_forensics": {
        "priority": "medium",
        "description": "Capture forensic snapshot of host",
        "template": "Snapshot forensics on {entity}",
    },
    "disable_service_account": {
        "priority": "high",
        "description": "Disable compromised service account",
        "template": "Disable service account {entity}",
    },
}

MITRE_TECHNIQUE_MAP = {
    "port_scan": {
        "technique": "T1046",
        "name": "Network Service Discovery",
        "phase": "Reconnaissance",
    },
    "exploit_public_app": {
        "technique": "T1190",
        "name": "Exploit Public-Facing Application",
        "phase": "Initial Access",
    },
    "phishing": {
        "technique": "T1566.001",
        "name": "Spearphishing Attachment",
        "phase": "Initial Access",
    },
    "brute_force": {"technique": "T1110", "name": "Brute Force", "phase": "Initial Access"},
    "credential_dumping": {
        "technique": "T1003",
        "name": "OS Credential Dumping",
        "phase": "Credential Access",
    },
    "lateral_movement": {
        "technique": "T1570",
        "name": "Lateral Tool Transfer",
        "phase": "Lateral Movement",
    },
    "c2_communication": {
        "technique": "T1071",
        "name": "Application Layer Protocol",
        "phase": "Command and Control",
    },
    "data_exfiltration": {
        "technique": "T1041",
        "name": "Exfiltration Over C2 Channel",
        "phase": "Exfiltration",
    },
    "privilege_escalation": {
        "technique": "T1548",
        "name": "Abuse Elevation Control Mechanism",
        "phase": "Privilege Escalation",
    },
    "persistence": {"technique": "T1053", "name": "Scheduled Task/Job", "phase": "Persistence"},
}


class BlastRadiusEngine:
    def __init__(self, neo4j_driver):
        self.driver = neo4j_driver

    async def calculate(self, entity: str, entity_type: str = "ip", depth: int = 2) -> dict:
        query = (
            """
        MATCH (compromised:Asset)
        WHERE compromised.ip = $entity OR compromised.hostname = $entity
        OPTIONAL MATCH path = (compromised)-[*1.."""
            + str(depth)
            + """]-(connected)
        WHERE ALL(r IN relationships(path) WHERE
            type(r) IN ['COMMUNICATES', 'HAS_VULN', 'LOGGED_IN']
        )
        WITH compromised, connected, relationships(path) AS rels, length(path) AS hops
        WHERE connected IS NOT NULL
        WITH compromised,
            collect(DISTINCT {
                ip: connected.ip,
                hostname: connected.hostname,
                os: connected.os,
                criticality: coalesce(connected.criticality, 0.5),
                hops: hops,
                rel_types: [r IN rels | type(r)]
            }) AS at_risk_assets_raw
        OPTIONAL MATCH (compromised)-[:HAS_VULN]->(vuln:Vulnerability)
        WITH compromised, at_risk_assets_raw,
            collect(DISTINCT {cve_id: vuln.cve_id, cvss: vuln.cvss_score, severity: vuln.severity}) AS compromised_vulns
        OPTIONAL MATCH (a:Alert)-[:TRIGGERED]->(compromised)
        WHERE a.severity IN ['HIGH', 'CRITICAL']
        WITH compromised, at_risk_assets_raw, compromised_vulns,
            collect(DISTINCT {
                alert_id: a.alert_id,
                severity: a.severity,
                rule_name: a.rule_name,
                timestamp: a.timestamp
            }) AS triggered_alerts
        RETURN compromised.ip AS compromised_ip,
            compromised.hostname AS compromised_hostname,
            compromised.criticality AS compromised_criticality,
            at_risk_assets_raw,
            compromised_vulns,
            triggered_alerts
        """
        )
        async with self.driver.session() as session:
            result = await session.run(query, entity=entity)
            records = await result.data()

        if not records:
            compromised_node = await self._get_compromised_node(entity)
            return {
                "compromised": compromised_node,
                "blast_radius": {
                    "max_depth": depth,
                    "at_risk_hosts": [],
                    "data_at_risk": [],
                    "recommended_containment": self._default_containment(entity),
                    "kill_chain": [],
                },
            }

        record = records[0]
        compromised_info = {
            "ip": record.get("compromised_ip", entity),
            "hostname": record.get("compromised_hostname", ""),
            "criticality": record.get("compromised_criticality", 0.5),
        }

        at_risk = []
        for asset in record.get("at_risk_assets_raw", []):
            risk_score = self._calculate_risk_score(asset, record.get("compromised_vulns", []))
            at_risk.append(
                {
                    "ip": asset.get("ip", ""),
                    "hostname": asset.get("hostname", ""),
                    "os": asset.get("os", ""),
                    "criticality": asset.get("criticality", 0.5),
                    "hops": asset.get("hops", 1),
                    "risk_score": round(risk_score, 3),
                    "relationship_types": asset.get("rel_types", []),
                }
            )

        at_risk.sort(key=lambda x: x["risk_score"], reverse=True)

        recommended = self._generate_containment_plan(
            compromised_info, at_risk, record.get("triggered_alerts", [])
        )
        kill_chain = self._build_kill_chain(entity, record.get("triggered_alerts", []), at_risk)

        return {
            "compromised": compromised_info,
            "blast_radius": {
                "max_depth": depth,
                "at_risk_hosts": at_risk[:50],
                "data_at_risk": self._identify_data_at_risk(at_risk),
                "recommended_containment": recommended,
                "kill_chain": kill_chain,
            },
        }

    async def _get_compromised_node(self, entity: str) -> dict:
        query = """
        MATCH (a:Asset)
        WHERE a.ip = $entity OR a.hostname = $entity
        RETURN a.ip AS ip, a.hostname AS hostname, a.criticality AS criticality
        LIMIT 1
        """
        async with self.driver.session() as session:
            result = await session.run(query, entity=entity)
            records = await result.data()
            if records:
                return {
                    "ip": records[0].get("ip", entity),
                    "hostname": records[0].get("hostname", ""),
                    "criticality": records[0].get("criticality", 0.5),
                }
        return {"ip": entity, "hostname": "", "criticality": 0.3, "first_seen": None}

    def _calculate_risk_score(self, asset: dict, vulns: list[dict]) -> float:
        base_score: float = asset.get("criticality", 0.5)
        hop_penalty = 1.0 / (cast(int, asset.get("hops", 1)) + 1)
        vuln_boost = min(len(vulns) * 0.1, 0.3)
        return min(base_score * (1 - hop_penalty * 0.3) + vuln_boost, 1.0)

    def _default_containment(self, entity: str) -> list[dict]:
        return [
            {
                "action": "block_ip",
                "target": entity,
                "where": "perimeter_firewall",
                "priority": "immediate",
            },
        ]

    def _generate_containment_plan(
        self, compromised: dict, at_risk: list[dict], alerts: list[dict]
    ) -> list[dict]:
        plan = [
            {
                "action": "block_ip",
                "target": compromised.get("ip", ""),
                "where": "perimeter_firewall",
                "priority": "immediate",
            },
        ]

        high_risk = [a for a in at_risk if a.get("risk_score", 0) > 0.7]
        for host in high_risk[:3]:
            plan.append(
                {
                    "action": "isolate_host",
                    "target": host.get("hostname", host.get("ip", "")),
                    "where": "switchport",
                    "priority": "high",
                }
            )

        plan.append(
            {
                "action": "snapshot_forensics",
                "target": compromised.get("ip", ""),
                "where": "memory_disk",
                "priority": "medium",
            }
        )

        return plan

    def _build_kill_chain(self, entity: str, alerts: list[dict], at_risk: list[dict]) -> list[dict]:
        chain: list[dict] = []
        phase_order = [
            "Reconnaissance",
            "Initial Access",
            "Execution",
            "Persistence",
            "Privilege Escalation",
            "Defense Evasion",
            "Credential Access",
            "Lateral Movement",
            "Collection",
            "Command and Control",
            "Exfiltration",
        ]
        for alert in sorted(alerts, key=lambda a: a.get("timestamp", "")):
            rule_name = alert.get("rule_name", "")
            technique_info = MITRE_TECHNIQUE_MAP.get(
                rule_name, MITRE_TECHNIQUE_MAP.get(rule_name.split("_")[0], {})
            )
            chain.append(
                {
                    "step": len(chain) + 1,
                    "technique": technique_info.get("technique", rule_name),
                    "name": technique_info.get("name", rule_name),
                    "phase": technique_info.get("phase", "Unknown"),
                    "host": entity,
                    "detail": rule_name,
                    "timestamp": alert.get("timestamp", ""),
                }
            )
        chain.sort(key=lambda s: phase_order.index(s["phase"]) if s["phase"] in phase_order else 99)
        for i, step in enumerate(chain):
            step["step"] = i + 1
        return chain

    def _identify_data_at_risk(self, at_risk: list[dict]) -> list[dict]:
        data_at_risk = []
        databases = [h for h in at_risk if h.get("os", "").lower() in ["linux", "windows server"]]
        for db in databases[:5]:
            data_at_risk.append(
                {
                    "type": "database",
                    "host": db.get("hostname", db.get("ip", "")),
                    "criticality": db.get("criticality", 0.5),
                }
            )
        return data_at_risk
