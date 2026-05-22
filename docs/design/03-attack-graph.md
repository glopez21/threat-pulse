# 03 — Real-Time Attack Graph with Blast Radius

- **Impact:** ★★★ (Critical — direct SOC triage multiplier)
- **Effort:** 3/5
- **Risk:** 🟡 Medium (Neo4j query performance under load)
- **Extends:** `backend/graph-service/`
- **Depends on:** Neo4j 5.x, network-monitor, vuln-scanner, siem-app, incident-response, redis

---

## 1. Overview

The **Real-Time Attack Graph** surfaces every known relationship between network assets, vulnerabilities, alerts, and threats as a live Neo4j graph. On top of that, the **Blast Radius Engine** runs when an analyst flags a compromised host: it performs a bounded BFS traversal from the compromised node, scores every reachable path by CVSS + severity + confidence, and returns a structured containment plan.

This turns the existing passive `NetworkGraph.tsx` into an active investigation tool — an analyst clicks "compromised" on a node and immediately sees every host, data store, user session, and alert within the blast radius, along with ordered containment actions.

---

## 2. Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                        DATA SOURCE LAYER                                      │
│                                                                               │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐  ┌──────────────────┐ │
│  │ network-     │  │ vuln-scanner │  │   siem-app   │  │ incident-response │ │
│  │ monitor      │  │              │  │              │  │                  │ │
│  │ (flow logs)  │  │ (CVEs/CVSS)  │  │ (alerts)     │  │ (incidents)      │ │
│  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘  └────────┬─────────┘ │
│         │                 │                 │                    │           │
│         │   Redis Pub     │   Redis Pub     │   Redis Pub       │  REST     │
│         │   CHANNEL:      │   CHANNEL:      │   CHANNEL:        │  callback │
│         │   graph:flows   │   graph:vulns   │   graph:alerts    │           │
│         ▼                 ▼                 ▼                    ▼           │
└─────────────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────────────┐
│                        INGESTION LAYER  (graph-service)                       │
│                                                                               │
│  ┌─────────────────────────────────────────────────────────────────────────┐ │
│  │                      Redis Subscriber                                      │ │
│  │  ┌──────────┐  ┌───────────┐  ┌───────────┐  ┌──────────────────┐      │ │
│  │  │ flows    │  │ vulns     │  │ alerts    │  │ incidents       │      │ │
│  │  │ consumer │  │ consumer  │  │ consumer  │  │ sync (REST)     │      │ │
│  │  └────┬─────┘  └────┬──────┘  └────┬──────┘  └────────┬─────────┘      │ │
│  │       │             │              │                   │                │ │
│  │       ▼             ▼              ▼                   ▼                │ │
│  │  ┌──────────────────────────────────────────────────────────────────┐   │ │
│  │  │                 GraphBuilder Service                               │   │ │
│  │  │  upsert_node(), upsert_edge(), resolve_conflicts()               │   │ │
│  │  └──────────────────────────────┬───────────────────────────────────┘   │ │
│  └─────────────────────────────────┼───────────────────────────────────────┘ │
└────────────────────────────────────┼─────────────────────────────────────────┘

                                     │
                                     ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                        NEO4J GRAPH DB                                         │
│                                                                               │
│  (:Asset)────[:COMMUNICATES]────▶(:Asset)                                      │
│  (:Asset)────[:HAS_VULN]───────▶(:Vulnerability)                              │
│  (:Asset)────[:TRIGGERED]──────▶(:Alert)                                       │
│  (:Alert)───[:RELATES_TO]─────▶(:Incident)                                     │
│                                                                               │
│  Indexes: :Asset(id), :Vulnerability(cve_id), :Alert(alert_id)               │
│  Full-text: :Asset(fqdn, ip_address)                                          │
└─────────────────────────────────────────────────────────────────────────────┘

                                     │
                                     ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                        QUERY LAYER    (graph-service)                          │
│                                                                               │
│  ┌────────────────┐  ┌────────────────┐  ┌────────────────────────────────┐  │
│  │  GET /api/graph│  │GET /api/graph/ │  │ GET /api/graph/blast-radius    │  │
│  │  (full graph)  │  │blast-radius    │  │   /:compromised_host           │  │
│  └────────────────┘  │(query params)  │  │   (full report)                │  │
│                       └────────┬───────┘  └───────────────┬────────────────┘  │
│                                │                           │                   │
│                                ▼                           ▼                   │
│                       ┌────────────────┐  ┌────────────────────────────────┐  │
│                       │ BFS Traversal  │  │ Risk Score Engine              │  │
│                       │ (depth N)      │  │ CVSS × Severity × Confidence  │  │
│                       └────────────────┘  └────────────────────────────────┘  │
│                                                                               │
│                       ┌────────────────┐  ┌────────────────────────────────┐  │
│                       │ Containment    │  │ Kill Chain Mapper              │  │
│                       │ Planner        │  │ (MITRE ATT&CK mapping)        │  │
│                       └────────────────┘  └────────────────────────────────┘  │
└────────────────────────────────────┬─────────────────────────────────────────┘

                                     │
                                     ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                        FRONTEND   (/network-graph)                            │
│                                                                               │
│  ┌─────────────────────────────────────────────────────────────────────────┐ │
│  │                   3D Interactive Graph (Cytoscape.js)                      │ │
│  │  ┌─────────────┬──────────────┬─────────────┬────────────────────────┐  │ │
│  │  │ Asset nodes │ Vuln nodes   │ Alert nodes │ Edge styles           │  │ │
│  │  │ (green)     │ (orange)     │ (red)       │ dashed=blast radius   │  │ │
│  │  └─────────────┴──────────────┴─────────────┴────────────────────────┘  │ │
│  └─────────────────────────────────────────────────────────────────────────┘ │
│                                                                               │
│  ┌─────────────────────────────────────────────────────────────────────────┐ │
│  │               Blast Radius Sidebar                                        │ │
│  │  ┌─────────────────────────────────────────────────────────────────────┐│ │
│  │  │ Score: 8.7/10 — Critical                                            ││ │
│  │  │ At Risk: 12 hosts, 3 databases, 2 AD servers                       ││ │
│  │  │                                                                     ││ │
│  │  │ Recommended Containment:                                            ││ │
│  │  │  [1] Isolate host           [Execute]  PRIORITY:1                   ││ │
│  │  │  [2] Block IP at firewall   [Execute]  PRIORITY:1                   ││ │
│  │  │  [3] Revoke user sessions   [Execute]  PRIORITY:2                   ││ │
│  │  │                                                                     ││ │
│  │  │ Kill Chain:                                                         ││ │
│  │  │  ● Reconnaissance ──▶ 3 hosts scanned                               ││ │
│  │  │  ● Weaponization  ──▶ CVE-2025-1234 deployed                       ││ │
│  │  │  ● Exploitation   ──▶ foothold on db-01 (active)                   ││ │
│  │  └─────────────────────────────────────────────────────────────────────┘│ │
│  └─────────────────────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 3. Data Flow — Graph Population

### 3.1 Redis Channel Contract

Each upstream service publishes JSON messages to a dedicated Redis channel. The graph-service subscribes to all three.

| Channel | Publisher | Schema |
|---|---|---|
| `graph:flows` | network-monitor | `{ src_ip, dst_ip, src_port, dst_port, protocol, bytes, timestamp }` |
| `graph:vulns` | vuln-scanner | `{ host, cve_id, cvss_score, severity, port, service, first_seen }` |
| `graph:alerts` | siem-app | `{ alert_id, title, severity, source_ip, dest_ip, rule_name, timestamp }` |

### 3.2 Flow Log Ingestion

```cypher
// Upsert source asset
MERGE (src:Asset {id: $src_ip})
SET src.fqdn          = COALESCE(src.fqdn, $src_fqdn),
    src.ip_address     = $src_ip,
    src.asset_type     = COALESCE(src.asset_type, $src_type),
    src.last_seen      = $timestamp,
    src.os             = COALESCE(src.os, $src_os),
    src.zone           = COALESCE(src.zone, $src_zone)
ON CREATE
  SET src.first_seen  = $timestamp,
      src.created_at  = timestamp()

// Upsert destination asset
MERGE (dst:Asset {id: $dst_ip})
SET dst.fqdn          = COALESCE(dst.fqdn, $dst_fqdn),
    dst.ip_address     = $dst_ip,
    dst.asset_type     = COALESCE(dst.asset_type, $dst_type),
    dst.last_seen      = $timestamp,
    dst.port           = $dst_port
ON CREATE
  SET dst.first_seen  = $timestamp,
      dst.created_at  = timestamp()

// Create or update COMMUNICATES edge with rolling metrics
MATCH (src:Asset {id: $src_ip})
MATCH (dst:Asset {id: $dst_ip})
MERGE (src)-[r:COMMUNICATES]->(dst)
SET r.last_seen        = $timestamp,
    r.total_bytes      = COALESCE(r.total_bytes, 0) + $bytes,
    r.total_packets    = COALESCE(r.total_packets, 0) + $packets,
    r.connection_count = COALESCE(r.connection_count, 0) + 1,
    r.protocols        = CASE
        WHEN NOT $protocol IN COALESCE(r.protocols, [])
        THEN COALESCE(r.protocols, []) + $protocol
        ELSE r.protocols
    END,
    r.ports            = CASE
        WHEN NOT $dst_port IN COALESCE(r.ports, [])
        THEN COALESCE(r.ports, []) + $dst_port
        ELSE r.ports
    END
ON CREATE
  SET r.first_seen     = $timestamp,
      r.created_at     = timestamp()
```

### 3.3 Vulnerability Ingestion

```cypher
// Upsert asset if not yet in graph
MERGE (asset:Asset {id: $host_ip})
SET asset.fqdn      = COALESCE(asset.fqdn, $fqdn),
    asset.last_seen = $timestamp

// Upsert vulnerability node keyed by CVE
MERGE (vuln:Vulnerability {cve_id: $cve_id})
SET vuln.cvss_score    = $cvss_score,
    vuln.severity      = $severity,
    vuln.description   = $description,
    vuln.vector        = $vector,
    vuln.exploitability = $exploitability_score,
    vuln.impact_score  = $impact_score,
    vuln.last_seen     = $timestamp
ON CREATE
  SET vuln.first_seen = $timestamp,
      vuln.created_at = timestamp()

// Link asset to vulnerability
MATCH (asset:Asset {id: $host_ip})
MATCH (vuln:Vulnerability {cve_id: $cve_id})
MERGE (asset)-[r:HAS_VULN]->(vuln)
SET r.port       = $port,
    r.service    = $service,
    r.status     = $status,
    r.last_seen  = $timestamp
ON CREATE
  SET r.first_seen  = $timestamp,
      r.created_at  = timestamp()
```

### 3.4 Alert Ingestion

```cypher
// Create alert node (alerts are events, not upserted)
CREATE (alert:Alert {
  id:          $alert_id,
  title:       $title,
  severity:    $severity,
  rule_name:   $rule_name,
  description: $description,
  mitre_id:    $mitre_id,
  mitre_phase: $mitre_phase,
  risk_score:  $risk_score,
  timestamp:   $timestamp,
  created_at:  timestamp()
})

// Link alert to involved IPs
FOREACH (ip IN $source_ips |
  MERGE (src:Asset {id: ip})
  CREATE (src)-[:TRIGGERED {
    role:       'source',
    alert_time: $timestamp
  }]->(alert)
)

FOREACH (ip IN $dest_ips |
  MERGE (dst:Asset {id: ip})
  CREATE (dst)-[:TRIGGERED {
    role:       'destination',
    alert_time: $timestamp
  }]->(alert)
)

// Link to any known vulnerability on source/dest
MATCH (alert:Alert {id: $alert_id})
OPTIONAL MATCH (vuln:Vulnerability)
WHERE vuln.cve_id IN $related_cves
CREATE (alert)-[:RELATES_TO_VULN]->(vuln)
```

---

## 4. Blast Radius Calculation

### 4.1 Core Traversal Query

```cypher
// Parameters: $compromised_id (string), $max_depth (int, default 3)
//
// Returns all nodes and edges reachable from the compromised asset,
// annotated with path depth, cumulative risk, and relationship metadata.

WITH $compromised_id AS root_id, $max_depth AS max_depth

// BFS traversal collecting paths with variable-length relationship matching
MATCH path = (compromised:Asset {id: root_id})-[:COMMUNICATES|HAS_VULN|TRIGGERED*1..max_depth]-(reachable)
WHERE ALL(n IN nodes(path) WHERE n:Asset OR n:Vulnerability OR n:Alert)

// Unwind each path into its constituent hops for scoring
UNWIND relationships(path) AS hop
UNWIND nodes(path) AS node

// Calculate per-hop risk contribution
WITH
  path,
  nodes(path) AS path_nodes,
  relationships(path) AS path_rels,
  // Accumulate risk score across path
  reduce(
    risk = 0.0,
    rel IN relationships(path) |
    risk + CASE
      WHEN type(rel) = 'HAS_VULN' THEN
        COALESCE(endNode(rel).cvss_score, 5.0) * 0.4
      WHEN type(rel) = 'TRIGGERED' THEN
        CASE endNode(rel).severity
          WHEN 'critical' THEN 10.0 * 0.3
          WHEN 'high'     THEN 7.5  * 0.3
          WHEN 'medium'   THEN 5.0  * 0.3
          WHEN 'low'      THEN 2.5  * 0.3
          ELSE 1.0 * 0.3
        END
      WHEN type(rel) = 'COMMUNICATES' THEN
        CASE
          WHEN rel.total_bytes > 100000000 THEN 3.0 * 0.2  // >100MB data xfer
          WHEN rel.total_bytes > 10000000  THEN 2.0 * 0.2
          ELSE 1.0 * 0.2
        END
      ELSE 1.0
    END
  ) AS raw_risk,

  // Count hops for depth awareness
  length(path) AS depth,

  // Collect hop details for reporting
  [rel IN relationships(path) | {
    type:       type(rel),
    source_id:  startNode(rel).id,
    target_id:  endNode(rel).id,
    timestamp:  COALESCE(rel.last_seen, rel.alert_time, rel.first_seen)
  }] AS hop_details

// Filter to only leaf nodes (furthest reachable from root at each depth)
WHERE NOT EXISTS {
  MATCH (node)-[r:COMMUNICATES|HAS_VULN|TRIGGERED]-(further:Asset)
  WHERE further.id <> root_id
    AND NOT further IN path_nodes
    AND length(path) < max_depth
}

// Normalize risk to 0–10 scale
WITH
  node,
  depth,
  raw_risk,
  hop_details,
  path_nodes,
  path_rels,
  CASE
    WHEN raw_risk >= 10.0 THEN 10.0
    WHEN raw_risk <= 0.0  THEN 0.0
    ELSE ROUND(raw_risk * 10.0 / (depth + 1), 1)
  END AS normalized_risk

RETURN
  node.id                                 AS node_id,
  labels(node)                            AS node_types,
  node {.fqdn, .ip_address, .asset_type, .os, .zone,
        .cvss_score, .severity, .cve_id, .title,
        .rule_name, .mitre_phase, .description} AS properties,
  depth                                   AS distance_from_root,
  normalized_risk                         AS risk_score,
  hop_details                             AS path

ORDER BY normalized_risk DESC, depth ASC
LIMIT 200
```

### 4.2 Containment Planner Logic (Application Layer)

The Cypher query above returns raw traversal data. The containment planner (Python in `graph-service`) then:

1. **Group at-risk hosts** by zone and role (DC, DB, Web, User)
2. **Score each host** as `max(normalized_risk)` across all inbound paths
3. **Generate containment actions** ordered by priority:

```python
CONTAINMENT_RULES = [
    # (condition, action, priority, target_type)
    ("risk >= 8.0 AND type == 'Asset'", "Isolate host from network", 1, "asset"),
    ("risk >= 7.0 AND type == 'Asset'", "Block egress IP at firewall", 1, "firewall_rule"),
    ("risk >= 6.0", "Revoke active user sessions", 2, "user_session"),
    ("risk >= 5.0 AND has_vuln", "Apply virtual patching", 2, "waf"),
    ("risk >= 4.0 AND type == 'Asset'", "Enable enhanced logging", 3, "monitoring"),
    ("has_credential_access", "Rotate credentials on host", 1, "credential"),
    ("has_database", "Enable database audit logging", 2, "database"),
]
```

### 4.3 Kill Chain Mapping (Application Layer)

Alerts along the path carry `mitre_phase`. The planner builds an ordered kill chain:

```python
KILL_CHAIN_ORDER = [
    "reconnaissance", "weaponization", "delivery",
    "exploitation", "installation", "command_and_control",
    "lateral_movement", "collection", "exfiltration",
    "impact"
]
```

Each phase is populated from alerts discovered during BFS traversal.

---

## 5. API Contracts

### 5.1 `GET /api/graph/blast-radius?compromised_id={host_id}&depth=3`

**Query Parameters:**

| Param | Type | Default | Description |
|---|---|---|---|
| `compromised_id` | string | — | Neo4j node ID of the compromised Asset (e.g. `10.0.1.45` or `host:db-01`) |
| `depth` | int | 3 | BFS traversal depth (1–5) |

**Response `200 OK`:**

```json
{
  "status": "success",
  "data": {
    "compromised_host": {
      "id": "10.0.1.45",
      "fqdn": "db-01.internal",
      "ip_address": "10.0.1.45",
      "asset_type": "server",
      "os": "Ubuntu 22.04",
      "zone": "database",
      "tags": ["production", "critical"],
      "compromised_since": "2026-05-22T03:14:00Z",
      "confidence": 0.92,
      "source_alert_id": "alert-8812"
    },
    "blast_radius_summary": {
      "max_risk_score": 9.2,
      "max_risk_level": "critical",
      "total_at_risk_hosts": 12,
      "total_at_risk_vulns": 8,
      "total_alerts_in_path": 23,
      "total_data_at_risk_mb": 4560,
      "traversal_depth": 3,
      "computation_ms": 234
    },
    "at_risk_hosts": [
      {
        "node_id": "10.0.1.100",
        "fqdn": "web-02.internal",
        "ip_address": "10.0.1.100",
        "asset_type": "server",
        "zone": "web",
        "risk_score": 9.2,
        "risk_level": "critical",
        "distance_from_root": 2,
        "path": [
          {"type": "COMMUNICATES", "source": "10.0.1.45", "target": "10.0.1.50", "timestamp": "2026-05-22T03:20:00Z"},
          {"type": "COMMUNICATES", "source": "10.0.1.50", "target": "10.0.1.100", "timestamp": "2026-05-22T03:25:00Z"}
        ],
        "matching_vulns": [
          {"cve_id": "CVE-2025-1234", "cvss_score": 9.8, "severity": "critical", "port": 443, "service": "nginx"}
        ],
        "active_alerts": [
          {"alert_id": "alert-8910", "title": "Webshell Detected on web-02", "severity": "critical", "timestamp": "2026-05-22T03:30:00Z"}
        ],
        "sensitive_data": true,
        "data_types": ["customer_pii", "session_tokens"],
        "has_credentials": true
      },
      {
        "node_id": "10.0.1.50",
        "fqdn": "app-01.internal",
        "ip_address": "10.0.1.50",
        "asset_type": "server",
        "zone": "application",
        "risk_score": 7.8,
        "risk_level": "high",
        "distance_from_root": 1,
        "path": [
          {"type": "COMMUNICATES", "source": "10.0.1.45", "target": "10.0.1.50", "timestamp": "2026-05-22T03:18:00Z"}
        ],
        "matching_vulns": [
          {"cve_id": "CVE-2024-5678", "cvss_score": 7.5, "severity": "high", "port": 8080, "service": "tomcat"}
        ],
        "active_alerts": [],
        "sensitive_data": false,
        "data_types": [],
        "has_credentials": false
      }
    ],
    "data_at_risk": {
      "total_sensitive_hosts": 4,
      "estimated_records_exposed": 1250000,
      "data_categories": [
        {"category": "customer_pii", "hosts": ["10.0.1.100", "10.0.1.200"], "estimated_records": 850000},
        {"category": "payment_cards", "hosts": ["10.0.1.200"], "estimated_records": 12000},
        {"category": "credentials", "hosts": ["10.0.1.45", "10.0.1.100"], "estimated_records": 3400}
      ],
      "compliance_impact": ["GDPR", "PCI-DSS", "SOC2"]
    },
    "recommended_containment": {
      "overall_priority": "immediate",
      "actions": [
        {
          "order": 1,
          "action": "Isolate host from network",
          "target": "10.0.1.45",
          "target_fqdn": "db-01.internal",
          "priority": 1,
          "automation_available": true,
          "automation_hook": "/api/orchestrator/actions/isolate",
          "playbook_id": "pb-isolate-host",
          "estimated_impact": "Isolates database server from all network traffic except SIEM egress",
          "rollback_command": "remove-isolation --host 10.0.1.45"
        },
        {
          "order": 2,
          "action": "Block C2 egress IPs at firewall",
          "target": "203.0.113.5, 198.51.100.22",
          "priority": 1,
          "automation_available": true,
          "automation_hook": "/api/orchestrator/actions/block-ips",
          "playbook_id": "pb-block-ioc",
          "estimated_impact": "Blocks known C2 infrastructure — may impact legitimate outbound connections",
          "rollback_command": "remove-block --ips 203.0.113.5,198.51.100.22"
        },
        {
          "order": 3,
          "action": "Revoke active user sessions on at-risk hosts",
          "target": "10.0.1.45, 10.0.1.50, 10.0.1.100",
          "priority": 2,
          "automation_available": true,
          "automation_hook": "/api/orchestrator/actions/revoke-sessions",
          "playbook_id": "pb-revoke-sessions",
          "estimated_impact": "Logs out all active sessions — users will need to re-authenticate",
          "rollback_command": null
        },
        {
          "order": 4,
          "action": "Apply WAF virtual patch for CVE-2025-1234",
          "target": "web-02.internal (443)",
          "priority": 2,
          "automation_available": true,
          "automation_hook": "/api/orchestrator/actions/waf-patch",
          "playbook_id": "pb-waf-patch",
          "estimated_impact": "Blocks exploit attempts at WAF layer — no application downtime expected",
          "rollback_command": "remove-waf-patch --cve CVE-2025-1234"
        },
        {
          "order": 5,
          "action": "Rotate service account credentials on db-01",
          "target": "10.0.1.45",
          "priority": 3,
          "automation_available": false,
          "automation_hook": null,
          "playbook_id": null,
          "estimated_impact": "Manual rotation required — coordinate with database team",
          "rollback_command": null
        }
      ]
    },
    "kill_chain": [
      {"phase": "reconnaissance",  "active": true,  "hosts_involved": ["10.0.1.100"],           "alerts": 3,  "status": "confirmed",  "timestamp_first": "2026-05-22T02:00:00Z"},
      {"phase": "weaponization",   "active": true,  "hosts_involved": ["10.0.1.100"],           "alerts": 1,  "status": "confirmed",  "timestamp_first": "2026-05-22T02:30:00Z"},
      {"phase": "delivery",        "active": true,  "hosts_involved": ["10.0.1.100"],           "alerts": 2,  "status": "confirmed",  "timestamp_first": "2026-05-22T02:45:00Z"},
      {"phase": "exploitation",    "active": true,  "hosts_involved": ["10.0.1.100"],           "alerts": 1,  "status": "confirmed",  "timestamp_first": "2026-05-22T03:00:00Z"},
      {"phase": "installation",    "active": true,  "hosts_involved": ["10.0.1.100"],           "alerts": 1,  "status": "confirmed",  "timestamp_first": "2026-05-22T03:05:00Z"},
      {"phase": "command_and_control", "active": true,  "hosts_involved": ["10.0.1.100", "10.0.1.45"], "alerts": 2,  "status": "confirmed",  "timestamp_first": "2026-05-22T03:10:00Z"},
      {"phase": "lateral_movement","active": true,  "hosts_involved": ["10.0.1.45", "10.0.1.50", "10.0.1.100"], "alerts": 5,  "status": "confirmed",  "timestamp_first": "2026-05-22T03:15:00Z"},
      {"phase": "collection",      "active": true,  "hosts_involved": ["10.0.1.45"],           "alerts": 1,  "status": "suspected",   "timestamp_first": "2026-05-22T03:20:00Z"},
      {"phase": "exfiltration",    "active": false, "hosts_involved": [],                      "alerts": 0,  "status": "not_detected"},
      {"phase": "impact",          "active": false, "hosts_involved": [],                      "alerts": 0,  "status": "not_detected"}
    ]
  }
}
```

**Response `400 Bad Request`:**

```json
{
  "status": "error",
  "message": "compromised_id parameter is required"
}
```

**Response `404 Not Found`:**

```json
{
  "status": "error",
  "message": "Asset with id '10.0.99.99' not found in graph database"
}
```

### 5.2 `POST /api/graph/blast-radius/execute`

Enables one-click execution of a containment action from the frontend.

```json
{
  "action": "Isolate host from network",
  "target": "10.0.1.45",
  "automation_hook": "/api/orchestrator/actions/isolate",
  "playbook_id": "pb-isolate-host"
}
```

**Response `202 Accepted`:**

```json
{
  "status": "accepted",
  "execution_id": "exec-a1b2c3d4",
  "message": "Isolation playbook started for 10.0.1.45",
  "poll_url": "/api/orchestrator/executions/exec-a1b2c3d4"
}
```

---

## 6. Frontend Design

### 6.1 Page Layout — `/network-graph`

```
┌─────────────────────────────────────────────────────────────────────────────┐
│  Network Graph                                         [blast radius mode] │
├────────────┬────────────────────────────────────────────────────────────────┤
│ Sidebar    │  3D Interactive Graph Area                                      │
│ (320px)    │                                                               │
│            │                ┌──────────┐                                    │
│ ┌────────┐ │    10.0.1.100─│ web-02   │─── CVE-2025-1234 (9.8)             │
│ │Filters │ │        │      └──────────┘              │                      │
│ │[Asset]▼│ │        │COMMUNICATES                    │HAS_VULN               │
│ │[Vuln]  │ │        │                                  ▼                     │
│ │[Alert] │ │     ┌──────────┐                   ┌──────────┐                │
│ │        │ │     │ app-01   │─── CVE-2024-5678──│ Vuln:CV  │                │
│ │Search  │ │     │10.0.1.50 │   (7.5)           │ E-1234   │                │
│ │[....]  │ │     └──────────┘                   └──────────┘                │
│ │        │ │        │▲COMMUNICATES                                          │
│ │Stats   │ │        ││                                                     │
│ │Nodes:83│ │     ┌──┴──────────┐  🔴 ← blast radius highlighted             │
│ │Edges:24│ │     │  db-01      │─── Alert: SQLi Detected (crit)             │
│ │        │ │     │ 10.0.1.45   │─── Alert: Lateral Move (high)              │
│ │        │ │     │ [COMPROMISED]│                                           │
│ │        │ │     └─────────────┘                                            │
│ │        │ │           │                                                    │
│ │Legend  │ │           │TRIGGERED                                           │
│ │● Green │ │           ▼                                                    │
│ │  Asset │ │     ┌──────────┐                                               │
│ │● Orange│ │     │ Alert:   │                                               │
│ │  Vuln  │ │     │ SQLi     │                                               │
│ │● Red   │ │     │ (crit)   │                                               │
│ │  Alert │ │     └──────────┘                                               │
│ │        │ │                                                               │
│ │◉ Blast │ │                                                               │
│ │  Radius│ │                                                               │
│ └────────┘ │                                                               │
│            │                                                               │
│ ┌────────┐ │  ┌──────────────────┐  ┌──────────────────┐                   │
│ │Blast   │ │  │                  │  │                  │                   │
│ │Radius  │ │  │  Zoom: [+][−]   │  │  Reset Layout    │                   │
│ │Report  │ │  │                  │  │                  │                   │
│ │(toggl- │ │  └──────────────────┘  └──────────────────┘                   │
│ │eable)  │ │                                                               │
│ └────────┘ │                                                               │
└────────────┴────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────────────┐
│  Blast Radius Report Sidebar (slide-out from right)                         │
│                                                                             │
│  ┌─────────────────────────────────────────────────────────────────────────┐│
│  │ 🔴 Blast Radius Analysis                           [× Close]            ││
│  │ Compromised: db-01 (10.0.1.45)    Since: 03:14 UTC                      ││
│  ├─────────────────────────────────────────────────────────────────────────┤│
│  │ Max Risk Score: 9.2 / 10 — CRITICAL                                     ││
│  │ At Risk: 12 hosts · 8 vulns · 23 alerts                                 ││
│  │ Data at Risk: ~1.25M records (PII, PCI, Creds)                          ││
│  │ Compliance: GDPR, PCI-DSS, SOC2                                         ││
│  ├─────────────────────────────────────────────────────────────────────────┤│
│  │ RECOMMENDED CONTAINMENT                                                  ││
│  │ ┌─────────────────────────────────────────────────────────────────────┐ ││
│  │ │ PRIORITY 1 — Immediate                                               │ ││
│  │ │                                                                      │ ││
│  │ │ [ ] 1. Isolate db-01 from network                                    │ ││
│  │ │     ▶ Isolates database server from all traffic except SIEM egress   │ ││
│  │ │     [ Execute ] · Rollback: remove-isolation --host 10.0.1.45       │ ││
│  │ │ ─────────────────────────────────────────────────────────────────── │ ││
│  │ │ [ ] 2. Block C2 egress IPs at firewall                              │ ││
│  │ │     ▶ Blocks 203.0.113.5, 198.51.100.22                             │ ││
│  │ │     [ Execute ] · Rollback: remove-block --ips ...                  │ ││
│  │ └─────────────────────────────────────────────────────────────────────┘ ││
│  │ ┌─────────────────────────────────────────────────────────────────────┐ ││
│  │ │ PRIORITY 2 — High                                                    │ ││
│  │ │                                                                      │ ││
│  │ │ [ ] 3. Revoke sessions on at-risk hosts                             │ ││
│  │ │     [ Execute ]                                                     │ ││
│  │ │ [ ] 4. Apply WAF virtual patch for CVE-2025-1234                    │ ││
│  │ │     [ Execute ]                                                     │ ││
│  │ └─────────────────────────────────────────────────────────────────────┘ ││
│  │ ┌─────────────────────────────────────────────────────────────────────┐ ││
│  │ │ PRIORITY 3 — Standard                                                │ ││
│  │ │                                                                      │ ││
│  │ │ [ ] 5. Rotate credentials on db-01 (manual)                        │ ││
│  │ │     (no automation available)                                       │ ││
│  │ └─────────────────────────────────────────────────────────────────────┘ ││
│  ├─────────────────────────────────────────────────────────────────────────┤│
│  │ KILL CHAIN                                                              ││
│  │                                                                         ││
│  │  ● Reconnaissance   ──▶ 3 alerts ──▶ 10.0.1.100         [confirmed]    ││
│  │  ● Weaponization    ──▶ 1 alert  ──▶ 10.0.1.100         [confirmed]    ││
│  │  ● Delivery         ──▶ 2 alerts ──▶ 10.0.1.100         [confirmed]    ││
│  │  ● Exploitation     ──▶ 1 alert  ──▶ 10.0.1.100         [confirmed]    ││
│  │  ● Installation     ──▶ 1 alert  ──▶ 10.0.1.100         [confirmed]    ││
│  │  ● C&C              ──▶ 2 alerts ──▶ 10.0.1.100,45      [confirmed]    ││
│  │  ● Lateral Movement ──▶ 5 alerts ──▶ 10.0.1.45,50,100   [confirmed]    ││
│  │  ● Collection       ──▶ 1 alert  ──▶ 10.0.1.45          [suspected]    ││
│  │  ○ Exfiltration     ──▶ —                             [not detected]    ││
│  │  ○ Impact           ──▶ —                             [not detected]    ││
│  │                                                                         ││
│  │ Status: ● Lateral movement contained · ▲ Collection in progress        ││
│  └─────────────────────────────────────────────────────────────────────────┘│
└─────────────────────────────────────────────────────────────────────────────┘
```

### 6.2 Graph Styling Rules

| Node Type | Color | Size | Shape | Border |
|---|---|---|---|---|
| Asset (server) | `#00ff88` green | 30px | circle | 2px solid `#333` |
| Asset (workstation) | `#00cc6a` green | 24px | circle | 2px solid `#333` |
| Vulnerability | `#ffaa00` orange | 26px | diamond | 2px solid `#333` |
| Alert (low) | `#3399ff` blue | 22px | triangle | 2px solid `#333` |
| Alert (medium) | `#ff6600` orange | 24px | triangle | 2px solid `#333` |
| Alert (high) | `#ff3333` red | 26px | triangle | 2px solid `#333` |
| Alert (critical) | `#ff0000` red | 28px | octagon | 3px solid `#ff6666` |
| **Compromised (glow)** | `#ff0000` | +20% | pulsing | 4px `#ff0000` with glow |

| Edge Type | Color | Width | Style |
|---|---|---|---|
| COMMUNICATES | `#555` | 1.5 | solid |
| HAS_VULN | `#ffaa00` | 2 | dashed |
| TRIGGERED | `#ff3333` | 2 | solid |
| **Blast radius highlight** | `#ff6666` | 3 | dashed, animate |

### 6.3 Interaction States

1. **Normal** — All nodes and edges rendered with default styles.
2. **Node Selection** — On tap: shows node detail in existing sidebar; highlights connected nodes.
3. **Blast Radius Mode** — User marks a node as "compromised" via right-click context menu or the node detail panel. The page:
   - Calls `GET /api/graph/blast-radius?compromised_id=...`
   - Highlights blast radius paths in red dashed edges
   - Applies pulsing glow effect to compromised node
   - Opens blast radius report sidebar on the right
   - Grays out (opacity 0.2) all nodes/edges outside the blast radius
4. **Execute Action** — Clicking "Execute" on a containment action calls `POST /api/graph/blast-radius/execute` and shows a progress toast.

---

## 7. File Manifest

### 7.1 New/Modified Files — `backend/graph-service/`

```
backend/graph-service/
├── app/
│   ├── api/
│   │   └── v1/
│   │       ├── graph.py                          [MODIFY] — add blast-radius routes
│   │       └── blast_radius.py                   [NEW]    — blast radius REST + ws handlers
│   ├── services/
│   │   ├── graph_builder.py                      [MODIFY] — add flow/vuln/alert consumer methods
│   │   ├── blast_radius.py                       [NEW]    — BFS executor, containment planner
│   │   └── kill_chain.py                         [NEW]    — MITRE ATT&CK phase mapper
│   ├── models/
│   │   └── graph.py                              [MODIFY] — add BlastRadiusRequest/Response models
│   └── core/
│       └── config.py                             [MODIFY] — add graph:flows, graph:vulns, graph:alerts channels
└── requirements.txt                              [NO CHANGE]
```

**Detailed changes:**

| File | Change |
|---|---|
| `app/api/v1/graph.py` | Add `GET /blast-radius` endpoint, `POST /blast-radius/execute` endpoint |
| `app/api/v1/blast_radius.py` | Router with `GET /` (query param), `GET /{compromised_id}`, WebSocket for live updates |
| `app/services/graph_builder.py` | Add `_handle_flow_event()`, `_handle_vuln_event()`, `_handle_alert_event()`; subscribe to `graph:flows`, `graph:vulns`, `graph:alerts` channels |
| `app/services/blast_radius.py` | `calculate(compromised_id, depth)` — runs Cypher BFS, normalizes scores; `plan_containment(at_risk_hosts)` — generates action list; `execute_action(action_data)` — calls automation hooks |
| `app/services/kill_chain.py` | `map_kill_chain(path_alerts)` — groups alerts by MITRE phase, orders them, returns status per phase |
| `app/models/graph.py` | Add `BlastRadiusRequest`, `BlastRadiusResponse`, `AtRiskHost`, `ContainmentAction`, `KillChainPhase`, `DataAtRisk` Pydantic models |
| `app/core/config.py` | Add `redis_channel_graph_flows`, `redis_channel_graph_vulns`, `redis_channel_graph_alerts` (defaults: `graph:flows`, `graph:vulns`, `graph:alerts`) |

### 7.2 Modified Files — Upstream Services

```
backend/network-monitor/
├── app/
│   ├── services/
│   │   └── network_service.py                   [MODIFY] — after flow insert, publish to Redis "graph:flows"
│   └── core/
│       └── config.py                             [MODIFY] — add REDIS_GRAPH_CHANNEL_FLOWS

backend/vuln-scanner/
├── app/
│   ├── services/
│   │   └── scanner_service.py                   [MODIFY] — after vuln insert, publish to Redis "graph:vulns"
│   └── core/
│       └── config.py                             [MODIFY] — add REDIS_GRAPH_CHANNEL_VULNS

backend/siem-app/
├── app/
│   ├── services/
│   │   └── security_service.py                  [MODIFY] — after alert create, publish to Redis "graph:alerts"
│   └── core/
│       └── config.py                             [MODIFY] — add REDIS_GRAPH_CHANNEL_ALERTS
```

### 7.3 Modified Files — Frontend

```
frontend/src/
├── pages/
│   └── NetworkGraph.tsx                          [MODIFY] — add blast radius mode, report sidebar, kill chain viz
├── components/
│   ├── graph/
│   │   ├── BlastRadiusSidebar.tsx                [NEW]    — blast radius report panel
│   │   ├── KillChainTimeline.tsx                 [NEW]    — kill chain visualization component
│   │   ├── ContainmentActions.tsx                [NEW]    — action list with Execute buttons
│   │   ├── GraphLegend.tsx                       [NEW]    — extracted legend component
│   │   └── GraphToolbar.tsx                      [NEW]    — zoom, reset, blast radius toggle
│   └── layout/
│       └── Layout.tsx                              [NO CHANGE IF ROUTE EXISTS]
├── types/
│   └── api.ts                                     [MODIFY] — add BlastRadiusReport, AtRiskHost, etc.
└── lib/
    └── api.ts                                     [MODIFY] — add blastRadiusApi client if needed
```

### 7.4 Configuration Files

```
docker-compose.yml                                 [NO CHANGE] — graph-service already defined
backend/graph-service/Dockerfile                   [NO CHANGE] — dependencies already include neo4j+redis
```

---

## Appendix A — Redis Pub/Sub Message Schemas

### Channel: `graph:flows`

```json
{
  "src_ip": "10.0.1.100",
  "dst_ip": "10.0.1.45",
  "src_port": 54321,
  "dst_port": 5432,
  "protocol": "TCP",
  "bytes": 4096,
  "packets": 12,
  "timestamp": "2026-05-22T03:20:00Z"
}
```

### Channel: `graph:vulns`

```json
{
  "host_ip": "10.0.1.45",
  "fqdn": "db-01.internal",
  "cve_id": "CVE-2025-1234",
  "cvss_score": 9.8,
  "severity": "critical",
  "description": "Remote code execution in PostgreSQL",
  "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  "exploitability_score": 3.9,
  "impact_score": 6.0,
  "port": 5432,
  "service": "postgresql",
  "status": "open",
  "timestamp": "2026-05-22T02:00:00Z"
}
```

### Channel: `graph:alerts`

```json
{
  "alert_id": "alert-8812",
  "title": "SQL Injection Attempt on Database Server",
  "severity": "critical",
  "description": "Multiple SQL error responses detected from db-01",
  "source_ips": ["10.0.1.100"],
  "dest_ips": ["10.0.1.45"],
  "rule_name": "SQLi-Detection-v2",
  "mitre_id": "T1190",
  "mitre_phase": "exploitation",
  "risk_score": 95,
  "related_cves": ["CVE-2025-1234"],
  "timestamp": "2026-05-22T03:14:00Z"
}
```
