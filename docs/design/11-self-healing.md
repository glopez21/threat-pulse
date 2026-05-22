# 11 — Self-Healing Infrastructure

- **Impact:** ★★★
- **Effort:** 4/5
- **Risk:** 🔴 High (automated destructive actions, rollback complexity, blast radius containment)
- **New microservice:** `backend/self-heal-service/`
- **Depends on:** incident-manager, network-monitor, endpoint-agent, cloud APIs (AWS/Azure/GCP), DNS, firewall

---

## 1. Overview

The **Self-Healing Infrastructure** engine is an autonomous response system that executes a 6-step playbook (Detect → Contain → Preserve → Remediate → Restore → Verify) in response to confirmed incidents. It operates at 4 configurable safety levels and provides rollback capability at every step.

### 1.1 The 6-Step Playbook

```
┌─────────┐    ┌─────────┐    ┌─────────┐    ┌─────────┐    ┌─────────┐    ┌─────────┐
│ DETECT  │───▶│ CONTAIN  │───▶│ PRESERVE │───▶│ REMEDIATE│───▶│ RESTORE  │───▶│ VERIFY   │
│         │    │         │    │          │    │          │    │          │    │         │
│ auto    │    │ isolate │    │ snapshot │    │ patch    │    │ revert   │    │ re-scan │
│ confirm │    │ block   │    │ evidence │    │ remove   │    │ rollback │    │ test    │
└─────────┘    └─────────┘    └─────────┘    └─────────┘    └─────────┘    └─────────┘
                                                                              │
                                                                              ▼
                                                                         ┌─────────┐
                                                                         │  CLOSED  │
                                                                         └─────────┘
```

### 1.2 Safety Levels

| Level | Name | Behavior | Use Case |
|-------|------|----------|----------|
| 1 | **Monitor** | Log actions only, never execute | Read-only, audit mode |
| 2 | **Suggest** | Log + create remediation suggestion for analyst review | Conservative SOC |
| 3 | **Semi-Auto** | Auto-execute containment (isolate/block), suggest remediate/restore | Balanced |
| 4 | **Full-Auto** | Execute entire playbook automatically | High-speed, mature SOC |

### 1.3 Scope

| Scope | Description |
|---|---|
| **In scope** | Incident subscription, playbook execution engine, 6-step pipeline, connector library (iptables, cloud API, endpoint quarantine, DNS), rollback engine, safety level enforcement, API + frontend |
| **Out of scope** | Playbook authoring UI (playbooks are code-defined in this phase), third-party SOAR integration, cross-tenant orchestration |

### 1.4 Dependencies

| Dependency | Purpose |
|---|---|
| **incident-manager** | Incident events (confirmed incidents trigger playbooks) |
| **network-monitor** | Network flow data for containment verification |
| **endpoint-agent** | Endpoint isolation/quarantine commands |
| **AWS SDK / Azure SDK / GCP SDK** | Cloud resource manipulation (stop instances, revoke rules, detach volumes) |
| **iptables / nftables** | Host-level firewall rule management |
| **Cloudflare API / DNS provider** | DNS sinkholing, domain takedown |
| **PostgreSQL** | Playbook state, action logs, rollback snapshots |
| **Redis** | Action queue, coordination locks |

---

## 2. Architecture

```
┌──────────────────────────────────────────────────────────────────────────────────────┐
│                              TRIGGER LAYER                                              │
│                                                                                        │
│  ┌──────────────────────────────────────────────────────────────────────────────┐     │
│  │  Incident Subscription (Redis pub/sub)                                          │     │
│  │                                                                                │     │
│  │  Subscribes to incident-manager Redis channel: incidents:confirmed              │     │
│  │  Triggers Self-Healing playbook when:                                           │     │
│  │    - Incident severity >= configured threshold (default: high)                  │     │
│  │    - Incident category matches enabled playbook triggers                        │     │
│  │    - Safety level allows auto-response                                          │     │
│  └──────────────────────────────────┬─────────────────────────────────────────────┘     │
└─────────────────────────────────────┼───────────────────────────────────────────────────┘
                                      │
                                      ▼
┌──────────────────────────────────────────────────────────────────────────────────────┐
│                              PLAYBOOK ENGINE                                            │
│                                                                                        │
│  ┌──────────────────────────────────────────────────────────────────────────────┐     │
│  │  Step Sequencer                                                                │     │
│  │                                                                                │     │
│  │  For each playbook execution:                                                   │     │
│  │    1. Create playbook_run record (PG)                                          │     │
│  │    2. Execute steps in sequence, one at a time                                 │     │
│  │    3. For each step:                                                            │     │
│  │       a. Check safety level → skip/approve/execute                              │     │
│  │       b. Snapshot pre-action state (for rollback)                               │     │
│  │       c. Execute action via connector                                           │     │
│  │       d. Verify action success                                                  │     │
│  │       e. Log result + undo action                                               │     │
│  │    4. On failure: rollback all completed steps                                  │     │
│  │    5. Update playbook_run.status = completed / failed / rolled_back             │     │
│  └──────────────────────────────────┬─────────────────────────────────────────────┘     │
│                                     │                                                   │
│                                     ▼                                                   │
│  ┌──────────────────────────────────────────────────────────────────────────────┐     │
│  │  ┌────────────────┐ ┌────────────────┐ ┌────────────────┐ ┌────────────────┐  │     │
│  │  │  DETECT         │ │  CONTAIN        │ │  PRESERVE      │ │  REMEDIATE     │  │     │
│  │  │                 │ │                 │ │                │ │                │  │     │
│  │  │ • Verify        │ │ • Isolate host  │ │ • Snapshot     │ │ • Patch vuln   │  │     │
│  │  │   incident      │ │ • Block IP at   │ │   memory       │ │ • Remove       │  │     │
│  │  │ • Enrich with   │ │   firewall      │ │ • Capture disk │ │   malware      │  │     │
│  │  │   context       │ │ • Revoke        │ │ • Save logs    │ │ • Rotate       │  │     │
│  │  │ • Determine     │ │   cloud SG      │ │ • Record       │ │   credentials  │  │     │
│  │  │   playbook      │ │ • DNS sinkhole  │ │   network      │ │ • Revoke       │  │     │
│  │  │                 │ │ • Disable       │ │ • Preserve     │ │   tokens       │  │     │
│  │  │                 │ │   user account  │ │   metadata     │ │ • Reset        │  │     │
│  │  │                 │ │ • Quarantine    │ │                │ │   device       │  │     │
│  │  │                 │ │   endpoint      │ │                │ │                │  │     │
│  │  └────────┬────────┘ └────────┬────────┘ └────────┬───────┘ └────────┬───────┘  │     │
│  │           │                   │                   │                  │           │     │
│  │           └───────────────────┴───────────────────┴──────────────────┘           │     │
│  │                                      │                                           │     │
│  │                                     ▼                                           │     │
│  │           ┌────────────────┐ ┌────────────────┐                                 │     │
│  │           │  RESTORE        │ │  VERIFY         │                                 │     │
│  │           │                 │ │                 │                                 │     │
│  │           │ • Remove        │ │ • Re-scan for   │                                 │     │
│  │           │   containment   │ │   IOC presence  │                                 │     │
│  │           │ • Re-enable     │ │ • Connectivity  │                                 │     │
│  │           │   user account  │ │   test          │                                 │     │
│  │           │ • Un-quarantine │ │ • Service health│                                 │     │
│  │           │ • Revert DNS    │ │ • Re-run        │                                 │     │
│  │           │ • Restore from  │ │   detection     │                                 │     │
│  │           │   snapshot      │ │ • Compliance    │                                 │     │
│  │           │                 │ │   check         │                                 │     │
│  │           └────────┬────────┘ └────────┬────────┘                                 │     │
│  │                    │                   │                                          │     │
│  │                    └───────────────────┘                                          │     │
│  │                                      │                                           │     │
│  │                                      ▼                                           │     │
│  │                    ┌──────────────────────────────┐                              │     │
│  │                    │  Playbook Run Complete        │                              │     │
│  │                    │  status: completed / failed   │                              │     │
│  │                    │  Publish to Redis channel     │                              │     │
│  └──────────────────────────────────────────────────────────────────────────────┘     │
└──────────────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌──────────────────────────────────────────────────────────────────────────────────────┐
│                              CONNECTOR LAYER                                            │
│                                                                                        │
│  ┌──────────────────────────────────────────────────────────────────────────────┐     │
│  │  ┌──────────────────┐ ┌──────────────────┐ ┌──────────────────┐              │     │
│  │  │  iptables        │ │  Cloud API        │ │  Endpoint Agent  │              │     │
│  │  │  Connector       │ │  Connector        │ │  Connector       │              │     │
│  │  │                  │ │                   │ │                  │              │     │
│  │  │  sudo iptables   │ │  AWS: revoke SG   │ │  quarantine.sh   │              │     │
│  │  │  -A INPUT -s IP  │ │  Azure: update NSG│ │  isolate_network │              │     │
│  │  │  -j DROP         │ │  GCP: delete fw   │ │  kill_process    │              │     │
│  │  │                  │ │       rule        │ │                  │              │     │
│  │  │  sudo iptables   │ │  Stop EC2/VM      │ │  collect_evidenc │              │     │
│  │  │  -A OUTPUT -d    │ │  Detach volume    │ │  snapshot_memory │              │     │
│  │  │  IP -j DROP      │ │  Disable IAM key  │ │                  │              │     │
│  │  └────────┬─────────┘ └────────┬─────────┘ └────────┬─────────┘              │     │
│  │           │                   │                   │                           │     │
│  │  ┌──────────────────┐ ┌──────────────────┐ ┌──────────────────┐              │     │
│  │  │  DNS Connector   │ │  Identity        │ │  SIEM Connector   │              │     │
│  │  │                  │ │  Connector       │ │                   │              │     │
│  │  │  DNS sinkhole    │ │  Disable user    │ │  Re-index logs    │              │     │
│  │  │  Domain takedown │ │  Revoke tokens   │ │  Query for IOCs   │              │     │
│  │  │  Update RPZ      │ │  Force MFA reset │ │  Update watchlist │              │     │
│  │  └──────────────────┘ └──────────────────┘ └──────────────────┘              │     │
│  └──────────────────────────────────────────────────────────────────────────────┘     │
│                                                                                        │
│  Every connector action:                                                                │
│    1. Logs command and parameters to action_log                                        │
│    2. Captures pre-action state (snapshot)                                             │
│    3. Returns success/failure + undo action                                           │
│    4. Undo actions are composable for rollback                                         │
└──────────────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌──────────────────────────────────────────────────────────────────────────────────────┐
│                              OUTPUT LAYER                                               │
│                                                                                        │
│  ┌──────────────────┐    ┌──────────────────────────────┐    ┌──────────────────┐     │
│  │  PostgreSQL       │    │  Redis                       │    │  Web UI          │     │
│  │                   │    │                              │    │                  │     │
│  │  playbook_runs   │    │  self-heal:actions          │───▶│  /self-heal/     │     │
│  │  action_logs      │    │  self-heal:status           │    │    dashboard     │     │
│  │  undo_actions     │    │  self-heal:approvals        │    │  /self-heal/     │     │
│  │  rollback_records │    │                              │    │    playbooks     │     │
│  └──────────────────┘    └──────────────────────────────┘    └──────────────────┘     │
└──────────────────────────────────────────────────────────────────────────────────────┘
```

## 3. Step-by-Step Playbook Execution

### 3.1 DETECT Step

```
Purpose: Verify incident details, enrich context, select playbook
───────────────────────────────────────────────────────────────

Actions:
  1. Confirm incident is still active (status = "open" or "investigating")
  2. Enrich with latest evidence (re-query SIEM, threat intel)
  3. Determine target entities (hosts, users, IPs, domains)
  4. Select playbook template based on incident.category and tactics

CLI/API Examples:
  GET /api/v1/incidents/{incident_id} → confirm status
  GET /api/v1/threat-intel/ioc/{value} → re-check
  GET /api/v1/siem/query?q=host:SRV-DB-01&time_range=last_5m → fresh evidence

Output:
  - playbook_id: "pb_host_compromise"
  - targets: ["SRV-DB-01"]
  - iocs: [{"type": "ip", "value": "198.51.100.22"}]
  - evidence: [...]
```

### 3.2 CONTAIN Step

```
Purpose: Stop the bleeding — prevent lateral movement and data exfiltration
────────────────────────────────────────────────────────────────────────

Actions:
  1. Isolate host via endpoint agent
  2. Block malicious IP at firewall (iptables / cloud SG)
  3. DNS sinkhole malicious domains
  4. Disable compromised user account (if user-targeted playbook)
  5. Revoke OAuth tokens (if token theft)
  6. Quarantine endpoint via EDR

CLI/API Examples:
  Endpoint isolation:
    curl -X POST https://endpoint-agent:8443/api/v1/hosts/SRV-DB-01/isolate \
      -H "Authorization: Bearer $TOKEN"

  Firewall block (iptables):
    sudo iptables -A OUTPUT -d 198.51.100.22 -j DROP
    sudo iptables -A INPUT -s 198.51.100.22 -j DROP

  Cloud security group revoke (AWS):
    aws ec2 revoke-security-group-ingress \
      --group-id sg-12345 \
      --protocol tcp \
      --port 3389 \
      --cidr 0.0.0.0/0

  DNS sinkhole (Cloudflare):
    curl -X POST https://api.cloudflare.com/client/v4/zones/{zone}/dns_records \
      -H "Authorization: Bearer $TOKEN" \
      -d '{"type":"A","name":"evil.example.com","content":"127.0.0.1","ttl":120}'

  User disable (Azure AD):
    az ad user update --id jdoe@corp.com --account-enabled false

Rollback snapshots:
  - iptables: original rule list (iptables-save)
  - SG rule: original ingress/egress rules
  - DNS: original DNS record or zone state
  - User: original account enabled status
```

### 3.3 PRESERVE Step

```
Purpose: Preserve forensic evidence before remediation alters the system
──────────────────────────────────────────────────────────────────────

Actions:
  1. Capture memory dump (LiME, AVML, or EDR API)
  2. Snapshot disk (cloud snapshot or dd)
  3. Collect relevant log segments
  4. Record network connection states (netstat, conntrack)
  5. Save process lists and file system metadata

CLI/API Examples:
  Disk snapshot (AWS):
    aws ec2 create-snapshot --volume-id vol-12345 \
      --description "Forensic snapshot - incident INC-2026-0423"

  Memory capture (LiME):
    sudo lime-helper -f /evidence/SRV-DB-01.mem -t raw

  Log archive:
    journalctl -u sshd --since "2026-05-22T10:00:00" \
      --until "2026-05-22T10:30:00" > /evidence/SRV-DB-01-sshd.log

  Network state:
    ss -tuanp > /evidence/SRV-DB-01-netstat.txt
    conntrack -L > /evidence/SRV-DB-01-conntrack.txt
```

### 3.4 REMEDIATE Step

```
Purpose: Remove the root cause — patch, remove malware, rotate secrets
────────────────────────────────────────────────────────────────────

Actions:
  1. Apply security patch / update affected software
  2. Remove known malware files and persistence mechanisms
  3. Rotate credentials (passwords, API keys, certificates)
  4. Revoke and re-issue tokens
  5. Reset device to known-good state (if necessary)
  6. Remove unauthorized user accounts or role assignments

CLI/API Examples:
  Patch package (APT):
    sudo apt-get update && sudo apt-get install -y --only-upgrade openssl

  Remove malware:
    sudo rm -f /tmp/.malware_binary
    sudo crontab -u root -l | grep -v "/tmp/.malware" | sudo crontab -u root -

  Rotate IAM key (AWS):
    aws iam create-access-key --user-name compromised-user
    aws iam update-access-key --access-key-id AKIA... --status Inactive
    aws iam delete-access-key --access-key-id AKIA...

  Remove unauthorized role (Azure):
    az role assignment delete --assignee compromised-sp \
      --role "Global Administrator"

Rollback snapshots:
  - Patch: dpkg --list for apt history, yum history undo
  - File removal: backup of removed files before delete
  - Key rotation: old key retained (inactive) for TTL
```

### 3.5 RESTORE Step

```
Purpose: Safely restore normal operations without re-exposing the vulnerability
─────────────────────────────────────────────────────────────────────────────

Actions:
  1. Remove containment measures (but leave monitoring in place)
  2. Re-enable user account (if disabled)
  3. Remove DNS sinkhole, restore original DNS records
  4. Revert firewall rules (only those added during CONTAIN)
  5. Un-quarantine endpoint
  6. If snapshot was used for clean restore: deploy from clean image

CLI/API Examples:
  Remove iptables rules:
    sudo iptables -D OUTPUT -d 198.51.100.22 -j DROP
    sudo iptables -D INPUT -s 198.51.100.22 -j DROP

  Restore user (Azure AD):
    az ad user update --id jdoe@corp.com --account-enabled true

  Restore DNS record:
    curl -X DELETE https://api.cloudflare.com/.../dns_records/{record_id}

  Un-isolate endpoint:
    curl -X POST https://endpoint-agent:8443/api/v1/hosts/SRV-DB-01/un-isolate

  Restore security group (AWS):
    aws ec2 authorize-security-group-ingress \
      --group-id sg-12345 \
      --protocol tcp \
      --port 3389 \
      --cidr 10.0.0.0/8

Rollback snapshots (for this step):
  - A restore action is itself reversible (re-apply containment)
```

### 3.6 VERIFY Step

```
Purpose: Confirm remediation success and service health
─────────────────────────────────────────────────────

Actions:
  1. Re-scan affected host for IOC presence
  2. Verify connectivity is restored for legitimate traffic
  3. Check service health endpoints
  4. Re-run detection rules to confirm no remaining signal
  5. Verify compliance posture (CIS benchmarks, cloud posture)
  6. Generate post-incident report

CLI/API Examples:
  IOC scan (via endpoint agent):
    curl -X POST https://endpoint-agent:8443/api/v1/hosts/SRV-DB-01/scan \
      -d '{"iocs": [{"type": "file_hash", "value": "a1b2c3..."}]}'

  Connectivity test:
    nc -zv SRV-DB-01 443
    ping -c 3 SRV-DB-01

  Service health:
    curl -f http://SRV-DB-01:5432/health

  Re-run detection (via siem):
    POST /api/v1/siem/query
    {"query": "host:SRV-DB-01 AND command_line:-EncodedCommand",
     "time_range": "last_15m"}

Output:
  - verification_status: "passed" | "failed" | "partial"
  - scan_results: {iocs_remaining: 0, vulnerabilities: 2}
  - health_status: {web: "ok", db: "ok", auth: "ok"}
  - report_url: "/api/v1/reports/post-incident-INC-2026-0423"
```

## 4. API Contracts

### 4.1 GET /api/self-heal/playbooks

Returns available playbook definitions.

**Response (200):**

```json
{
  "total": 8,
  "playbooks": [
    {
      "id": "pb_host_compromise",
      "name": "Host Compromise Response",
      "description": "Full response for confirmed host compromise: isolate, snapshot, remediate, restore, verify",
      "categories": ["execution", "persistence", "privilege_escalation"],
      "steps": ["detect", "contain", "preserve", "remediate", "restore", "verify"],
      "required_approval": false,
      "estimated_duration_sec": 600,
      "enabled": true
    }
  ]
}
```

### 4.2 POST /api/self-heal/playbooks/{id}/execute

Manually triggers a playbook for testing or override.

**Request:**

```json
{
  "incident_id": "INC-2026-0423",
  "targets": {
    "hosts": ["SRV-DB-01"],
    "ips": ["198.51.100.22"],
    "domains": ["evil.example.com"],
    "users": ["jdoe"]
  },
  "safety_level_override": 4,
  "skip_steps": ["preserve"]
}
```

**Response (202):**

```json
{
  "run_id": "pb_run_01J2XYZ...",
  "playbook_id": "pb_host_compromise",
  "incident_id": "INC-2026-0423",
  "status": "executing",
  "current_step": "contain",
  "safety_level": 4,
  "created_at": "2026-05-22T10:30:00Z"
}
```

### 4.3 GET /api/self-heal/runs/{run_id}

Returns full execution details.

**Response (200):**

```json
{
  "run_id": "pb_run_01J2XYZ...",
  "playbook_id": "pb_host_compromise",
  "incident_id": "INC-2026-0423",
  "status": "completed",
  "safety_level": 4,
  "steps": [
    {
      "name": "detect",
      "status": "completed",
      "duration_ms": 1250,
      "actions": [
        {"action": "verify_incident", "result": "confirmed_active", "duration_ms": 200},
        {"action": "enrich_context", "result": "3_iocs_confirmed", "duration_ms": 800}
      ],
      "rollback_available": false
    },
    {
      "name": "contain",
      "status": "completed",
      "duration_ms": 34500,
      "actions": [
        {
          "action": "isolate_host",
          "target": "SRV-DB-01",
          "status": "success",
          "snapshot": {"original_state": "connected"},
          "undo_action": {"command": "un_isolate_host", "params": {"host": "SRV-DB-01"}},
          "duration_ms": 12000
        },
        {
          "action": "block_ip_firewall",
          "target": "198.51.100.22",
          "status": "success",
          "snapshot": {"original_rules": "iptables-save output"},
          "undo_action": {"command": "remove_iptables_rule", "params": {"ip": "198.51.100.22", "chain": "OUTPUT"}},
          "duration_ms": 500
        },
        {
          "action": "dns_sinkhole",
          "target": "evil.example.com",
          "status": "success",
          "snapshot": {"original_dns": "A record to 198.51.100.22"},
          "undo_action": {"command": "restore_dns_record", "params": {"domain": "evil.example.com", "record_id": "dns_001"}},
          "duration_ms": 3000
        }
      ],
      "rollback_available": true
    },
    {
      "name": "preserve",
      "status": "completed",
      "duration_ms": 120000,
      "actions": [
        {"action": "disk_snapshot", "target": "vol-12345", "status": "success", "snapshot_id": "snap-67890"}
      ],
      "rollback_available": false
    },
    {
      "name": "remediate",
      "status": "completed",
      "duration_ms": 45000,
      "actions": [
        {"action": "remove_malware", "target": "/tmp/.malware", "status": "success"},
        {"action": "patch_openssl", "target": "openssl 1.1.1 → 3.0.2", "status": "success"}
      ],
      "rollback_available": true
    },
    {
      "name": "restore",
      "status": "completed",
      "duration_ms": 15000,
      "actions": [
        {"action": "un_isolate_host", "target": "SRV-DB-01", "status": "success"},
        {"action": "restore_dns", "target": "evil.example.com", "status": "success"}
      ],
      "rollback_available": true
    },
    {
      "name": "verify",
      "status": "completed",
      "duration_ms": 30000,
      "actions": [
        {"action": "ioc_scan", "result": "0_iocs_found", "status": "passed"},
        {"action": "health_check", "result": "all_services_online", "status": "passed"}
      ],
      "rollback_available": false
    }
  ],
  "total_duration_ms": 245750,
  "rolled_back": false,
  "created_at": "2026-05-22T10:30:00Z",
  "completed_at": "2026-05-22T10:34:05Z"
}
```

### 4.4 POST /api/self-heal/runs/{run_id}/rollback

Rolls back all reversible actions in reverse order.

**Request:**

```json
{
  "steps": ["contain", "remediate", "restore"],
  "reason": "Verification failed — IOC still present"
}
```

**Response (200):**

```json
{
  "run_id": "pb_run_01J2XYZ...",
  "status": "rolled_back",
  "rollback_actions": [
    {"step": "restore", "action": "re_isolate_host", "status": "success"},
    {"step": "remediate", "action": "restore_openssl_version", "status": "success"},
    {"step": "contain", "action": "unblock_ip_firewall", "status": "success"},
    {"step": "contain", "action": "un_isolate_host", "status": "success"}
  ],
  "rolled_back_at": "2026-05-22T10:35:00Z"
}
```

### 4.5 GET /api/self-heal/summary

**Response (200):**

```json
{
  "total_runs_24h": 12,
  "by_status": {"completed": 8, "failed": 2, "rolled_back": 1, "running": 1},
  "by_safety_level": {"level_1": 0, "level_2": 2, "level_3": 6, "level_4": 4},
  "avg_duration_sec": 245,
  "remediation_rate": 0.83,
  "rollback_rate": 0.08,
  "actions_taken_24h": 89,
  "incidents_auto_responded": 8
}
```

---

## 5. Database Schema

### 5.1 playbook_runs

```sql
CREATE TABLE playbook_runs (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    run_id            VARCHAR(128)    UNIQUE NOT NULL,
    tenant_id         VARCHAR(64)     NOT NULL,

    -- Playbook
    playbook_id       VARCHAR(128)    NOT NULL,
    incident_id       VARCHAR(64)     NOT NULL,

    -- State
    status            VARCHAR(24)     NOT NULL DEFAULT 'pending',
        -- ENUM: 'pending', 'executing', 'completed', 'failed', 'rolled_back', 'cancelled'
    current_step      VARCHAR(24),
    safety_level      INTEGER         NOT NULL DEFAULT 1,

    -- Targets
    targets           JSONB           NOT NULL DEFAULT '{}',

    -- Results
    total_duration_ms INTEGER,
    steps             JSONB           NOT NULL DEFAULT '[]',
    error_message     TEXT,

    -- Rollback
    rolled_back       BOOLEAN         NOT NULL DEFAULT false,
    rollback_reason   TEXT,

    -- Timing
    created_at        TIMESTAMPTZ     NOT NULL DEFAULT NOW(),
    started_at        TIMESTAMPTZ,
    completed_at      TIMESTAMPTZ,
    updated_at        TIMESTAMPTZ     NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_pb_runs_tenant ON playbook_runs (tenant_id, created_at DESC);
CREATE INDEX idx_pb_runs_incident ON playbook_runs (incident_id);
CREATE INDEX idx_pb_runs_status ON playbook_runs (status);
```

### 5.2 action_logs

```sql
CREATE TABLE action_logs (
    id                BIGSERIAL       PRIMARY KEY,
    run_id            UUID            NOT NULL REFERENCES playbook_runs(id)
                                        ON DELETE CASCADE,
    step_name         VARCHAR(24)     NOT NULL,

    -- Action
    action            VARCHAR(64)     NOT NULL,
    target            TEXT,
    command           TEXT            NOT NULL,

    -- State
    status            VARCHAR(16)     NOT NULL,
        -- ENUM: 'pending', 'executing', 'success', 'failed', 'skipped'
    result            TEXT,
    error_message     TEXT,

    -- Snapshots
    snapshot_before   JSONB,
    snapshot_after    JSONB,
    undo_action       JSONB,

    -- Timing
    duration_ms       INTEGER,
    created_at        TIMESTAMPTZ     NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_action_logs_run ON action_logs (run_id, step_name);
CREATE INDEX idx_action_logs_action ON action_logs (action, status);
```

### 5.3 playbook_definitions

```sql
CREATE TABLE playbook_definitions (
    id                BIGSERIAL       PRIMARY KEY,
    playbook_id       VARCHAR(128)    UNIQUE NOT NULL,
    name              VARCHAR(256)    NOT NULL,
    description       TEXT            NOT NULL,
    categories        TEXT[]          NOT NULL,
    steps             VARCHAR(24)[]   NOT NULL,
    required_approval BOOLEAN         NOT NULL DEFAULT false,
    enabled           BOOLEAN         NOT NULL DEFAULT true,
    config            JSONB           NOT NULL DEFAULT '{}',
    created_at        TIMESTAMPTZ     NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ     NOT NULL DEFAULT NOW()
);
```

---

## 6. Frontend Design

### 6.1 Self-Healing Dashboard (/self-heal)

```
┌────────────────────────────────────────────────────────────────────────────────┐
│  threatPulse  │  Incidents  │  Self-Heal  │  Playbooks        [user]           │
├────────────────────────────────────────────────────────────────────────────────┤
│                                                                                │
│  ┌─────────────────────────────────────────────────────────────────────────┐   │
│  │  Self-Healing Infrastructure — Run Dashboard                             │   │
│  │                                                                           │   │
│  │  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────────┐   │   │
│  │  │  12      │ │  8       │ │  83%     │ │  8%      │ │  245s        │   │   │
│  │  │ Runs 24h │ │ Completed│ │ Rem Rate │ │ Rollbk   │ │ Avg Duration │   │   │
│  │  │          │ │          │ │          │ │ Rate     │ │              │   │   │
│  │  └──────────┘ └──────────┘ └──────────┘ └──────────┘ └──────────────┘   │   │
│  │                                                                           │   │
│  │  ┌──────────────────────────────────────────────────────────────────┐   │   │
│  │  │  Safety Level: [●●●● Full Auto]  │  [Trigger Playbook]           │   │   │
│  │  └──────────────────────────────────────────────────────────────────┘   │   │
│  │                                                                           │   │
│  │  ┌──────────────────────────────────────────────────────────────────┐   │   │
│  │  │  Run ID        │ Incident  │ Playbook    │ Status     │ Steps   │   │   │
│  │  │────────────────┼──────────┼────────────┼───────────┼───────── │   │   │
│  │  │ pb_run_01J...  │ INC-0423 │ Host Comp  │ ✅ Done    │ ▓▓▓▓▓▓  │   │   │
│  │  │ pb_run_01J...  │ INC-0422 │ User Comp  │ 🔄 Exec    │ ▓▓░░░░  │   │   │
│  │  │ pb_run_01J...  │ INC-0421 │ Network    │ ❌ Failed  │ ▓▓▓░░░  │   │   │
│  │  │ pb_run_01J...  │ INC-0420 │ Host Comp  │ ↩ Rollback │ ▓▓▓▓░░  │   │   │
│  │  └──────────────────────────────────────────────────────────────────┘   │   │
│  │                                                                           │   │
│  │  [< Prev]  Page 1 of 3  [Next >]                                         │   │
│  │                                                                           │   │
│  │  ┌──────────────────────────────────────────────────────────────────┐   │   │
│  │  │  Run Detail: pb_run_01J... — Host Compromise Response             │   │   │
│  │  │                                                                     │   │   │
│  │  │  Incident: INC-2026-0423 | Safety Level: 4 (Full Auto)             │   │   │
│  │  │  Status: ✅ Completed | Duration: 245s                              │   │   │
│  │  │                                                                     │   │   │
│  │  │  ┌──────────────────────────────────────────────────────────────┐ │   │   │
│  │  │  │  DETECT    ■■■■■■■■■■ 100%  ✅ verify_incident               │ │   │   │
│  │  │  │  CONTAIN   ■■■■■■■■■■ 100%  ✅ isolate, block, sinkhole     │ │   │   │
│  │  │  │  PRESERVE  ■■■■■■■■■■ 100%  ✅ disk_snapshot done           │ │   │   │
│  │  │  │  REMEDIATE ■■■■■■■■■■ 100%  ✅ malware removed, patched     │ │   │   │
│  │  │  │  RESTORE   ■■■■■■■■■■ 100%  ✅ containment reverted          │ │   │   │
│  │  │  │  VERIFY    ■■■■■■■■■■ 100%  ✅ ioc_scan passed, healthy     │ │   │   │
│  │  │  └──────────────────────────────────────────────────────────────┘ │   │   │
│  │  │                                                                     │   │   │
│  │  │  [Rollback Run]  [View Logs]  [View Incident]                      │   │   │
│  │  └──────────────────────────────────────────────────────────────────┘   │   │
│  └─────────────────────────────────────────────────────────────────────────┘   │
└────────────────────────────────────────────────────────────────────────────────┘
```

**Behavior:**
- Stats cards show 24h aggregates
- Safety level selector changes global default (with confirmation for increase)
- "Trigger Playbook" opens modal to manually run a playbook
- Run list shows status with icons: ✅ Completed, 🔄 Executing, ❌ Failed, ↩ Rolled Back
- Steps column shows progress bar (▓▓▓▓▓▓ = all 6 complete)
- Clicking run opens detail panel with step-by-step progress bars
- Each step shows action count and status
- "Rollback Run" button triggers `POST /api/self-heal/runs/{run_id}/rollback` with confirmation

---

## 7. File Manifest

```
backend/self-heal-service/
├── cmd/
│   └── server/
│       └── main.go
├── internal/
│   ├── config/
│   │   └── config.go
│   ├── trigger/
│   │   └── incident_subscriber.go              # Redis pub/sub for incident:confirmed
│   ├── playbook/
│   │   ├── engine.go                           # Playbook execution orchestrator
│   │   ├── sequencer.go                        # Step sequencer + state machine
│   │   ├── safety.go                           # Safety level enforcement
│   │   ├── definitions/
│   │   │   ├── host_compromise.go              # pb_host_compromise definition
│   │   │   ├── user_compromise.go              # pb_user_compromise definition
│   │   │   ├── network_threat.go               # pb_network_threat definition
│   │   │   ├── ransomware.go                   # pb_ransomware definition
│   │   │   ├── data_exfiltration.go            # pb_data_exfiltration definition
│   │   │   └── credential_theft.go             # pb_credential_theft definition
│   │   └── tests/
│   │       └── playbook_test.go
│   ├── steps/
│   │   ├── detect.go                           # DETECT step logic
│   │   ├── contain.go                          # CONTAIN step logic
│   │   ├── preserve.go                         # PRESERVE step logic
│   │   ├── remediate.go                        # REMEDIATE step logic
│   │   ├── restore.go                          # RESTORE step logic
│   │   └── verify.go                           # VERIFY step logic
│   ├── connectors/
│   │   ├── connector.go                        # Base connector interface
│   │   ├── iptables.go                         # iptables/nftables connector
│   │   ├── cloud_aws.go                        # AWS SDK connector
│   │   ├── cloud_azure.go                      # Azure SDK connector
│   │   ├── cloud_gcp.go                        # GCP SDK connector
│   │   ├── endpoint_agent.go                   # Endpoint agent API connector
│   │   ├── dns.go                              # DNS provider connector
│   │   ├── identity.go                         # Identity provider connector
│   │   └── siem.go                             # SIEM query connector
│   ├── rollback/
│   │   ├── manager.go                          # Rollback orchestration
│   │   ├── snapshot.go                         # Snapshot capture/storage
│   │   └── manager_test.go
│   ├── api/
│   │   ├── handler.go
│   │   ├── playbooks.go                        # GET playbooks
│   │   ├── runs.go                             # GET runs, POST execute, POST rollback
│   │   └── summary.go                          # GET summary
│   ├── db/
│   │   ├── postgres.go
│   │   ├── playbook_runs.go
│   │   ├── action_logs.go
│   │   ├── playbook_definitions.go
│   │   └── migrations/
│   │       └── 001_initial.sql
│   └── cache/
│       └── redis.go                            # Action queue, coordination locks
├── Dockerfile
└── deploy/
    └── kustomization.yaml

frontend/
├── src/
│   ├── pages/
│   │   └── SelfHealDashboard.vue              # Self-healing dashboard
│   ├── components/
│   │   ├── RunTable.vue                        # Run listing table
│   │   ├── RunDetailPanel.vue                  # Run detail with step progress
│   │   ├── StepProgressBar.vue                 # Per-step progress visualization
│   │   ├── SafetyLevelSelector.vue             # Safety level configuration
│   │   ├── TriggerPlaybookModal.vue            # Manual playbook trigger
│   │   └── RollbackConfirmDialog.vue           # Rollback confirmation
│   ├── api/
│   │   └── self_heal.ts                        # API client
│   └── stores/
│       └── self_heal.ts                        # Pinia store
```

---

## 8. Implementation Phases

### Phase 1 — Safety Level + Playbook Engine (Week 1)
- Safety level configuration + enforcement
- Playbook definition format and registry
- Step sequencer state machine
- `playbook_runs` + `action_logs` tables
- **Deliverable:** Playbook engine processes runs, logs actions at safety level 1 (monitor only)

### Phase 2 — Connectors (Week 2–3)
- iptables connector (block/revert)
- Cloud API connector (AWS SG revoke, Azure NSG, GCP firewall)
- Endpoint agent connector (isolate/un-isolate)
- DNS connector (sinkhole/restore)
- Identity connector (disable/enable user)
- Snapshot capture for rollback
- **Deliverable:** All connectors functional at safety level 2 (suggest)

### Phase 3 — Playbook Steps (Week 3–4)
- DETECT: incident verification + enrichment
- CONTAIN: isolation orchestration
- PRESERVE: evidence collection
- REMEDIATE: patch/malware removal/cred rotation
- RESTORE: containment revert
- VERIFY: IOC re-scan + health check
- 6 playbook definitions (host compromise, user compromise, network threat, ransomware, data exfiltration, credential theft)
- **Deliverable:** Full 6-step playbook operational at safety level 3 (semi-auto)

### Phase 4 — Rollback + Frontend (Week 4–5)
- Rollback manager (reverse-order undo action execution)
- Undo action composition for all connectors
- Frontend dashboard with run table, detail panel, step progress
- Manual playbook trigger modal
- Rollback confirmation dialog
- **Deliverable:** Full self-healing system at all 4 safety levels

---

## 9. Testing Strategy

| Layer | Type | Scope |
|---|---|---|
| **Unit** | Go test | Playbook engine state machine, safety level logic, step sequencing |
| **Connector** | Integration with test containers | iptables in Docker, mock cloud API (localstack/azurite), mock endpoint agent |
| **Integration** | Go test with test DB | Full playbook execution end-to-end with mocked connectors |
| **Rollback** | Go test | Snapshot capture → action → rollback → verify pre-action state restored |
| **E2E** | Playwright | Frontend dashboard, run detail, trigger playbook modal, rollback workflow |
| **Chaos** | Fault injection | Connector timeout, API failure, partial failure mid-playbook — verify rollback correctness |
| **Security** | Review | Command injection prevention in connector arguments, least-privilege IAM, audit logging |
