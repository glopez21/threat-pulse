# ThreatPulse Platform Features

Comprehensive reference for every active feature in the ThreatPulse security platform.

---

## Table of Contents

1. [SIEM](#1-siem)
2. [UEBA](#2-ueba-user-entity-behavior-analytics)
3. [Correlation Engine](#3-correlation-engine)
4. [Alerting & Notification](#4-alerting--notification)
5. [Augur SOAR Integration](#5-augur-soar-integration)
6. [Vulnerability Scanner](#6-vulnerability-scanner)
7. [Network Monitor](#7-network-monitor)
8. [Security Orchestrator & Automation](#8-security-orchestrator--automation)
9. [Threat Intelligence](#9-threat-intelligence)
10. [Forensics](#10-forensics)
11. [Dashboard & System Status](#11-dashboard--system-status)
12. [Authentication & RBAC](#12-authentication--rbac)
13. [Frontend](#13-frontend)
14. [Attack Simulator](#14-attack-simulator)

---

## 1. SIEM

**Service:** `siem-app` (port 8000)
**Database:** TimescaleDB (time-series optimized)
**API prefix:** `/api/siem/*` → `/api/v1/*`

### Capabilities

- **Log Ingestion** — Accepts structured JSON logs from any source (agents, firewalls, applications). Each log entry includes timestamp, source, level, message, category, and optional IP/user fields.
- **Full-Text Search** — Query logs by level, source, category, IP address, user, or time range. Pagination supported.
- **Detection Rules** — Configurable rules that match log patterns and generate alerts. Rules support severity levels and MITRE ATT&CK mapping.
- **Alert Generation** — When a detection rule matches, an alert is created with severity, source, and context. Alerts can be acknowledged or resolved.
- **Dashboard API** — Aggregated statistics: total logs, logs by level, logs by source, recent alerts, detection rule counts.
- **Real-Time Streaming** — Logs are published to Redis Pub/Sub (`siem:events`) for downstream consumers (correlation, enrichment, alerting).

### Key Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/siem/logs` | List/search logs (query: level, source, category, ip_address, user, start_time, end_time, limit) |
| POST | `/api/siem/logs` | Ingest a new log entry |
| GET | `/api/siem/alerts` | List detection alerts |
| PATCH | `/api/siem/alerts/{id}/acknowledge` | Acknowledge an alert |
| PATCH | `/api/siem/alerts/{id}/resolve` | Resolve an alert |
| GET | `/api/siem/rules` | List detection rules |
| GET | `/api/siem/dashboard` | Dashboard statistics |

---

## 2. UEBA (User/Entity Behavior Analytics)

**Service:** `ueba-service` (port 8000)
**Database:** PostgreSQL (`threatpulse`)
**API prefix:** `/api/ueba/*` → `/api/v1/*`

### Capabilities

- **Behavioral Baselining** — Continuously trains per-user behavioral profiles across 4 axes: Authentication, Network, Data Access, and Process activity. Uses incremental learning (no full retrain needed).
- **Anomaly Detection** — Scores incoming auth/network events against learned baselines. Produces per-axis scores (0.0–1.0) and a weighted composite score.
- **Automated Alerting** — Generates alerts when composite score exceeds configurable thresholds. Alerts include descriptive titles (e.g. "Auth Anomaly - Login Failures"), contributing signal breakdown, and source IP.
- **Signal Profiles** — Each alert includes a `SIGNAL_PROFILES` breakdown showing which behavioral features contributed most to the anomaly (e.g. "Login Failures = 0.83, Off-Hours Activity = 0.41").
- **Cooldown & Throttling** — Alerts are throttled per-axis with configurable minimum intervals (`ALERT_MIN_INTERVAL_SECONDS=600`). Prevents alert storms while ensuring critical anomalies still fire.
- **User Risk Scoring** — Per-user risk scores computed from historical alert frequency and severity. Users with repeated anomalies accumulate higher risk scores.
- **Escalation** — High/critical alerts are automatically escalated to the alerting service for SOAR delivery.

### Detection Axes

| Axis | What It Detects |
|------|----------------|
| **Authentication** | Brute force, credential stuffing, off-hours logins, impossible travel, failed login spikes |
| **Network** | Beaconing, unusual destinations, port scanning, data exfiltration patterns, protocol anomalies |
| **Data Access** | Unusual file access volumes, sensitive data access, bulk downloads |
| **Process** | Unusual process execution, privilege escalation patterns, living-off-the-land techniques |

### Key Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/ueba/users` | List all users with risk scores |
| GET | `/api/ueba/users/{id}` | User detail with behavioral profile |
| GET | `/api/ueba/users/{id}/score` | Per-axis risk scores for a user |
| GET | `/api/ueba/alerts` | List UEBA alerts |
| GET | `/api/ueba/alerts/stats` | Alert statistics by axis/severity |
| GET | `/api/ueba/stats` | Overall UEBA statistics |
| POST | `/api/ueba/events/auth` | Ingest an authentication event |
| POST | `/api/ueba/events/network` | Ingest a network event |

### Worker Configuration

| Setting | Default | Description |
|---------|---------|-------------|
| `ALERT_MIN_INTERVAL_SECONDS` | 600 | Minimum seconds between alerts per axis |
| `TRAINING_WINDOW_HOURS` | 168 | Hours of data used for behavioral baseline (7 days) |
| `COMPOSITE_WEIGHTS` | `{auth:0.35, network:0.30, data:0.20, process:0.15}` | Weight per axis in composite score |

---

## 3. Correlation Engine

**Service:** `correlation-service` (port 8000)
**Database:** PostgreSQL (`threatpulse`)
**API prefix:** `/api/v1/alerts`, `/api/correlation/*`

### Capabilities

- **Rule-Based Correlation** — Matches sequences of SIEM events against predefined detection rules. Rules define event patterns, time windows, thresholds, and severity.
- **Multi-Step Attack Detection** — Correlates related events across time to detect attack chains (reconnaissance → exploitation → lateral movement → exfiltration).
- **C2 Infrastructure Detection** — Identifies command-and-control beaconing patterns, DGA (Domain Generation Algorithm) domains, and known C2 framework signatures.
- **Alert Quality** — Each correlation alert includes: title (humanized rule name), source ("correlation"), source_ip (from matched events), severity, risk_score, confidence, attack_phase, kill_chain_stage, and full matched_events list.
- **Event Enrichment** — Consumes events from Redis Pub/Sub, enriches with GeoIP, DNS, and threat intel data before correlation.
- **Alert Lifecycle** — Alerts can be open → acknowledged → resolved. Status changes are tracked with timestamps.

### Alert Structure

```json
{
  "id": 1234,
  "title": "Lateral Movement Detected",
  "rule_name": "lateral_movement",
  "severity": "high",
  "source": "correlation",
  "source_ip": "192.168.1.100",
  "risk_score": 85,
  "confidence": 78,
  "attack_phase": "lateral-movement",
  "kill_chain_stage": "行動",
  "matched_events": [...],
  "status": "open",
  "created_at": "2026-09-02T12:00:00Z"
}
```

### Key Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/v1/alerts` | List correlation alerts |
| GET | `/api/v1/alerts/{id}` | Get alert detail with matched events |
| PATCH | `/api/v1/alerts/{id}/acknowledge` | Acknowledge alert |
| PATCH | `/api/v1/alerts/{id}/resolve` | Resolve/dismiss alert |
| GET | `/api/v1/statistics` | Alert statistics by severity/rule |
| GET | `/api/v1/events` | Raw events consumed by correlation |

---

## 4. Alerting & Notification

**Service:** `alerting-service` (port 8000)
**Database:** PostgreSQL (`threatpulse`)
**API prefix:** `/api/alerting/*`, `/api/v1/channels`, `/api/v1/notifications`

### Capabilities

- **Multi-Channel Delivery** — Routes alerts to configured channels: Slack, Email, PagerDuty, Discord, Telegram, Webhooks (custom).
- **Severity-Based Routing** — Different severity levels route to different channel sets. Configurable per-deployment via `ROUTING_*_CHANNELS` environment variables.
- **Token-Bucket Rate Limiting** — Each channel has a configurable rate limit. Uses a token-bucket algorithm (burst capacity + refill rate) to handle burst sends without losing alerts.
- **Alert Deduplication** — Suppresses duplicate alerts within configurable time windows:
  - Automation alerts: deduplicated per-IP within 300 seconds
  - Incident alerts: deduplicated per-incident within 3600 seconds
- **Webhook Delivery** — Sends JSON payloads to configured webhook URLs with custom headers. Supports Augur SOAR inbound webhooks.
- **Delivery Statistics** — Tracks sent/failed/rate-limited counts per channel with success rates.
- **Subscription Management** — Users can subscribe/unsubscribe from alert categories.

### Rate Limiting

The token-bucket rate limiter per channel:
- **Burst capacity**: `max(10, rate_limit // 6)` — allows bursts of up to 10+ rapid sends
- **Refill rate**: `rate_limit / 60` tokens per second
- When the bucket is exhausted, alerts are rate-limited (not dropped — they queue)

### Environment Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `ROUTING_CRITICAL_CHANNELS` | `["pagerduty","slack","email","augur"]` | Channels for critical alerts |
| `ROUTING_MEDIUM_CHANNELS` | `["slack","augur"]` | Channels for medium alerts |
| `ROUTING_LOW_CHANNELS` | `["email","augur"]` | Channels for low alerts |
| `ROUTING_INFO_CHANNELS` | `["augur"]` | Channels for info alerts |
| `ALERT_MIN_INTERVAL_SECONDS` | 600 | Minimum seconds between alerts per axis |

### Key Endpoints

| Method | Path | Description |
|--------|------|-------------|
| POST | `/api/v1/alerts` | Create and route an alert |
| GET | `/api/v1/alerts` | List alerts |
| GET | `/api/v1/alerts/{id}` | Get alert detail |
| GET | `/api/v1/alerts/{id}/notifications` | Delivery logs for an alert |
| GET | `/api/v1/channels` | List notification channels |
| POST | `/api/v1/channels` | Create a channel |
| PATCH | `/api/v1/channels/{id}` | Update channel config |
| GET | `/api/v1/notifications/stats` | Delivery statistics |

---

## 5. Augur SOAR Integration

**External service:** Augur SOAR platform
**Inbound webhook:** `POST /api/v1/event-webhooks/inbound/{token}`

### Capabilities

- **Event Forwarding** — Alerting service forwards every alert to Augur as an inbound webhook event. Augur receives title, severity, source, source_ip, and full alert metadata.
- **Workflow Triggering** — Augur can trigger n8n workflows (e.g., `augur-block-ip`) based on incoming events. The orchestrator service dispatches to n8n which executes the actual block/isolate action.
- **Bidirectional Flow** — Alerts flow from ThreatPulse → Augur for SOAR processing. Augur actions (block IP, isolate) flow back via n8n → orchestrator → iptables/Docker API.

### Configuration

- **Webhook URL**: `http://augur-api:8000/api/v1/event-webhooks/inbound/{token}`
- **Tenant Header**: `X-Tenant-ID: {tenant_id}` (required for event storage)
- **Token**: Registered in Augur's database, mapped to a specific tenant
- **Timestamp Format**: Must be naive (no timezone info) — Augur's DB is `TIMESTAMP WITHOUT TIME ZONE`

### Event Payload (sent to Augur)

```json
{
  "title": "Network Anomaly - Beaconing Score",
  "severity": "medium",
  "source": "ueba",
  "source_ip": "192.168.1.100",
  "agent_id": "threatpulse-alerting",
  "description": "Auth Anomaly - Login Failures; signal: Login Failures = 0.83",
  "metadata": { "axis": "auth", "composite_score": 0.72 }
}
```

---

## 6. Vulnerability Scanner

**Service:** `vuln-scanner` (port 8000)
**Database:** PostgreSQL (`threatpulse`)
**API prefix:** `/api/vuln/*` → `/api/v1/*`

### Capabilities

- **Port Scanning** — TCP port scanning against registered targets. Identifies open ports and running services.
- **CVE Detection** — Matches discovered services against a vulnerability signature database. Associates CVE IDs and CVSS scores with findings.
- **CVSS Scoring** — Each vulnerability includes a CVSS score (0.0–10.0) for severity classification.
- **Scan Scheduling** — Create recurring scan schedules (cron or interval-based) for continuous assessment.
- **False Positive Management** — Mark vulnerabilities as false positives (sets status to "resolved", flags `false_positive=True`).
- **Status Tracking** — Vulnerabilities track status: open → fixed / ignored / false-positive.
- **Target Management** — Register scan targets (IP/hostname), then trigger scans on-demand or via schedule.

### Vulnerability Severity

| CVSS Range | Severity |
|------------|----------|
| 9.0–10.0 | Critical |
| 7.0–8.9 | High |
| 4.0–6.9 | Medium |
| 0.0–3.9 | Low |

### Key Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/vuln/vulnerabilities` | List vulnerabilities (filter: severity, status, target_id) |
| GET | `/api/vuln/vulnerabilities/stats` | Vulnerability statistics |
| GET | `/api/vuln/vulnerabilities/{id}` | Get vulnerability detail |
| PATCH | `/api/vuln/vulnerabilities/{id}/status` | Update vulnerability status |
| POST | `/api/vuln/vulnerabilities/{id}/false-positive` | Mark as false positive |
| POST | `/api/vuln/scans/targets` | Register a scan target |
| GET | `/api/vuln/scans/targets` | List scan targets |
| POST | `/api/vuln/scans/targets/{id}/scan` | Trigger a scan on a target |
| GET | `/api/vuln/scans` | List scan history |
| POST | `/api/vuln/scans` | Create a scan record |
| GET | `/api/vuln/scans/{id}/report` | Get scan report |

---

## 7. Network Monitor

**Service:** `network-monitor` (port 8010)
**Database:** PostgreSQL (`threatpulse`)
**API prefix:** `/api/network/*`

### Capabilities

- **Flow Collection** — Captures network flows (five-tuple: src/dst IP, src/dst port, protocol) with byte/packet counts and duration.
- **Traffic Analysis** — Aggregate traffic statistics by IP, port, protocol, and time window.
- **Anomaly Detection** — Identifies unusual traffic patterns: unusual destinations, high connection rates, port scanning behavior.
- **Port Scanning** — Active TCP port scanning against targets (used by vuln-scanner integration).

---

## 8. Security Orchestrator & Automation

**Service:** `security-orchestrator` (port 8000)
**Database:** PostgreSQL (`threatpulse`)
**API prefix:** `/api/orchestrator/*`, `/api/automation/*`

### Capabilities

- **Automation Actions** — Execute response actions via API:
  - `block_ip` — Add IP to blocklist (iptables rules)
  - `disable_user` — Disable a user account
  - `quarantine_host` — Isolate a host/container
  - `notify` — Send notification
  - `soar_webhook` — Trigger an n8n workflow
- **Workflow Engine** — Create, list, and execute automation workflows. Workflows chain multiple actions with parameters.
- **n8n Integration** — Dispatches to n8n for complex workflow execution (e.g., `block-malicious-ip` → n8n → iptables + Slack notification + Augur escalation).
- **EDR Stats** — Endpoint Detection & Response statistics: total/healthy/isolated/compromised endpoints, quarantined files, active threats.
- **Dashboard Statistics** — Aggregated platform metrics: total incidents, open incidents, critical alerts, vulnerabilities found, network events, threat intel matches.

### Key Endpoints

| Method | Path | Description |
|--------|------|-------------|
| POST | `/api/automation/actions` | Execute an automation action |
| GET | `/api/automation/actions` | List action history |
| GET | `/api/automation/workflows` | List available workflows |
| POST | `/api/automation/workflows` | Create a workflow |
| POST | `/api/automation/workflows/run` | Execute a workflow |
| GET | `/api/orchestrator/stats` | Dashboard statistics |
| GET | `/api/orchestrator/edr/stats` | EDR endpoint statistics |

---

## 9. Threat Intelligence

**Service:** `threat-intel` (port 8000)
**Database:** PostgreSQL (`threatpulse`)
**API prefix:** `/api/threatintel/*`

### Capabilities

- **IOC Management** — Store and query Indicators of Compromise: IPs, domains, file hashes, URLs, email addresses.
- **Multi-Source Feeds** — Aggregate threat data from multiple sources (VirusTotal, AbuseIPDB, OTX, ThreatFox, etc.).
- **Enrichment** — Enrich security events with threat intel context: malware families, threat type, confidence scores.
- **MITRE ATT&CK Mapping** — Map IOCs and alerts to MITRE ATT&CK techniques and tactics.

---

## 10. Forensics

**Service:** `forensics-service` (port 8000)
**Database:** PostgreSQL (`threatpulse`)
**API prefix:** `/api/forensics/*` → `/api/v1/*`

### Capabilities

- **Evidence Collection** — Collect and store digital evidence (files, memory dumps, network captures) with metadata.
- **Chain of Custody** — Track evidence handling: who accessed it, when, and what was done. Tamper-evident audit trail.
- **Checklists** — Forensic investigation checklists for standardized evidence collection procedures.
- **Collections** — Group related evidence items into collections for cases/incidents.

---

## 11. Dashboard & System Status

**Frontend pages:** Dashboard, SystemStatus
**Data sources:** All backend services via nginx proxy

### Dashboard

The main dashboard provides a real-time overview of the security posture:

- **Stat Cards** (interactive — click to open modal):
  - **Correlation Alerts** — Total alerts with severity breakdown. Modal shows alert list with Block IP, Dismiss, View in SIEM actions.
  - **Critical Alerts** — Severity=critical alerts. Modal shows Escalate to Augur, Block IP, Acknowledge actions.
  - **Vulnerabilities** — Total from vuln-scanner. Modal shows CVE details, CVSS scores, Mark False Positive action.
  - **Endpoints** — Healthy/total ratio from EDR. Modal shows stats, active threats, Scan All/Isolate actions.
- **Charts** — Alerts over time (line chart), severity distribution (pie chart)
- **Top Attackers** — Ranked list of most active source IPs
- **Attack Types** — Bar chart of attack categories
- **Recent Activity** — Live feed of recent SIEM log events
- **Security News** — Aggregated threat news from ThreatWireNews

### System Status (`/system-status`)

Live platform health dashboard with real metrics:

- **SIEM Summary** — 24h log count, level breakdown
- **Timeline Chart** — Logs and alerts per hour (bar chart)
- **UEBA Alerts** — Active alert count with severity breakdown
- **Notification Delivery** — Sent/failed/success rate, by-channel breakdown
- **Service Health** — Status cards for each service (SIEM, UEBA, Alerting, Orchestrator) with response times
- **Severity Breakdown** — Current alert distribution across severity levels

---

## 12. Authentication & RBAC

**Service:** `auth-service` (port 8000)
**API prefix:** `/api/auth/*`

### Capabilities

- **JWT Authentication** — Token-based auth with access tokens. Tokens stored in localStorage, attached via `Authorization: Bearer` header.
- **Role-Based Access Control** — Three roles:
  - `admin` — Full access, user management
  - `analyst` — View all, create incidents, execute playbooks
  - `viewer` — Read-only access
- **User Management** — Admin CRUD operations for users.
- **Session Management** — Automatic token refresh, 401 handling with redirect to login.

---

## 13. Frontend

**Technology:** React 18, TypeScript, Vite, Tailwind CSS
**Deployment:** nginx (static build) with reverse proxy to backend APIs

### Pages

| Page | Description |
|------|-------------|
| `/` | Landing page |
| `/dashboard` | Main dashboard with stat cards, charts, activity feed |
| `/system-status` | Live platform health metrics |
| `/siem` | Log viewer with search, filters, detection rules |
| `/alerts` | Correlation alerts list with management actions |
| `/ueba` | UEBA user risk scores, anomaly alerts, behavioral profiles |
| `/vulnerabilities` | CVE dashboard, scan management, false positive marking |
| `/network` | Network flows, traffic analysis |
| `/threatintel` | IOC lookup, feed management |
| `/automation` | Workflow management, action history |
| `/incidents` | Incident lifecycle management |
| `/reports` | Report generation and export |
| `/containers` | Docker container monitoring and management |
| `/agents` | Agent management |
| `/users` | User management (admin) |

### UI Components

- **Reusable Modal** (`src/components/Modal.tsx`) — Generic modal wrapper with overlay, title, icon, body, footer. Used across Dashboard cards and other pages.
- **Layout** (`src/components/Layout.tsx`) — Sidebar navigation, header with user info, content area.
- **AuthGuard** (`src/components/AuthGuard.tsx`) — Route protection requiring authentication.
- **Login Modal** (`src/components/LoginModal.tsx`) — Authentication dialog.

### Design System

- **Color Palette**: Cyber-themed (`cyber-dark`, `cyber-darker`, `cyber-primary` (neon green), `cyber-secondary` (cyan), `cyber-warning`, `cyber-danger`)
- **Font**: JetBrains Mono / Fira Code (monospace)
- **Icons**: react-icons (Feather Icons)
- **Charts**: Recharts (Line, Bar, Pie)
- **State**: Zustand (auth), React Query (server state)
- **Toasts**: react-hot-toast

---

## 14. Attack Simulator

**Location:** `simulator/` or standalone scripts

### Capabilities

- **Scenario Generation** — Simulates real attack patterns for testing detection capabilities:
  - ShadowSim shadow IT detection
  - Brute force authentication attacks
  - Port scanning and reconnaissance
  - Data exfiltration patterns
  - C2 beaconing simulation
- **Volume Control** — Configurable event rates and durations
- **Realistic Data** — Generates plausible IP addresses, usernames, timestamps, and attack patterns
- **Validation** — End-to-end validation scripts verify detection pipeline is working

### Running Scenarios

```bash
# Run shadow IT simulation
python simulator/shadowsim.py --duration 300 --events-per-second 10

# Validate detection pipeline
python simulator/validate_detection.py
```

---

## Service Dependencies

```
auth-service ──────────┐
siem-app ──────────────┤
correlation-service ───┤
enrichment-service ────┤──► PostgreSQL (threatpulse)
alerting-service ──────┤
ueba-service ──────────┤
vuln-scanner ──────────┤
forensics-service ─────┘

siem-app ──────────────┤──► TimescaleDB (siem_logs)

correlation-service ───┤
alerting-service ──────┤──► Redis (cache, pub/sub)

alerting-service ──────┤──► Augur SOAR (inbound webhooks)
security-orchestrator ─┤──► n8n (workflow execution)
network-monitor ───────┘
```

---

## Deployment (clu5t3r)

### Docker Images

All services are built as Docker images and pushed to a local registry (`localhost:5122`):

```bash
# Build pattern
docker build -q --no-cache -t localhost:5122/threatpulse-<service>:latest ./backend/<service>

# Deploy pattern
docker compose -f docker-compose.yml -f docker-compose.clu5t3r.yml up -d --force-recreate --no-deps <service>
```

### Image Registry

| Service | Image |
|---------|-------|
| Frontend | `localhost:5122/threatpulse-frontend:latest` |
| UEBA | `localhost:5122/threatpulse-ueba-service:latest` |
| Alerting | `localhost:5122/threatpulse-alerting-service:latest` |
| Correlation | `localhost:5122/threatpulse-correlation-service:latest` |
| SIEM | `localhost:5122/threatpulse-siem-app:latest` |
| Orchestrator | `localhost:5122/threatpulse-security-orchestrator:latest` |
| Vuln Scanner | `localhost:5122/threatpulse-vuln-scanner:latest` |
| Auth | `localhost:5122/threatpulse-auth-service:latest` |

### Network

All services run on the `threat-pulse-net` Docker bridge network. The frontend nginx reverse-proxies all `/api/*` paths to the appropriate backend service.

---

*Last Updated: September 2, 2026*
