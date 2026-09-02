# ThreatPulse Architecture

## Overview

ThreatPulse is a unified Security Operations Center (SOC) platform built with microservices architecture. It combines SIEM, UEBA, correlation, alerting, vulnerability scanning, network monitoring, threat intelligence, forensics, and SOAR automation.

---

## System Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                              ThreatPulse Platform                            │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  ┌──────────────────────────────────────────────────────────────────────┐  │
│  │                    React Frontend (nginx)                             │  │
│  │  Dashboard │ SIEM │ UEBA │ Alerts │ Vulns │ Network │ Intel │ SOAR  │  │
│  └──────────────────────────────┬───────────────────────────────────────┘  │
│                                 │                                          │
│                                 │ nginx reverse proxy (/api/*)             │
│                                 ▼                                          │
│  ┌──────────────────────────────────────────────────────────────────────┐  │
│  │                    Backend Services (FastAPI)                         │  │
│  │                                                                      │  │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐                 │  │
│  │  │  SIEM App   │  │  UEBA Svc   │  │ Correlation │                 │  │
│  │  │  (ingest,   │  │  (behavior  │  │  (rules,    │                 │  │
│  │  │   search,   │  │   baselines,│  │   C2 detect,│                 │  │
│  │  │   rules)    │  │   anomaly)  │  │   sequence) │                 │  │
│  │  └─────────────┘  └─────────────┘  └─────────────┘                 │  │
│  │                                                                      │  │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐                 │  │
│  │  │  Alerting   │  │  Vuln Svc   │  │  Network    │                 │  │
│  │  │  (multi-ch, │  │  (port scan,│  │  Monitor    │                 │  │
│  │  │   routing,  │  │   CVE, CVSS)│  │  (flows,    │                 │  │
│  │  │   webhooks) │  │             │  │   analysis) │                 │  │
│  │  └─────────────┘  └─────────────┘  └─────────────┘                 │  │
│  │                                                                      │  │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐                 │  │
│  │  │ Orchestrator│  │ Threat Intel│  │ Forensics   │                 │  │
│  │  │ (automation,│  │ (IOC feeds, │  │ (evidence,  │                 │  │
│  │  │  n8n, EDR)  │  │  enrichment)│  │  custody)   │                 │  │
│  │  └─────────────┘  └─────────────┘  └─────────────┘                 │  │
│  │                                                                      │  │
│  │  ┌─────────────┐  ┌─────────────┐                                  │  │
│  │  │  Auth Svc   │  │  Enrichment │                                  │  │
│  │  │  (JWT/RBAC) │  │  (GeoIP,    │                                  │  │
│  │  │             │  │   DNS)      │                                  │  │
│  │  └─────────────┘  └─────────────┘                                  │  │
│  └──────────────────────────────────────────────────────────────────────┘  │
│                                 │                                          │
│  ┌──────────────────────────────┴───────────────────────────────────────┐  │
│  │                     External Integrations                             │  │
│  │                                                                      │  │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐                 │  │
│  │  │  Augur SOAR │  │  n8n        │  │  Docker     │                 │  │
│  │  │  (inbound   │  │  (workflow  │  │  API        │                 │  │
│  │  │   webhooks) │  │   engine)   │  │  (containers│                 │  │
│  │  └─────────────┘  └─────────────┘  └─────────────┘                 │  │
│  └──────────────────────────────────────────────────────────────────────┘  │
│                                                                             │
├─────────────────────────────────────────────────────────────────────────────┤
│                            Data Layer                                        │
│                                                                             │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐                    │
│  │  PostgreSQL  │  │  TimescaleDB │  │    Redis     │                    │
│  │  (Main DB)   │  │  (SIEM Logs) │  │  (Cache/PubSub)│                  │
│  │  threatpulse │  │  siem_logs   │  │              │                    │
│  └──────────────┘  └──────────────┘  └──────────────┘                    │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## Service Inventory

### Core Services

| Service | Port | Purpose | Database |
|---------|------|---------|----------|
| `auth-service` | 8000 | JWT authentication, RBAC, user management | PostgreSQL |
| `siem-app` | 8000 | Log ingestion, detection rules, event storage, alerts | TimescaleDB |
| `ueba-service` | 8000 | User/entity behavior analytics, anomaly detection | PostgreSQL |
| `correlation-service` | 8000 | Alert correlation, C2 detection, rule-based matching | PostgreSQL |
| `alerting-service` | 8000 | Multi-channel notifications, rate limiting, webhook delivery | PostgreSQL |
| `security-orchestrator` | 8000 | Automation actions, n8n workflows, EDR stats | PostgreSQL |
| `vuln-scanner` | 8000 | Port scanning, CVE detection, CVSS scoring | PostgreSQL |
| `network-monitor` | 8010 | Network flow analysis, traffic anomalies | PostgreSQL |
| `threat-intel` | 8000 | IOC management, multi-source feed aggregation | PostgreSQL |
| `enrichment-service` | 8000 | GeoIP, DNS resolution, threat intel enrichment | PostgreSQL |
| `forensics-service` | 8000 | Evidence collection, chain of custody | PostgreSQL |
| `frontend` | 80 | React SPA, nginx reverse proxy | - |

### External Services (clu5t3r deployment)

| Service | Purpose |
|---------|---------|
| `Augur SOAR` | Security orchestration, inbound webhook event processing |
| `n8n` | Workflow automation engine (internal, not public-facing) |
| `PostgreSQL` | Main database (`threatpulse`) |
| `TimescaleDB` | SIEM log storage (`siem_logs`) |
| `Redis` | Cache, Pub/Sub event distribution |

---

## API Routing (nginx)

The frontend nginx reverse-proxies all `/api/*` paths to backend services:

| External Path | Backend Service | Internal Path |
|---------------|----------------|---------------|
| `/api/auth/*` | auth-service | `/api/auth/*` |
| `/api/siem/*` | siem-app | `/api/v1/*` |
| `/api/ueba/*` | ueba-service | `/api/v1/*` |
| `/api/v1/alerts` | correlation-service | `/api/v1/alerts` |
| `/api/v1/statistics` | correlation-service | `/api/v1/statistics` |
| `/api/v1/events` | correlation-service | `/api/v1/events` |
| `/api/correlation/*` | correlation-service | `/api/v1/*` |
| `/api/enrichment/*` | correlation-service | `/api/v1/*` |
| `/api/alerting/*` | alerting-service | `/api/v1/*` |
| `/api/v1/channels` | alerting-service | `/api/v1/channels` |
| `/api/v1/notifications` | alerting-service | `/api/v1/notifications` |
| `/api/automation/*` | security-orchestrator | `/api/v1/automation/*` |
| `/api/orchestrator/*` | security-orchestrator | `/api/v1/orchestrator/*` |
| `/api/vuln/*` | vuln-scanner | `/api/v1/*` |
| `/api/network/*` | network-monitor | `/*` (port 8010) |
| `/api/threatintel/*` | threat-intel | `/api/threatintel/*` |
| `/api/forensics/*` | forensics-service | `/api/v1/*` |
| `/api/graph/*` | graph-service | `/graph/*` |
| `/api/newsintel/*` | news-intel-service | `/api/v1/*` |
| `/api/twn/*` | threatwirenews | `/*` |
| `/api/rag/*` | rag-service | `/api/rag/*` |

---

## Data Flow

### Event Processing Pipeline

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│  Simulator  │────▶│  SIEM App   │────▶│  TimescaleDB│
│  / Agents   │     │  (Ingest)   │     │  (Storage)  │
└─────────────┘     └──────┬──────┘     └─────────────┘
                           │
                           │ Redis Pub/Sub (siem:events)
                           ▼
              ┌────────────────────────┐
              │   Correlation Engine   │
              │   (rule matching,      │
              │    C2 detection)       │
              └───────────┬────────────┘
                          │
              ┌───────────┴────────────┐
              │                        │
              ▼                        ▼
    ┌─────────────────┐      ┌─────────────────┐
    │  UEBA Service   │      │  Alerting Svc   │
    │  (behavior      │      │  (multi-channel │
    │   analysis,     │      │   routing,      │
    │   anomaly)      │      │   webhooks)     │
    └─────────────────┘      └────────┬────────┘
                                      │
                                      │ Webhook POST
                                      ▼
                             ┌─────────────────┐
                             │   Augur SOAR    │
                             │  (inbound       │
                             │   webhooks,     │
                             │   workflows)    │
                             └─────────────────┘
```

### Automation Flow

```
Alert (high/critical)
    │
    ▼
Alerting Service
    │
    ├─▶ Augur SOAR (webhook)
    │       │
    │       ▼
    │   n8n Workflow (augur-block-ip)
    │       │
    │       ▼
    │   Orchestrator (block_ip action)
    │       │
    │       ▼
    └──▶ iptables / Docker API
```

---

## Database Schema

### PostgreSQL (`threatpulse`)

```
threatpulse
├── users (auth-service)
├── incidents (incident-response)
├── evidence (incident-response)
├── playbooks (incident-response)
├── network_flows (network-monitor)
├── alerts (network-monitor)
├── vulnerabilities (vuln-scanner)
├── correlation_alerts (correlation-service)
├── enrichment_cache (enrichment-service)
├── threat_intel_entries (threat-intel)
├── alerting_channel_configs (alerting-service)
├── alerting_notification_logs (alerting-service)
├── alerting_alerts (alerting-service)
├── ueba_users (ueba-service)
├── ueba_profiles (ueba-service)
├── ueba_alerts (ueba-service)
├── auth_events (ueba-service)
└── network_events (ueba-service)
```

### TimescaleDB (`siem_logs`)

```
siem_logs
├── log_entries (hypertable)
│   └── timestamp, source, level, message, normalized_data, ip_address
├── detection_rules
└── alerts
```

### Redis

- **Session cache**: Auth tokens
- **Pub/Sub channels**: `siem:events`, `correlation:alerts`, `alert:new`, `threatintel:hits`
- **Rate limiting**: API throttling
- **Result cache**: Expensive queries (GeoIP, DNS)

---

## Security Architecture

### Authentication Flow

```
┌────────┐     POST /api/auth/login      ┌────────────┐
│ Client │ ────────────────────────────▶ │ Auth Svc   │
│        │                               │            │
│        │◀──────────────────────────────│ JWT Token  │
└────────┘     { token: "eyJ..." }       └────────────┘
     │
     │ Authorization: Bearer eyJ...
     ▼
┌────────┐     Validate Token             ┌────────────┐
│ Other  │ ────────────────────────────▶ │ Auth Svc   │
│ Services│                               │            │
│        │◀──────────────────────────────│ User Data  │
└────────┘     { user_id, role }         └────────────┘
```

### Role-Based Access Control

| Role | Permissions |
|------|-------------|
| `admin` | Full access, user management |
| `analyst` | View all, create incidents, execute playbooks |
| `viewer` | Read-only access |

---

## Network Architecture (clu5t3r)

### Docker Network

```
threat-pulse-net (bridge)
├── threat-pulse-frontend-1 (nginx, port 80)
├── threat-pulse-siem-app-1 (port 8000)
├── threat-pulse-ueba-service-1 (port 8000)
├── threat-pulse-correlation-service-1 (port 8000)
├── threat-pulse-alerting-service-1 (port 8000)
├── threat-pulse-security-orchestrator-1 (port 8000)
├── threat-pulse-vuln-scanner-1 (port 8000)
├── threat-pulse-network-monitor-1 (port 8010)
├── threat-pulse-auth-service-1 (port 8000)
├── threat-pulse-threat-intel-1 (port 8000)
├── threat-pulse-enrichment-service-1 (port 8000)
├── threat-pulse-forensics-service-1 (port 8000)
├── threat-pulse-graph-service-1 (port 8000)
├── threat-pulse-news-intel-service-1 (port 8000)
├── threat-pulse-rag-service-1 (port 8000)
├── threat-pulse-postgres-1 (port 5432)
├── threat-pulse-redis-1 (port 6379)
├── augur-api-1 (port 8000)
├── augur-db-1 (port 5432)
└── n8n-1 (port 5678, internal only)
```

### Image Registry

All custom images are stored in a local registry at `localhost:5122`:

```
localhost:5122/threatpulse-<service>:latest
```

---

## Deployment

### Build & Deploy Pattern

```bash
# 1. Build image
docker build -q --no-cache -t localhost:5122/threatpulse-<service>:latest ./backend/<service>

# 2. Push to registry
docker push localhost:5122/threatpulse-<service>:latest

# 3. Deploy (force recreate, no dependencies)
docker compose -f docker-compose.yml -f docker-compose.clu5t3r.yml \
  up -d --force-recreate --no-deps <service>
```

### Container Naming

Containers follow the pattern: `threat-pulse-<service>-1`

---

*Last Updated: September 2, 2026*
