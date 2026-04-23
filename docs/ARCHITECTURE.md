# ThreatPulse Architecture

## Overview

ThreatPulse is a unified Security Operations Center (SOC) platform built with microservices architecture. It combines incident response, SIEM, network monitoring, vulnerability scanning, threat intelligence, and automation capabilities.

---

## System Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                              ThreatPulse Platform                             │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                         React Frontend (SPA)                          │   │
│  │  Dashboard │ SIEM │ Incidents │ Network │ Vulns │ Threat Intel │ Alerts │   │
│  └──────────────────────────────┬──────────────────────────────────────┘   │
│                                 │                                          │
│                                 │ HTTPS                                    │
│                                 ▼                                          │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                      Traefik API Gateway                               │   │
│  │                  (PathPrefix routing, TLS termination)                 │   │
│  └──────────────────────────────┬──────────────────────────────────────┘   │
│                                 │                                          │
│         ┌───────────────────────┼───────────────────────┐                  │
│         │                       │                       │                  │
│         ▼                       ▼                       ▼                  │
│  ┌────────────┐         ┌────────────┐         ┌────────────┐          │
│  │   Auth     │         │   Frontend │         │   Direct   │          │
│  │   Service  │         │   (React)  │         │   Access   │          │
│  │  (JWT/RBAC)│         │   Nginx    │         │  (port 80) │          │
│  └────────────┘         └────────────┘         └────────────┘          │
│                                 │                                          │
├─────────────────────────────────┼──────────────────────────────────────────┤
│                                 │                                          │
│  ┌─────────────┐  ┌─────────────┴─────────────┐  ┌─────────────┐        │
│  │  Auth Svc   │  │    Core Services          │  │  Intel Svc  │        │
│  │  (JWT/RBAC) │  │                           │  │             │        │
│  └─────────────┘  │  • siem-app               │  │  • threat-  │        │
│                   │  • incident-response       │  │    intel    │        │
│                   │  • network-monitor        │  │  • correla- │        │
│                   │  • vuln-scanner           │  │    tion-svc │        │
│                   │  • security-orchestrator  │  │  • enrich-   │        │
│                   │  • container-monitor      │  │    ment-svc │        │
│                   │                           │  │             │        │
│                   └───────────────────────────┘  └─────────────┘        │
│                                                                          │
├──────────────────────────────────────────────────────────────────────────┤
│                            Data Layer                                     │
│                                                                          │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐  ┌────────────┐ │
│  │  PostgreSQL  │  │  TimescaleDB │  │    Redis     │  │   GeoIP    │ │
│  │  (Main DB)   │  │  (SIEM Logs) │  │  (Cache/Pub  │  │  Database  │ │
│  │              │  │              │  │    /Sub)     │  │            │ │
│  └──────────────┘  └──────────────┘  └──────────────┘  └────────────┘ │
│                                                                          │
├──────────────────────────────────────────────────────────────────────────┤
│                          Monitoring Stack                                 │
│                                                                          │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐                 │
│  │  Prometheus  │  │    Grafana   │  │  Alertmanager│                 │
│  │  (Metrics)   │  │  (Dashboards)│  │  (Alerts)    │                 │
│  └──────────────┘  └──────────────┘  └──────────────┘                 │
│                                                                          │
├──────────────────────────────────────────────────────────────────────────┤
│                          Automation Stack                                 │
│                                                                          │
│  ┌──────────────┐  ┌──────────────┐                                    │
│  │     n8n      │  │   Simulated   │                                    │
│  │  (Workflow)  │  │    Data      │                                    │
│  │              │  │  Generator   │                                    │
│  └──────────────┘  └──────────────┘                                    │
│                                                                          │
└──────────────────────────────────────────────────────────────────────────┘
```

---

## Service Inventory

### Core Backend Services

| Service | Port | Purpose | Database |
|---------|------|---------|----------|
| `auth-service` | 8000 | JWT authentication, RBAC, user management | PostgreSQL |
| `siem-app` | 8000 | Log ingestion, detection rules, event storage | TimescaleDB |
| `incident-response` | 8000 | Incident lifecycle, evidence, playbooks | PostgreSQL |
| `network-monitor` | 8000 | Traffic analysis, port/vuln scanning, anomaly | PostgreSQL |
| `vuln-scanner` | 8000 | CVE tracking, CVSS scoring, nmap scanning | PostgreSQL |
| `security-orchestrator` | 8000 | ML anomaly detection, AI agent | PostgreSQL |
| `container-monitor` | 8008 | Docker monitoring, stats, actions | - |

### Intelligence Services

| Service | Port | Purpose | Database |
|---------|------|---------|----------|
| `threat-intel` | 8000 | IOC lookup, multi-source feed aggregation | PostgreSQL |
| `correlation-service` | 8000 | Alert correlation, threshold/sequence rules | PostgreSQL |
| `enrichment-service` | 8000 | GeoIP, DNS resolution, threat intel enrichment | PostgreSQL |

### Planned Services (Phase 2)

| Service | Purpose |
|---------|---------|
| `alerting-service` | Multi-channel notifications |
| `hunting-service` | Sigma/YARA rules, MITRE ATT&CK |
| `forensics-service` | Evidence collection, chain of custody |
| `playbook-builder` | Visual SOAR workflow builder |
| `news-intel-service` | Threat news aggregation |

---

## API Gateway Routing

Traefik uses PathPrefix-based routing for cross-machine compatibility.

| Service | External Path | Internal Path | Notes |
|---------|--------------|---------------|-------|
| Frontend | `/` | `/` | Catch-all route |
| Auth | `/api/auth/*` | `/api/auth/*` | No strip prefix |
| SIEM | `/api/siem/*` | `/*` | Strip `/api/siem` |
| Incident | `/api/incident/*` | `/*` | Strip `/api/incident` |
| Network | `/api/network/*` | `/*` | Strip `/api/network` |
| Vulnerability | `/api/vuln/*` | `/*` | Strip `/api/vuln` |
| Orchestrator | `/api/orchestrator/*` | `/*` | Strip `/api/orchestrator` |
| Threat Intel | `/api/threatintel/*` | `/*` | Strip `/api/threatintel` |
| Correlation | `/api/correlation/*` | `/*` | Strip `/api/correlation` |
| Enrichment | `/api/enrichment/*` | `/*` | Strip `/api/enrichment` |
| Grafana | `/api/grafana/*` | `/*` | Strip `/api/grafana` |
| Prometheus | `/api/prometheus/*` | `/*` | Strip `/api/prometheus` |
| n8n | `/api/n8n/*` | `/*` | Strip `/api/n8n` |
| Container | `/api/container/*` | `/*` | Strip `/api/container` |

---

## Data Flow

### Event Ingestion Flow

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│  Simulator  │────▶│   Traefik   │────▶│  SIEM App   │────▶│ TimescaleDB │
│ (Data Gen)  │     │  (Gateway)  │     │  (Ingest)   │     │  (Storage)  │
└─────────────┘     └─────────────┘     └──────┬──────┘     └─────────────┘
                                               │
                                               ▼
                                      ┌─────────────────┐
                                      │  Redis Pub/Sub  │
                                      │  (siem:events)  │
                                      └────────┬────────┘
                                               │
                    ┌──────────────────────────┼──────────────────────────┐
                    │                          │                          │
                    ▼                          ▼                          ▼
          ┌─────────────────┐      ┌─────────────────┐      ┌─────────────────┐
          │   Correlation   │      │   Enrichment    │      │   Alerting      │
          │    Service      │      │    Service      │      │    Service      │
          └─────────────────┘      └─────────────────┘      └─────────────────┘
```

### Incident Response Flow

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│   Analyst   │────▶│   Incident  │────▶│   Enrich    │────▶│   Alerting  │
│  (Create)   │     │   Service   │     │   Service   │     │   Service   │
└─────────────┘     └──────┬──────┘     └─────────────┘     └──────┬──────┘
                           │                                          │
                           ▼                                          ▼
                    ┌─────────────┐                            ┌─────────────┐
                    │ PostgreSQL  │                            │  Slack/    │
                    │   (Store)   │                            │  PagerDuty │
                    └─────────────┘                            └─────────────┘
```

---

## Network Architecture

### Docker Network

```
threat-pulse-net (bridge)
├── traefik (gateway)
├── postgres (port 5432)
├── timescaledb (port 5433)
├── redis (port 6379)
├── auth-service (port 8000)
├── siem-app (port 8000)
├── incident-response (port 8000)
├── network-monitor (host mode)
├── vuln-scanner (port 8000)
├── security-orchestrator (port 8000)
├── threat-intel (port 8000)
├── correlation-service (port 8000)
├── enrichment-service (port 8000)
├── alerting-service (port 8000)
├── container-monitor (port 8008)
├── n8n (port 5678)
└── frontend (port 80)
```

### Port Mapping

| Service | Container Port | Host Port | Purpose |
|---------|---------------|-----------|---------|
| Traefik | 80, 443 | 80, 443 | Main gateway |
| Traefik Dashboard | 8080 | 8080 | Gateway admin |
| PostgreSQL | 5432 | 5432 | Main database |
| TimescaleDB | 5432 | 5433 | SIEM database |
| Redis | 6379 | 6379 | Cache/PubSub |
| Grafana | 3000 | 3000 | Dashboards |
| Prometheus | 9090 | 9090 | Metrics |
| Alertmanager | 9093 | 9093 | Alert routing |
| n8n | 5678 | 5678 | Workflow automation |
| Container Monitor | 8008 | 8008 | Docker API proxy |

---

## Frontend Architecture

```
frontend/
├── src/
│   ├── main.tsx              # App bootstrap
│   ├── App.tsx               # Router configuration
│   ├── components/           # Reusable UI components
│   │   ├── Layout.tsx        # Main layout (sidebar, header)
│   │   ├── AuthGuard.tsx     # Route protection
│   │   ├── LoginModal.tsx     # Login dialog
│   │   └── ...
│   ├── pages/                # Page components
│   │   ├── Landing.tsx       # Public landing page
│   │   ├── Dashboard.tsx     # Main dashboard
│   │   ├── SIEM.tsx         # Log viewer, alerts, correlation
│   │   ├── Incidents.tsx     # Incident management
│   │   ├── NetworkMonitor.tsx # Network flows, scanning
│   │   ├── Vulnerabilities.tsx # CVE dashboard
│   │   ├── ThreatIntel.tsx   # IOC lookup, feed status
│   │   ├── Alerts.tsx        # Multi-channel notifications
│   │   └── UserManagement.tsx # Admin user CRUD
│   ├── stores/              # Zustand state management
│   │   └── auth.ts           # Auth state, token persistence
│   ├── lib/                  # Utilities
│   │   └── api.ts            # Axios client, interceptors
│   └── types/                # TypeScript definitions
│       └── api.ts            # API types
├── Dockerfile
├── package.json
└── vite.config.ts
```

---

## Database Schema

### PostgreSQL (Main DB)

Tables across services share the same `threatpulse` database:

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
├── alerting_subscriptions (alerting-service)
└── alerting_alerts (alerting-service)
```

### TimescaleDB (SIEM)

Time-series optimized for log storage:

```
siem_logs
├── log_entries (hypertable)
│   └── timestamp, source, level, message, normalized_data, ip_address
├── detection_rules
└── alerts
```

### Redis

Used for:
- **Session cache**: Auth tokens
- **Pub/Sub**: Event distribution (`siem:events`, `correlation:alerts`, `alert:new`, `threatintel:hits`)
- **Rate limiting**: API throttling
- **Result cache**: Expensive queries (GeoIP, DNS)

---

## Security Architecture

### Authentication Flow

```
┌────────┐     POST /api/auth/login      ┌────────────┐
│ Client │ ────────────────────────────▶│ Auth Svc   │
│        │                               │            │
│        │◀──────────────────────────────│ JWT Token  │
└────────┘     { token: "eyJ..." }       └────────────┘
     │
     │ Authorization: Bearer eyJ...
     ▼
┌────────┐     Validate Token             ┌────────────┐
│ Other  │ ────────────────────────────▶│ Auth Svc   │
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

## Monitoring Architecture

```
┌──────────────┐
│ Prometheus   │◀── scrape ──┬─────────────────────────────┐
│  (port 9090) │             │                             │
└──────┬───────┘             │                             │
       │                     │                             │
       │ metrics             │                             │
       ▼                     ▼                             ▼
┌──────────────┐      ┌──────────────┐              ┌──────────────┐
│   Grafana    │      │  Node Exp.   │              │  Services    │
│  (port 3000) │      │  (host /proc)│              │ /metrics     │
└──────────────┘      └──────────────┘              └──────────────┘

       │
       │ alerts
       ▼
┌──────────────┐
│ Alertmanager │───▶ PagerDuty, Slack, Email
└──────────────┘
```

---

## Directory Structure

```
threat-pulse/
├── backend/
│   ├── auth-service/           # JWT/RBAC authentication
│   ├── siem-app/               # Log management
│   ├── incident-response/      # Incident lifecycle
│   ├── network-monitor/        # Traffic analysis, scanning
│   ├── vuln-scanner/           # CVE scanning
│   ├── security-orchestrator/  # ML/AI analysis
│   ├── container-monitor/      # Docker integration
│   ├── correlation-service/     # Alert correlation
│   ├── enrichment-service/     # GeoIP, DNS, threat intel
│   ├── threat-intel/            # IOC management, feeds
│   └── gateway/                # (reserved)
├── frontend/                   # React/TypeScript SPA
├── docs/                       # Documentation
├── automation/
│   ├── playbooks/              # Playbook templates
│   └── n8n/                    # n8n workflows
├── monitoring/
│   ├── prometheus/             # Prometheus config
│   ├── grafana/                # Dashboards, provisioning
│   └── alertmanager/           # Alert routing
├── config/
│   └── traefik-dynamic.yml     # Traefik file provider
├── tools/                      # Standalone utilities
├── simulator/                  # Data/attack simulator
├── docker-compose.yml
└── pyproject.toml
```

---

## Environment Variables

See `.env.example` for all configuration options.

### Required

| Variable | Description |
|----------|-------------|
| `DB_PASSWORD` | PostgreSQL password |
| `SIEM_DB_PASSWORD` | TimescaleDB password |
| `JWT_SECRET` | JWT signing secret |

### Optional

| Variable | Description |
|----------|-------------|
| `GRAFANA_PASSWORD` | Grafana admin password |
| `N8N_ENCRYPTION_KEY` | n8n workflow encryption |
| `OLLAMA_HOST` | Local LLM endpoint |
| `VIRUSTOTAL_API_KEY` | VirusTotal API |
| `ABUSEIPDB_API_KEY` | AbuseIPDB API |
| `OTX_API_KEY` | AlienVault OTX API |
| `SHODAN_API_KEY` | Shodan API |
| `HYBRID_ANALYSIS_API_KEY` | Hybrid Analysis API |
| `CF_API_EMAIL` | Cloudflare email (SSL) |
| `CLOUDFLARE_API_TOKEN` | Cloudflare token (SSL) |

---

*Last Updated: April 16, 2026*
