# ThreatPulse

### Unified Security Operations Center Platform — Community Edition

---

<div align="center">

**Production-grade SOC platform combining SIEM, UEBA, correlation, alerting, vulnerability scanning, network monitoring, threat intelligence, and forensics.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Python](https://img.shields.io/badge/Python-3.11+-3776AB.svg)](https://www.python.org/)]
[![React](https://img.shields.io/badge/React-18+-61DAFB.svg)](https://react.dev/)]
[![FastAPI](https://img.shields.io/badge/FastAPI-0.104+-009688.svg)](https://fastapi.tiangolo.com/)]

</div>

---

## Platform Overview

ThreatPulse is a full-stack SOC platform deployed on Docker with microservices architecture. It processes security events through an end-to-end pipeline: **Ingest → Detect → Correlate → Alert → Respond**.

```
┌─────────────────────────────────────────────────────────────────┐
│                        ThreatPulse                               │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  Frontend (React + nginx)                                        │
│  ├── Dashboard with interactive stat cards & live charts         │
│  ├── SIEM log viewer with search & detection rules               │
│  ├── UEBA user risk scores & anomaly alerts                      │
│  ├── Correlation alerts with severity & kill chain mapping        │
│  ├── Vulnerability dashboard with CVE/CVSS tracking              │
│  ├── Alerting multi-channel notification management              │
│  ├── System Status with live platform health metrics             │
│  └── Automation workflow management                               │
│                                                                  │
│  Backend (FastAPI microservices)                                  │
│  ├── SIEM — log ingestion, search, detection rules               │
│  ├── UEBA — behavioral baselines, anomaly scoring, alerting      │
│  ├── Correlation — rule-based matching, multi-step detection     │
│  ├── Alerting — token-bucket rate limiting, SOAR webhooks        │
│  ├── Vuln Scanner — port scanning, CVE detection, CVSS           │
│  ├── Network Monitor — flow analysis, traffic anomalies          │
│  ├── Orchestrator — IP blocking, workflow dispatch               │
│  ├── Threat Intel — IOC feeds, enrichment, MITRE mapping         │
│  └── Forensics — evidence collection, chain of custody            │
│                                                                  │
│  Data Layer                                                       │
│  ├── PostgreSQL (main database)                                   │
│  ├── TimescaleDB (SIEM log storage)                               │
│  └── Redis (cache, Pub/Sub event distribution)                    │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

> **Note — Community Edition:** this repository contains a simplified build of
> ThreatPulse intended for portfolio and educational use. Detection heuristics
> (correlation rules, UEBA scoring) are reduced to well-known, textbook
> techniques. The full detection research — advanced C2 framework signatures,
> DGA entropy analysis, jitter-based beacon detection, and cross-axis
> behavioral fusion — remains private.

---

## Key Features

| Feature | Description |
|---------|-------------|
| **SIEM** | Real-time log ingestion, full-text search, detection rules, alert generation |
| **UEBA** | User/entity behavior analytics with statistical anomaly scoring |
| **Correlation Engine** | Multi-step attack detection, rule-based correlation (threshold / sequence / aggregation) |
| **Alerting** | Multi-channel delivery (Slack, Email, PagerDuty, Webhooks), token-bucket rate limiting |
| **SOAR Webhooks** | Inbound webhook integration for external SOAR platforms |
| **Vulnerability Scanner** | Port scanning, CVE detection, CVSS scoring, scan scheduling, false positive management |
| **Network Monitor** | Network flow collection, traffic analysis, anomaly detection |
| **Security Orchestrator** | Automation actions (block IP, isolate container), workflow dispatch |
| **Threat Intelligence** | IOC management, multi-source feed aggregation, MITRE ATT&CK mapping |
| **Forensics** | Evidence collection, chain of custody tracking, investigation checklists |
| **Dashboard** | Interactive stat cards with modal popups, live charts, real-time activity feed |
| **System Status** | Live platform health metrics across all services |
| **Authentication** | JWT-based auth with role-based access control (admin/analyst/viewer) |

---

## Tech Stack

| Component | Technology |
|-----------|------------|
| Frontend | React 18, TypeScript, Tailwind CSS, Recharts |
| API Gateway | nginx (reverse proxy) |
| Backend | FastAPI (Python 3.11+) |
| Database | PostgreSQL, TimescaleDB |
| Cache/PubSub | Redis |
| Containers | Docker, Docker Compose |

---

## Quick Start

```bash
# Clone
git clone https://github.com/glopez21/threat-pulse.git
cd threat-pulse

# Configure
cp .env.example .env
# Edit .env with your settings

# Start infrastructure
docker-compose up -d postgres redis timescaledb

# Start services
docker-compose up -d
```

---

## Services

| Service | Port | Purpose |
|---------|------|---------|
| `auth-service` | 8000 | JWT authentication, RBAC |
| `siem-app` | 8000 | Log ingestion, detection rules |
| `ueba-service` | 8000 | User behavior analytics |
| `correlation-service` | 8000 | Alert correlation engine |
| `alerting-service` | 8000 | Multi-channel notifications |
| `security-orchestrator` | 8000 | Automation, workflow dispatch |
| `vuln-scanner` | 8000 | Port scanning, CVE tracking |
| `network-monitor` | 8010 | Network flow analysis |
| `threat-intel` | 8000 | IOC management, feeds |
| `enrichment-service` | 8000 | GeoIP, DNS enrichment |
| `forensics-service` | 8000 | Evidence, chain of custody |
| `frontend` | 80 | React SPA + nginx proxy |

---

## Documentation

| Document | Description |
|----------|-------------|
| [docs/FEATURES.md](docs/FEATURES.md) | Complete feature reference |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | System design and service architecture |
| [docs/API.md](docs/API.md) | API endpoint reference |
| [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) | Development history and status |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Future plans and priorities |
| [docs/KNOWN_ISSUES.md](docs/KNOWN_ISSUES.md) | Known issues and workarounds |
| [CHANGELOG.md](CHANGELOG.md) | Version history |

---

## License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.
