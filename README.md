# ThreatPulse

### Unified Security Operations Center Platform

---

<div align="center">

**Comprehensive SOC platform combining incident response, SIEM, network monitoring, vulnerability scanning, threat intelligence, and automation capabilities.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Python](https://img.shields.io/badge/Python-3.11+-3776AB.svg)](https://www.python.org/)
[![React](https://img.shields.io/badge/React-18+-61DAFB.svg)](https://react.dev/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.104+-009688.svg)](https://fastapi.tiangolo.com/)

[Report Bug](https://github.com/glopez21/threat-pulse/issues) · [Request Feature](https://github.com/glopez21/threat-pulse/issues) · [Changelog](https://github.com/glopez21/threat-pulse/blob/main/CHANGELOG.md)

</div>

---

## Screenshots

<table>
  <tr>
    <td align="center"><b>Dashboard</b></td>
    <td align="center"><b>SIEM</b></td>
  </tr>
  <tr>
    <td><img src="screenshots/dashboard.png" alt="Dashboard" width="400"/></td>
    <td><img src="screenshots/siem.png" alt="SIEM" width="400"/></td>
  </tr>
  <tr>
    <td align="center"><b>Network Monitor</b></td>
    <td align="center"><b>Vulnerabilities</b></td>
  </tr>
  <tr>
    <td><img src="screenshots/network-monitor.png" alt="Network Monitor" width="400"/></td>
    <td><img src="screenshots/vulnerabilities.png" alt="Vulnerabilities" width="400"/></td>
  </tr>
  <tr>
    <td align="center"><b>Threat Intel</b></td>
    <td align="center"><b>Incidents</b></td>
  </tr>
  <tr>
    <td><img src="screenshots/threat-intel.png" alt="Threat Intel" width="400"/></td>
    <td><img src="screenshots/incidents.png" alt="Incidents" width="400"/></td>
  </tr>
</table>

---

## Key Capabilities

- **Authentication Service** - JWT-based auth with role-based access control
- **SIEM Dashboard** - Log aggregation, search, detection rules, and real-time alerting
- **Network Monitor** - Traffic analysis with anomaly detection
- **Vulnerability Scanner** - Automated security assessments
- **Threat Intelligence** - Integration with MISP and VirusTotal
- **Security Orchestrator** - AI/ML-powered automation with n8n workflows
- **Correlation Engine** — Multi-step attack correlation with preemptive C2 infrastructure detection (beaconing analysis, DGA, C2 framework signatures)
- **Enforcement Triggers** — Automated SOAR actions: IP blocking (iptables), container isolation (Docker), kill process, webhook dispatch

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────────────┐
│                           ThreatPulse                                   │
├─────────────────────────────────────────────────────────────────────────┤
│  Frontend (React) ──► Traefik Gateway ──► Auth Service (FastAPI)        │
│                              │                                           │
│  ┌───────────────────────────┼───────────────────────────────────┐      │
│  │  Incident   │   SIEM App   │  Network   │  Threat    │ Vuln  │      │
│  │  Response   │ (TimescaleDB) │  Monitor   │  Intel     │Scanner│      │
│  └───────────────────────────┴───────────────────────────────────┘      │
│                              │                                           │
│  ┌───────────────────────────┴───────────────────────────────────┐      │
│  │  Correlation Engine (enrichment + C2 detection + enforcement) │      │
│  │  ├─ Enrichment: GeoIP, DNS, threat intel lookup               │      │
│  │  ├─ C2 Detector: beaconing, DGA, framework signatures         │      │
│  │  └─ Enforcer: block IP, isolate container, webhooks           │      │
│  └───────────────────────────────────────────────────────────────┘      │
├─────────────────────────────────────────────────────────────────────────┤
│  Agents: threatpulse-agent (file/journald/docker collectors + queue)   │
├─────────────────────────────────────────────────────────────────────────┤
│  Infrastructure: PostgreSQL + TimescaleDB | Redis | Prometheus | Neo4j  │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## Tech Stack

| Component | Technology |
|------------|-------------|
| Frontend | React, TypeScript |
| API Gateway | Traefik |
| Auth | FastAPI, JWT |
| Database | PostgreSQL, TimescaleDB |
| Cache | Redis |
| Monitoring | Prometheus, Grafana |
| Orchestration | n8n |
| Rule Engine | Correlation Engine (MITRE ATT&CK mapping) |
| C2 Detection | Beaconing, DGA, framework signature analysis |
| Enforcement | iptables, Docker API, Slack/Teams webhooks |
| Data Enrichment | GeoIP (MaxMind), DNS, threat intel APIs |

---

## Quick Start

```bash
# Clone and configure
git clone <repo-url>
cd threat-pulse
cp .env.example .env

# Start services
docker-compose --profile core up -d
docker-compose --profile security up -d
```

---

## Services

| Profile | Services | Purpose |
|---------|----------|---------|
| `core` | Traefik, PostgreSQL, Redis | Infrastructure foundation |
| `security` | Wazuh, Falco, SIEM | Security operations |
| `monitoring` | Prometheus, Grafana | System monitoring |

---

## License

This project is licensed under the MIT License — see the [LICENSE](https://github.com/glopez21/threat-pulse/blob/main/LICENSE) file for details.

---

## Documentation

| Document | Description |
|----------|-------------|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | System design and architecture |
| [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) | Development history and current status |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Future plans and priorities |
| [docs/IMPLEMENTATION.md](docs/IMPLEMENTATION.md) | New module implementation specs |
| [docs/API.md](docs/API.md) | API endpoint reference |
| [docs/FEATURES.md](docs/FEATURES.md) | AI/ML feature documentation |

## Links

- **Repository**: [https://github.com/glopez21/threat-pulse](https://github.com/glopez21/threat-pulse)
- **Issues**: [https://github.com/glopez21/threat-pulse/issues](https://github.com/glopez21/threat-pulse/issues)
- **Changelog**: [CHANGELOG.md](https://github.com/glopez21/threat-pulse/blob/main/CHANGELOG.md)
