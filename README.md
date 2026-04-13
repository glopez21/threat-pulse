# ThreatPulse

### Unified Security Operations Center Platform

---

## Executive Summary

**ThreatPulse** is a comprehensive SOC platform combining incident response, SIEM, network monitoring, vulnerability scanning, threat intelligence, and automation capabilities in a single deployable application.

---

## Key Capabilities

- **Authentication Service** - JWT-based auth with role-based access control
- **SIEM Dashboard** - Log aggregation, search, detection rules, and real-time alerting
- **Network Monitor** - Traffic analysis with anomaly detection
- **Vulnerability Scanner** - Automated security assessments
- **Threat Intelligence** - Integration with MISP and VirusTotal
- **Security Orchestrator** - AI/ML-powered automation with n8n workflows

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                      ThreatPulse                           │
├─────────────────────────────────────────────────────────────────────┤
│  Frontend (React) ──► Traefik Gateway ──► Auth Service (FastAPI)    │
│                              │                                       │
│  ┌───────────────────────────┼───────────────────────────────────┐  │
│  │  Incident   │   SIEM App   │  Network   │  Threat    │ Vuln  │  │
│  │  Response   │ (TimescaleDB) │  Monitor   │  Intel     │Scanner│  │
│  └───────────────────────────┴───────────────────────────────────┘  │
├─────────────────────────────────────────────────────────────────────┤
│  Infrastructure: PostgreSQL + TimescaleDB | Redis | Prometheus     │
└─────────────────────────────────────────────────────────────────────┘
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

MIT License

---

See [notes.md](notes.md) for detailed documentation.