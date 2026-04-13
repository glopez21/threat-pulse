# Changelog

All notable changes to ThreatPulse will be documented in this file.

For detailed development documentation, see [DEVELOPMENT.md](DEVELOPMENT.md).

## [Unreleased]

## [2026-04-11]

### Changed

#### Package Management - UV Migration
- **All Python Services**: Migrated from `pip` to `uv` for faster dependency installation
- **Dockerfiles**: Updated all backend services, simulator, and threat-intel to use `uv pip install --system`
- **pyproject.toml**: Added root-level project configuration with dev dependencies

#### Remote Access Configuration
- **Traefik Routing**: Changed from Host-based routing (`Host(\`service.localhost\`)`) to PathPrefix-based routing (`PathPrefix(\`/api/service\`)`) to enable remote access via IP address
- **Frontend Environment Variables**: Updated to use relative paths (e.g., `/api/auth` instead of `http://auth.localhost`)
- **Frontend nginx.conf**: Changed `server_name` from `localhost` to `_` to accept connections from any hostname, added resolver for Docker DNS
- **Traefik Version**: Upgraded from `traefik:v2.10` to `traefik:latest` for Docker API compatibility
- **Frontend Routing Priority**: Set explicit priority (1) for catch-all frontend router

### Fixed

#### Frontend Build
- **PostCSS Config**: Added missing `postcss.config.js` file required for Tailwind CSS compilation
- **Tailwind CSS**: CSS now properly compiles from `@tailwind` directives to utility classes

#### Simulator (Docker)
- **Non-interactive Mode**: Added support for running simulator in Docker without interactive input
- **Syntax Error**: Fixed `else300` → `else 300` in `main.py`
- **API Endpoints**: Updated endpoints to match Traefik PathPrefix routing (`/api/siem/api/v1/logs`, `/api/network/api/v1/flows`, etc.)
- **BASE_URL Updates**: Added `set_base_url()` function to dynamically update API endpoints
- **Python Unbuffered**: Added `-u` flag for real-time log output in Docker

#### SIEM Service
- **SQLAlchemy Relationship**: Fixed `back_populates="source"` → `back_populates="log_source"` in `LogSource` model
- **Field References**: Fixed `source` → `source_name` throughout `logs.py` API
- **Property Alias**: Added `source` property to `LogEntry` model for schema compatibility

### Architecture Notes

#### PathPrefix Routing Structure
All services are now accessible via path-based routes:

| Service | Route | Description |
|---------|-------|-------------|
| Frontend | `/` | Main dashboard (catch-all) |
| Auth | `/api/auth/*` | Authentication service |
| SIEM | `/api/siem/*` | SIEM/log management |
| Incident | `/api/incident/*` | Incident response |
| Network | `/api/network/*` | Network monitoring |
| Vulnerability | `/api/vuln/*` | Vulnerability scanner |
| Orchestrator | `/api/orchestrator/*` | Security orchestrator |
| Threat Intel | `/api/threatintel/*` | Threat intelligence |
| Grafana | `/api/grafana/*` | Metrics dashboards |
| Prometheus | `/api/prometheus/*` | Metrics collection |
| n8n | `/api/n8n/*` | Workflow automation |
| Traefik | `/api/traefik/*` | API gateway dashboard |

#### Access Methods
- **Local**: `http://localhost` or `http://localhost:80`
- **Remote**: `http://<machine-ip>` or `http://<machine-ip>:80`
- **Traefik Dashboard**: `http://<machine-ip>:8080`

#### Environment Variables for Simulator
```yaml
API_URL: http://traefik
SIMULATION_RATE: "1.0"
ENABLE_ATTACKS: "true"
ATTACK_FREQUENCY: "medium"  # low, medium, or high
```

## [Initial Release]

### Added
- Core services: Auth, SIEM, Incident Response, Network Monitor, Vulnerability Scanner
- Security Orchestrator with AI/ML capabilities
- Threat Intelligence integration
- n8n workflow automation
- Data Simulator for practice
- Prometheus + Grafana monitoring stack
- React/TypeScript frontend with Tailwind CSS
- FastAPI backend services
- PostgreSQL + TimescaleDB for data storage
- Redis for caching