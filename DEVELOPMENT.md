# ThreatPulse - Development Documentation

This document details the complete development journey of the ThreatPulse platform, organized into progressive phases. Each phase builds upon the previous one, creating a comprehensive Security Operations Center platform.

---

## Table of Contents

1. [Phase 1: Infrastructure Foundation](#phase-1-infrastructure-foundation)
2. [Phase 2: Core Backend Services](#phase-2-core-backend-services)
3. [Phase 3: Frontend Development](#phase-3-frontend-development)
4. [Phase 4: API Gateway & Routing](#phase-4-api-gateway--routing)
5. [Phase 5: Remote Access Configuration](#phase-5-remote-access-configuration)
6. [Phase 6: Data Simulator Integration](#phase-6-data-simulator-integration)
7. [Phase 7: Package Management Migration](#phase-7-package-management-migration)
8. [Architecture Overview](#architecture-overview)

---

## Phase 1: Infrastructure Foundation

### Objectives
- Establish the core infrastructure using Docker Compose
- Set up database systems for persistent storage
- Configure caching layer for performance optimization

### Components Deployed

#### 1.1 PostgreSQL + TimescaleDB
Primary relational database with time-series capabilities for storing:
- Security events and logs
- Incident records
- Network flow data
- Threat intelligence indicators

```yaml
timescaledb:
  image: timescale/timescaledb:latest-pg15
  environment:
    POSTGRES_DB: cybersecops
    POSTGRES_USER: ${DB_USER}
    POSTGRES_PASSWORD: ${DB_PASSWORD}
  volumes:
    - timescale_data:/var/lib/postgresql/data
  ports:
    - "5433:5432"
```

#### 1.2 Redis Cache
In-memory data store for:
- Session management
- Real-time data caching
- Rate limiting
- Pub/Sub for real-time alerts

```yaml
redis:
  image: redis:7-alpine
  volumes:
    - redis_data:/data
  ports:
    - "6379:6379"
```

#### 1.3 Prometheus + Grafana Stack
Monitoring and observability:
- **Prometheus**: Metrics collection and alerting
- **Grafana**: Visualization dashboards
- **Node Exporter**: System metrics

### Outcomes
- ✅ Database connectivity established
- ✅ Redis caching operational
- ✅ Monitoring stack deployed
- ✅ Persistent volumes configured

---

## Phase 2: Core Backend Services

### Objectives
- Develop microservices for each security operations function
- Implement RESTful APIs using FastAPI
- Establish inter-service communication patterns

### Services Developed

#### 2.1 Authentication Service (`auth-service`)
**Purpose**: User authentication and authorization

**Key Features**:
- JWT-based authentication
- Role-based access control (RBAC)
- Session management with Redis
- User management APIs

**Technology Stack**:
- FastAPI
- SQLAlchemy ORM
- Passlib (password hashing)
- PyJWT

#### 2.2 SIEM Service (`siem-app`)
**Purpose**: Security Information and Event Management

**Key Features**:
- Log ingestion and normalization
- Real-time event correlation
- Detection rule engine
- Alert generation
- Log search and filtering

**Database Models**:
```python
class LogEntry(Base):
    __tablename__ = "log_entries"
    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime(timezone=True), nullable=False)
    level = Column(String(20), nullable=False)
    source_name = Column(String(100))
    message = Column(Text, nullable=False)
    normalized_data = Column(JSON)
    ip_address = Column(String(45))
    category = Column(String(50))
```

#### 2.3 Network Monitor (`network-monitor`)
**Purpose**: Network traffic analysis and flow monitoring

**Key Features**:
- Network flow collection
- Anomaly detection
- Traffic pattern analysis
- Bandwidth monitoring
- Connection tracking

#### 2.4 Incident Response (`incident-response`)
**Purpose**: Security incident management and tracking

**Key Features**:
- Incident lifecycle management
- Evidence collection
- Timeline tracking
- Assignment and escalation
- Resolution workflows

#### 2.5 Vulnerability Scanner (`vuln-scanner`)
**Purpose**: Vulnerability assessment and tracking

**Key Features**:
- Vulnerability database integration
- CVE tracking
- Risk scoring (CVSS)
- Remediation tracking
- Scan scheduling

#### 2.6 Threat Intelligence (`threat-intel`)
**Purpose**: Threat intelligence aggregation and correlation

**Key Features**:
- IOC (Indicator of Compromise) management
- Threat feed integration
- Reputation scoring
- Threat correlation
- MITRE ATT&CK mapping

#### 2.7 Security Orchestrator (`security-orchestrator`)
**Purpose**: AI/ML-powered security automation

**Key Features**:
- Anomaly detection using Isolation Forest
- Threat correlation engine
- Automated response playbooks
- ML model training and inference
- Security workflow orchestration

### Outcomes
- ✅ All microservices operational on port 8000
- ✅ RESTful APIs documented with OpenAPI/Swagger
- ✅ Database models migrated
- ✅ Health check endpoints implemented

---

## Phase 3: Frontend Development

### Objectives
- Create a modern, responsive web interface
- Implement real-time data visualization
- Build component-based architecture

### Frontend Stack

#### 3.1 Technology Choices
- **Framework**: React 18 + TypeScript
- **Styling**: Tailwind CSS
- **Build Tool**: Vite
- **State Management**: React Context + Hooks
- **HTTP Client**: Axios
- **Routing**: React Router v6

#### 3.2 Key Components

**Dashboard Layout**:
```typescript
// Main dashboard structure
<Sidebar>
  <Navigation />
</Sidebar>
<Main>
  <Header />
  <MetricsCards />
  <Charts />
  <RecentEvents />
</Main>
```

**Core Pages**:
- Dashboard (overview)
- SIEM (log viewer, alerts)
- Incidents (incident list, details)
- Network (flow visualization)
- Vulnerabilities (scans, findings)
- Threat Intel (IOCs, feeds)
- Orchestrator (playbooks, automation)
- Settings (configuration)

#### 3.3 Styling Architecture

**Tailwind Configuration**:
```javascript
// tailwind.config.js
module.exports = {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        cyber: {
          dark: "#0a0e17",
          primary: "#00ff88",
          secondary: "#00b8ff",
          accent: "#ff3366",
        },
      },
    },
  },
  plugins: [],
};
```

### PostCSS Configuration
**Critical Fix Applied**: Added missing `postcss.config.js` for Tailwind CSS compilation:
```javascript
export default {
  plugins: {
    tailwindcss: {},
    autoprefixer: {},
  },
};
```

### Outcomes
- ✅ Responsive dashboard interface
- ✅ Real-time data updates
- ✅ Dark theme with cyber aesthetics
- ✅ Component library established

---

## Phase 4: API Gateway & Routing

### Objectives
- Implement centralized API gateway
- Configure routing for all services
- Enable service discovery and load balancing

### Traefik Configuration

#### 4.1 Initial Setup
Deployed Traefik as reverse proxy/API gateway:

```yaml
traefik:
  image: traefik:latest
  command:
    - "--api.insecure=true"
    - "--providers.docker=true"
    - "--providers.docker.exposedbydefault=false"
    - "--entrypoints.web.address=:80"
  ports:
    - "80:80"
    - "8080:8080"
  volumes:
    - /var/run/docker.sock:/var/run/docker.sock:ro
```

#### 4.2 Service Labels Configuration
Each service configured with Traefik labels:

```yaml
labels:
  - "traefik.enable=true"
  - "traefik.http.routers.service.rule=Host(`service.localhost`)"
  - "traefik.http.services.service.loadbalancer.server.port=8000"
```

### Outcomes
- ✅ Centralized routing through Traefik
- ✅ Service discovery enabled
- ✅ Dashboard accessible at port 8080
- ✅ Individual services accessible via subdomains

---

## Phase 5: Remote Access Configuration

### Objectives
- Enable platform access from remote machines
- Transition from Host-based to PathPrefix-based routing
- Fix frontend build and compilation issues

### Problem Statement
The initial configuration used Host-based routing (`Host(\`service.localhost\`)`), which only worked on `localhost`. Remote machines accessing via IP address could not reach the services.

### Solution Implemented

#### 5.1 PathPrefix Routing Migration

Changed from Host-based routing:
```yaml
# Before
- "traefik.http.routers.siem.rule=Host(`siem.localhost`)"
```

To PathPrefix-based routing:
```yaml
# After
- "traefik.http.routers.siem.rule=PathPrefix(`/api/siem`)"
- "traefik.http.middlewares.siem-stripprefix.stripprefix.prefixes=/api/siem"
- "traefik.http.routers.siem.middlewares=siem-stripprefix"
```

#### 5.2 Frontend Environment Updates

Updated environment variables to use relative paths:
```yaml
frontend:
  environment:
    VITE_API_URL: ""
    VITE_AUTH_URL: "/api/auth"
    VITE_SIEM_URL: "/api/siem"
    VITE_NETWORK_URL: "/api/network"
    # ... other services
```

#### 5.3 Frontend nginx Configuration

Enabled any hostname access:
```nginx
server {
    listen 80;
    server_name _;  # Changed from 'localhost'
    
    location /api/ {
        proxy_pass http://traefik;  # No trailing slash to preserve path
        # ... proxy headers
    }
}
```

#### 5.4 Traefik Version Upgrade

**Issue**: Traefik v2.10 incompatible with newer Docker API

**Solution**: Upgraded to `traefik:latest`
```yaml
traefik:
  image: traefik:latest
```

#### 5.5 Frontend Build Fix

**Issue**: CSS not loading - Tailwind directives not compiled

**Root Cause**: Missing PostCSS configuration

**Solution**: Created `postcss.config.js`:
```javascript
export default {
  plugins: {
    tailwindcss: {},
    autoprefixer: {},
  },
};
```

### Routing Structure After Migration

| Service | External Path | Internal Path |
|---------|--------------|---------------|
| Frontend | `/` | `/` |
| Auth | `/api/auth/*` | `/*` |
| SIEM | `/api/siem/*` | `/*` |
| Network | `/api/network/*` | `/*` |
| Incident | `/api/incident/*` | `/*` |
| Vulnerability | `/api/vuln/*` | `/*` |
| Orchestrator | `/api/orchestrator/*` | `/*` |
| Threat Intel | `/api/threatintel/*` | `/*` |
| Grafana | `/api/grafana/*` | `/*` |
| Prometheus | `/api/prometheus/*` | `/*` |
| n8n | `/api/n8n/*` | `/*` |

### Outcomes
- ✅ Remote access via IP address enabled
- ✅ PathPrefix routing operational for all services
- ✅ Frontend CSS properly compiled
- ✅ Traefik compatibility with Docker resolved

---

## Phase 6: Data Simulator Integration

### Objectives
- Integrate existing simulator with platform
- Fix connectivity and routing issues
- Enable realistic security data generation

### Initial Issues Encountered

#### 6.1 Syntax Errors
**Issue**: `else300` instead of `else 300` in `main.py`

**Solution**:
```python
# Before
duration = int(duration) if duration else300

# After
duration = int(duration) if duration else 300
```

#### 6.2 Non-Interactive Mode for Docker
**Issue**: Simulator expected interactive input in Docker

**Solution**: Added environment variable-based execution:
```python
async def run_non_interactive():
    """Run simulator in non-interactive mode using environment variables"""
    api_url = os.environ.get("API_URL", "http://traefik")
    simulation_rate = float(os.environ.get("SIMULATION_RATE", "1.0"))
    enable_attacks = os.environ.get("ENABLE_ATTACKS", "true").lower() == "true"
    attack_frequency = os.environ.get("ATTACK_FREQUENCY", "medium")
    # ... start data generation
```

#### 6.3 URL Path Mismatch
**Issue**: Simulator using old routing paths

**Before**: `http://localhost/api/siem/logs`
**After**: `http://traefik/api/siem/api/v1/logs`

The path now includes the full route:
- `/api/siem` → Traefik strips this prefix
- `/api/v1/logs` → SIEM service receives this

**Solution**: Updated `data_generator.py`:
```python
def get_endpoints():
    return {
        "incident": f"{BASE_URL}/api/incident/api/v1/incidents",
        "siem": f"{BASE_URL}/api/siem/api/v1/logs",
        "network": f"{BASE_URL}/api/network/api/v1/flows",
        "vuln": f"{BASE_URL}/api/vuln/api/v1/vulnerabilities",
        "threatintel": f"{BASE_URL}/api/threatintel/api/v1/entries",
    }
```

#### 6.4 SIEM Service Bug Fixes

**Issue 1**: SQLAlchemy relationship mismatch
```python
# Before
class LogSource(Base):
    logs = relationship("LogEntry", back_populates="source")  # Wrong

# After
class LogSource(Base):
    logs = relationship("LogEntry", back_populates="log_source")  # Correct
```

**Issue 2**: Field name inconsistency
```python
# Model uses source_name, code used source
log = LogEntry(source_name=log_data.source)  # Fixed field name
```

**Issue 3**: Missing property for schema compatibility
```python
class LogEntry(Base):
    @property
    def source(self):
        return self.source_name  # Alias for Pydantic schema
```

### Docker Configuration

```yaml
simulator:
  build:
    context: ./simulator
    dockerfile: Dockerfile
  environment:
    API_URL: http://traefik
    SIMULATION_RATE: "1.0"
    ENABLE_ATTACKS: "true"
    ATTACK_FREQUENCY: "medium"
  networks:
    - cybersecops-net
  profiles:
    - simulator
```

### Outcomes
- ✅ Simulator runs non-interactively in Docker
- ✅ Data flows to all backend services
- ✅ Attack scenarios generate realistic traffic
- ✅ SIEM receives and stores security events

---

## Phase 7: Package Management Migration

### Objectives
- Standardize Python package management across all services
- Improve build speed with `uv`
- Establish project-wide configuration

### What is `uv`?

`uv` is an extremely fast Python package installer and resolver written in Rust. It replaces `pip` and provides:
- 10-100x faster installation
- Automatic virtual environment management
- Lock file support for reproducibility
- Compatible with `requirements.txt`

### Migration Implementation

#### 7.1 Dockerfile Updates

**Before** (pip):
```dockerfile
FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
```

**After** (uv):
```dockerfile
FROM python:3.11-slim
WORKDIR /app

RUN pip install --no-cache-dir uv

COPY requirements.txt .
RUN uv pip install --system --no-cache -r requirements.txt

COPY . .

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
```

#### 7.2 Services Updated

All Python-based services migrated:
- `backend/auth-service`
- `backend/siem-app`
- `backend/incident-response`
- `backend/network-monitor`
- `backend/vuln-scanner`
- `backend/security-orchestrator`
- `threat-intel`
- `simulator`

#### 7.3 Root pyproject.toml

Created project-level configuration:
```toml
[project]
name = "cybersecops-platform"
version = "1.0.0"
description = "Comprehensive Security Operations Center platform"
requires-python = ">=3.11"

[tool.uv]
dev-dependencies = [
    "pytest>=7.0.0",
    "pytest-asyncio>=0.21.0",
    "black>=23.0.0",
    "ruff>=0.1.0",
    "mypy>=1.0.0",
]

[tool.ruff]
line-length = 100
target-version = "py311"

[tool.black]
line-length = 100
target-version = ["py311"]
```

### Benefits Achieved

| Metric | pip | uv |
|--------|-----|-----|
| Install time | ~30s | ~2s |
| CI/CD cache efficiency | Moderate | Excellent |
| Dependency resolution | Sequential | Parallel |

### Outcomes
- ✅ All services use `uv` for dependency installation
- ✅ Build time reduced by ~90%
- ✅ Consistent packaging across services
- ✅ Development tooling configuration established

---

## Architecture Overview

### Final System Architecture

```
                                    ┌─────────────────────────────────────┐
                                    │           TRAEFIK GATEWAY           │
                                    │          (Port 80/8080)             │
                                    └──────────────┬──────────────────────┘
                                                   │
                    ┌──────────────────────────────┼──────────────────────────────┐
                    │                              │                              │
                    ▼                              ▼                              ▼
           ┌────────────────┐           ┌────────────────┐             ┌────────────────┐
           │    Frontend     │           │   API Routes   │             │   Dashboard    │
           │   (React/Vite)  │           │  (PathPrefix)  │             │  (Port 8080)   │
           └────────────────┘           └───────┬────────┘             └────────────────┘
                                                │
                    ┌───────────────────────────┼───────────────────────────┐
                    │                           │                           │
                    ▼                           ▼                           ▼
        ┌───────────────────┐       ┌───────────────────┐       ┌───────────────────┐
        │ /api/auth/*       │       │ /api/siem/*       │       │ /api/incident/*   │
        │ Auth Service      │       │ SIEM Service     │       │ Incident Service  │
        │ (Port 8000)       │       │ (Port 8000)      │       │ (Port 8000)       │
        └───────────────────┘       └───────────────────┘       └───────────────────┘
                    │                           │                           │
                    └───────────────────────────┼───────────────────────────┘
                                                │
                    ┌───────────────────────────┼───────────────────────────┐
                    │                           │                           │
                    ▼                           ▼                           ▼
        ┌───────────────────┐       ┌───────────────────┐       ┌───────────────────┐
        │ /api/network/*    │       │ /api/vuln/*      │       │ /api/orchestrator/*│
        │ Network Monitor   │       │ Vuln Scanner     │       │ Orchestrator      │
        │ (Port 8000)       │       │ (Port 8000)      │       │ (Port 8000)       │
        └───────────────────┘       └───────────────────┘       └───────────────────┘
                    │                           │                           │
                    └───────────────────────────┼───────────────────────────┘
                                                │
                    ┌───────────────────────────┴───────────────────────────┐
                    │                                                       │
                    ▼                                                       ▼
        ┌───────────────────┐                                   ┌───────────────────┐
        │   PostgreSQL +    │                                   │      Redis        │
        │   TimescaleDB     │                                   │    (Port 6379)    │
        │   (Port 5432/5433)│                                   └───────────────────┘
        └───────────────────┘
                    │
                    └──────────────────────────────────────────────────────────┐
                                                                               │
                    ┌──────────────────────────────────────────────────────────┘
                    │
                    ▼
        ┌───────────────────┐       ┌───────────────────┐       ┌───────────────────┐
        │   Prometheus      │       │     Grafana       │       │   Node Exporter   │
        │   (Port 9090)     │       │   (Port 3000)     │       │   (Port 9100)     │
        └───────────────────┘       └───────────────────┘       └───────────────────┘
```

### Data Flow

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│  Simulator  │────▶│   Traefik   │────▶│   Service   │────▶│  Database   │
│ (Data Gen)  │     │  (Gateway)  │     │  (FastAPI)  │     │(TimescaleDB)│
└─────────────┘     └─────────────┘     └─────────────┘     └─────────────┘
       │                  │                    │                    │
       │                  │                    │                    │
       └──────────────────┴────────────────────┴────────────────────┘
                                    │
                                    ▼
                          ┌─────────────────┐
                          │     Frontend    │
                          │  (Dashboard)    │
                          └─────────────────┘
```

---

## Access Guide

### Local Access
- **Dashboard**: `http://localhost`
- **Traefik Dashboard**: `http://localhost:8080`
- **Grafana**: `http://localhost:3000`

### Remote Access
- **Dashboard**: `http://<machine-ip>`
- **API Endpoints**: `http://<machine-ip>/api/<service>`

### API Endpoints

| Service | Endpoint | Description |
|---------|----------|-------------|
| Auth | `/api/auth/api/v1/*` | Authentication APIs |
| SIEM | `/api/siem/api/v1/*` | Log management |
| Incident | `/api/incident/api/v1/*` | Incident tracking |
| Network | `/api/network/api/v1/*` | Network flows |
| Vulnerability | `/api/vuln/api/v1/*` | Vulnerability data |
| Orchestrator | `/api/orchestrator/api/v1/*` | Automation |
| Threat Intel | `/api/threatintel/api/v1/*` | IOC data |

---

## Development Commands

### Start Platform
```bash
# Start core services
docker compose up -d

# Start with simulator
docker compose --profile simulator up -d

# Rebuild all services
docker compose up -d --build
```

### View Logs
```bash
# All services
docker compose logs -f

# Specific service
docker compose logs -f siem-app

# Simulator
docker logs cybersecops-platform-simulator-1 -f
```

### Development with uv
```bash
# Install dependencies locally
uv pip install -r requirements.txt

# Install with dev dependencies
uv pip install -e ".[dev]"

# Run linter
ruff check .

# Format code
black .

# Type check
mypy .
```

---

## Troubleshooting

### CSS Not Loading
**Cause**: Missing PostCSS configuration for Tailwind CSS

**Solution**:
```bash
# Ensure postcss.config.js exists in frontend/
docker compose up -d --build frontend
```

### Simulator Connection Errors
**Cause**: Wrong API paths or Traefik not resolving

**Solution**:
```bash
# Verify Traefik is running
docker compose ps traefik

# Check simulator logs
docker logs cybersecops-platform-simulator-1
```

### Remote Access Not Working
**Cause**: Frontend nginx configured for localhost only

**Solution**:
```nginx
# frontend/nginx.conf
server {
    listen 80;
    server_name _;  # Accept any hostname
}
```

### Traefik Docker API Errors
**Cause**: Traefik version incompatible with Docker API

**Solution**:
```yaml
# Use latest Traefik
traefik:
  image: traefik:latest
```

---

## Future Enhancements

1. **Authentication**: Implement OAuth2/OIDC integration
2. **WebSocket**: Enable real-time event streaming
3. **TLS/SSL**: Add HTTPS support with Let's Encrypt
4. **Scaling**: Add horizontal scaling with Docker Swarm/Kubernetes
5. **ML Models**: Enhance anomaly detection with more sophisticated models
6. **Integrations**: Add external threat feed APIs
7. **Playbooks**: Expand n8n automation workflows
8. **Alerting**: Implement PagerDuty/Slack alerts

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development guidelines.

## License

MIT License - See [LICENSE](LICENSE) for details.