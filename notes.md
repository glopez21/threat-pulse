# ThreatPulse

A comprehensive, unified Security Operations Center (SOC) platform combining incident response, SIEM, network monitoring, vulnerability scanning, threat intelligence, and automation capabilities in a single deployable application.

## Architecture

```ini
┌─────────────────────────────────────────────────────────────────────┐
│                         ThreatPulse                        │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│  ┌─────────────┐    ┌──────────────┐    ┌─────────────────────┐     │
│  │  Frontend   │    │   Traefik    │    │   Auth Service      │     │
│  │  (React/TS) │◄──►│  API Gateway │◄──►│   (FastAPI/JWT)     │     │
│  └─────────────┘    └──────────────┘    └─────────────────────┘     │
│         │                   │                       │               │
│         │                   │                       │               │
│         ▼                   ▼                       ▼               │
│  ┌─────────────┐    ┌──────────────┐    ┌─────────────────────┐     │
│  │ Incident    │    │   SIEM App   │    │  Network Monitor    │     │
│  │ Response    │    │ (TimescaleDB)│    │  (Traffic Analysis) │     │
│  └─────────────┘    └──────────────┘    └─────────────────────┘     │
│         │                    │                    │                 │
│         ▼                    ▼                    ▼                 │
│  ┌─────────────┐    ┌──────────────┐    ┌─────────────────────┐     │
│  │ Vulnerability│   │ Threat Intel │    │ Security Orchestr.  │     │
│  │ Scanner     │    │  (MISP/VT)   │    │   (AI/ML + n8n)     │     │
│  └─────────────┘    └──────────────┘    └─────────────────────┘     │
│                                                                     │
├─────────────────────────────────────────────────────────────────────┤
│                        Data Simulator (Optional)                    │
│  ┌──────────────────────────────────────────────────────────────┐   │
│  │  Normal Traffic │ Attack Scenarios │ Mixed Mode │ Burst Mode │   │
│  └──────────────────────────────────────────────────────────────┘   │
├─────────────────────────────────────────────────────────────────────┤
│                      Infrastructure Services                        │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────────┐   │
│  │  PostgreSQL  │  │    Redis     │  │  Prometheus + Grafana    │   │
│  │  +TimescaleDB│  │   (Cache)    │  │    (Monitoring)          │   │
│  └──────────────┘  └──────────────┘  └──────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────┘

```

## Features

### Core Services

- **🔐 Auth Service** - JWT-based authentication with role-based access control
- **📊 SIEM** - Log aggregation,search, detection rules, and alerting
- **🚨 Incident Response** - Incident management, playbooks, evidence collection
- **📡 Network Monitor** - Traffic analysis, IDS, port scan detection
- **🔍 Vulnerability Scanner** - Automated vulnerability assessment
- **🧠 Security Orchestrator** - AI/ML-powered security analysis with Ollama integration
- **🌐 Threat Intelligence** - MISP, VirusTotal, ThreatFox integration

### 🤖 AI/ML Capabilities (NEW)

The platform now includes advanced AI/ML features for intelligent security analysis:

#### Anomaly Detection Engine

- **Network Traffic Analysis** - Detect unusual patterns (data exfiltration, port scanning, lateral movement)
- **User Behavior Analytics** - Identify abnormal user activities (off-hours access, credential misuse)
- **Process Monitoring** - Detect suspicious process execution patterns
- **Unsupervised Learning** - Train baselines on normal traffic, detect deviations
- **Real-time Scoring** - Anomaly scores with confidence levels and recommendations

```python
from models.anomaly_detector import AnomalyDetector

detector = AnomalyDetector()
detector.train_network_baseline(normal_traffic)
result = detector.detect_network_anomaly(new_traffic)
# Returns: is_anomaly, risk_level, confidence, anomaly_types, recommendations

```

#### Threat Intelligence Correlator

- **Multi-source Enrichment** - VirusTotal, AbuseIPDB, MISP, OTX, Hybrid Analysis
- **Observable Types** - IPs, domains, hashes, URLs auto-detected
- **Async Queries** - Concurrent enrichment withRedis caching
- **Confidence Scoring** - Aggregated confidence from multiple sources
- **Malware Attribution** - Identify threat actors, campaigns, malware families

```python
from threat_intel.threat_correlator import ThreatIntelligenceCorrelator

async with ThreatIntelligenceCorrelator() as correlator:
    result = await correlator.enrich('192.168.1.100')
# Returns: malicious status, confidence, threats, recommendations

```

#### Incident Classifier

- **Auto-categorization** - 12 incident categories (malware, phishing, ransomware, APT, etc.)
- **NLP-powered** - Uses machine learning on incident descriptions
- **Severity Assessment** - Automatic severity and priority calculation
- **Playbook Recommendation** - Suggests appropriate response playbooks
- **Dual Classification** - Keyword matching + ML for accuracy

```python
from app.services.incident_classifier import IncidentClassifier

classifier = IncidentClassifier()
result = classifier.classify({
    'title': 'Ransomware attack detected',
    'description': 'Files encrypted with .locked extension'
})
# Returns: category, severity, priority, playbook, estimated_resolution_time

```

See [docs/FEATURES.md](docs/FEATURES.md) for detailed usage instructions.

### Infrastructure

- **API Gateway** - Traefik for routing and load balancing
- **Time-series DB** - TimescaleDB for efficient log storage
- **Cache** - Redis for sessions and caching
- **Workflows** - n8n for automation workflows
- **Monitoring** - Prometheus + Grafana stack
- **Data Simulator** - Generate realistic security events for practice
- **Container Monitor** - Docker container management and monitoring

### 🚀 Platform Enhancements (2024)

#### New Features Added

##### Container Management (`/containers`)
- **Docker Integration** - Monitor and manage Docker containers
- **Real-time Stats** - CPU, memory, network I/O monitoring
- **Container Actions** - Start, stop, pause, restart containers
- **Custom Containers** - Add custom applications for monitoring
- **Container Health** - Dashboard widget showing container status
- **Backend Service** - `container-monitor` FastAPI service

##### Frontend Improvements
- **New Pages**: System Status, Activity Log, Containers
- **Global Search** - Search bar in header for quick navigation
- **Quick Actions** - Dashboard buttons for common tasks (Create Incident, Run Scan, View Alerts)
- **System Status Indicator** - Shows platform health in header
- **New Branding**: Updated to "ThreatPulse" with tagline "Real-time Threat Intelligence. Security Operations, Simplified."

##### Navigation Updates
- Reordered sidebar: Dashboard → System Status → Containers → Activity Log → Incidents → ...

#### SSL/HTTPS Setup (Cloudflare)
- Traefik configured with Let's Encrypt via Cloudflare DNS challenge
- Domain: dev.4rk3.io (configurable)
- See [docs/TRAEFIK-SSL.md](docs/TRAEFIK-SSL.md) for setup instructions

### Enhancement Roadmap (In Progress)

| Feature | Status | Description |
|---------|--------|-------------|
| Incidents | In Progress | SLA tracking, escalation rules, auto-assignment |
| SIEM | In Progress | Custom detection rules, log parsing, alert filtering |
| Network | In Progress | Packet capture, intrusion detection, traffic graphs |
| Threat Intel | In Progress | More feeds (AbuseIPDB, OTX), automatic IOC blocking |
| Playbooks | In Progress | More automation templates, integrations |

## Quick Start

### Prerequisites

- Docker & Docker Compose
- 8GB+ RAM recommended
- **Python 3.10+** (for AI/ML features)
- **Optional**: Ollama forlocal LLM inference
- **Optional**: Redis for threat intelligence caching

#### AI/ML Requirements

For advanced AI/ML features, install additional dependencies:

```bash
# Core ML libraries
pip install scikit-learn pandas numpy joblib

# Async support
pip install aiohttp redis

# Environment variables (for threat intel)
export VIRUSTOTAL_API_KEY=your_key_here
export ABUSEIPDB_API_KEY=your_key_here
export OTX_API_KEY=your_key_here

```

### Run the Platform

```bash
# Clone the repository (if not already)
cd /home/w01f/projects/threat-pulse

# Copy environment file
cp .env.example .env

# Start all services
docker-compose up -d

# Check status
docker-compose ps

# View logs
docker-compose logs -f

```

### Access the Services

The platform uses PathPrefix-based routing, allowing access from both localhost and remote machines.

| Service | URL | Description |
|---------|-----|-------------|
| Frontend | `http://<host>/` | Main dashboard (catch-all) |
| Auth API | `http://<host>/api/auth/*` | Authentication service |
| SIEM API | `http://<host>/api/siem/*` | SIEM/log management |
| Incident API | `http://<host>/api/incident/*` | Incident response |
| Network API | `http://<host>/api/network/*` | Network monitoring |
| Vulnerability API | `http://<host>/api/vuln/*` | Vulnerability scanner |
| Orchestrator API | `http://<host>/api/orchestrator/*` | Security orchestrator |
| Threat Intel | `http://<host>/api/threatintel/*` | Threat intelligence |
| Grafana | `http://<host>:3000` or `http://<host>/api/grafana/` | Metrics dashboards |
| Prometheus | `http://<host>:9090` | Metrics collection |
| n8n | `http://<host>:5678` | Workflow automation |
| Traefik Dashboard | `http://<host>:8080` | API gateway dashboard |

**Access examples:**
- Local machine: `http://localhost` or `http://localhost:80`
- Remote machine: `http://192.168.1.100` (replace with your machine's IP)
- Network access: Accessible from any machine on the same network

### Default Credentials

| Service | Username | Password |
|---------|----------|----------|
| Frontend | admin | admin |
| Grafana | admin | admin |

### Run with Simulator (For Practice)

```bash
# Start platform with simulator
docker-compose --profile simulator up -d

# Or run simulator locally for more control
cd simulator
pip install -r requirements.txt
python main.py

```

## Data Simulator

The platform includes a comprehensive data simulator for generating realistic security events for practice:

### Simulator Features

- **Normal Traffic**: Steady flow of firewall logs, auth events, DNS queries
- **Network Flows**: Simulated traffic patterns with occasional anomalies
- **Attack Scenarios**: Realistic attack patterns including:
   - Port Scanning
   - SSH Brute Force
   - DDoS Attacks
   - Data Exfiltration
   - Malware C2 Communication

### Using the Simulator

**Docker (Recommended):**
```bash
# Start with simulator
docker compose --profile simulator up -d

# View simulator logs
docker logs threat-pulse-simulator-1 -f
```

**Local (Interactive):**
```bash
cd simulator
pip install -r requirements.txt
python main.py
```

**Command Line Options:**
```bash
cd simulator

# Normal traffic at 5x speed
python data_generator.py --rate 5.0

# Specific attack scenario
python attack_scenarios.py --scenario portscan
python attack_scenarios.py --scenario bruteforce
python attack_scenarios.py --scenario ddos
python attack_scenarios.py --scenario exfil
python attack_scenarios.py --scenario c2

# Run all attacks sequentially
python attack_scenarios.py --scenario all

# Or use the shell script
./run.sh

```

### Docker Environment Variables

The simulator supports these environment variables in `docker-compose.yml`:

| Variable | Default | Description |
|----------|---------|-------------|
| `API_URL` | `http://traefik` | Target API endpoint |
| `SIMULATION_RATE` | `1.0` | Event generation rate multiplier |
| `ENABLE_ATTACKS` | `true` | Enable random attack injection |
| `ATTACK_FREQUENCY` | `medium` | Attack frequency (`low`, `medium`, `high`) |

### Attack Scenarios

| Scenario | Description | Duration |
|----------|-------------|----------|
| `portscan` | TCP port scan (1-1024) | ~2 min |
| `bruteforce` | SSH brute force (100 attempts) | ~1 min |
| `ddos` | Simulated DDoS flood | ~30 sec |
| `exfil` | Data exfiltration | ~30 sec |
| `c2` | Malware C2 beaconing | ~2 min |

### Simulation Modes

1. **Normal Mode** - Steady traffic at configurable rate
2. **Attack Mode** - Specific attack scenarios on demand
3. **Mixed Mode** - Normal traffic with random attack injection
4. **Burst Mode** - High-volume event generation for stress testing

## Directory Structure

```ini
threat-pulse/
├── docker-compose.yml          # Main orchestration file
├── .env.example                # Environment configuration template
├── start.sh                    # Quick start script
├── frontend/                   # React/TypeScript frontend
│   ├── src/
│   │   ├── components/         # Reusable UI components
│   │   ├── pages/              # Page components
│   │   ├── stores/             # Zustand state management
│   │   ├── lib/                # API client and utilities
│   │   └── types/              # TypeScript types
│   ├── package.json
│   ├── vite.config.ts
│   └── Dockerfile
├── backend/
│   ├── auth-service/           # Authentication service
│   ├── incident-response/      # Incident management
│   ├── network-monitor/         # Network monitoring
│   ├── siem-app/               # SIEM/log management
│   ├── vuln-scanner/           # Vulnerability scanning
│   ├── security-automation/    # Automation scripts
│   └── security-orchestrator/  # AI orchestrator
├── threat-intel/               # Threat intelligence service
├── simulator/                  # Data & attack simulator
│   ├── data_generator.py       # Normal traffic generator
│   ├── attack_scenarios.py     # Attack simulations
│   ├── main.py                 # Interactive CLI
│   └── run.sh                  # Shell runner
├── monitoring/
│   ├── prometheus/             # Prometheus configuration
│   ├── alertmanager/           # Alert routing
│   └── grafana/                # Grafana dashboards
├── automation/
│   └── n8n/                    # Workflow definitions
├── tools/                      # Standalone security tools
│   ├── network-scanner/        # Go/Python network scanner
│   └── password-tools/         # Password utilities
└── docs/                       # Documentation

```

## API Endpoints

### Auth Service (port 8000)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/auth/login` | POST | User login |
| `/api/auth/register` | POST | User registration |
| `/api/auth/me` | GET | Current user |

### Incident Response (port 8000)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/incidents` | GET | List incidents |
| `/api/incidents` | POST | Create incident |
| `/api/incidents/{id}` | GET | Get incident |
| `/api/incidents/{id}/status` | PATCH | Update status |
| `/api/playbooks` | GET | List playbooks |
| `/api/playbooks/{id}/execute` | POST | Execute playbook |

### SIEM App (port 8000)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/siem/logs` | GET | Search logs |
| `/api/siem/logs` | POST | Ingest log |
| `/api/siem/alerts` | GET | List alerts |
| `/api/siem/rules` | GET/POST | Detection rules |

### Network Monitor (port 8000)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/network/flows` | GET | Network flows |
| `/api/network/stats` | GET | Traffic stats |
| `/api/network/alerts` | GET | IDS alerts |

### Threat Intel (port 8000)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/threatintel/entries` | GET | List IOC entries |
| `/api/threatintel/lookup/{ioc}` | GET | Lookup IOC |
| `/api/threatintel/stats` | GET | Statistics |

### Container Monitor (port 8008)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/container/containers` | GET | List all containers |
| `/api/container/containers` | POST | Add custom container |
| `/api/container/containers/{id}` | GET | Get container details |
| `/api/container/containers/{id}/stats` | GET | Get container stats |
| `/api/container/containers/{id}/start` | POST | Start container |
| `/api/container/containers/{id}/stop` | POST | Stop container |
| `/api/container/containers/{id}/restart` | POST | Restart container |
| `/api/container/stats` | GET | Container statistics |

## Development

### Run Frontend in Dev Mode

```bash
cd frontend
npm install
npm run dev

```

**Note:** Tailwind CSS requires PostCSS for compilation. The `postcss.config.js` file must be present. If styles aren't loading, ensure PostCSS is configured:

```javascript
// frontend/postcss.config.js
export default {
  plugins: {
    tailwindcss: {},
    autoprefixer: {},
  },
}

```

### Run Backend Services Locally

```bash
# Auth service
cd backend/auth-service
pip install -r requirements.txt
uvicorn app.main:app --reload

# SIEM app
cd backend/siem-app
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8001

```

## Configuration

### Environment Variables

See `.env.example` for all configurable options:

```bash
# Database
DB_PASSWORD=threatpulse123
SIEM_DB_PASSWORD=siem123

# Auth
JWT_SECRET=supersecretjwtkey123

# Grafana
GRAFANA_PASSWORD=admin

# n8n
N8N_ENCRYPTION_KEY=n8nencryptionkey123

# Threat Intelligence APIs (Optional)
MISP_URL=
MISP_KEY=
VIRUSTOTAL_API_KEY=
THREATFOX_API=

# Ollama (for AI features)
OLLAMA_HOST=http://localhost:11434

# Cloudflare DNS (for SSL)
CF_API_EMAIL=your_email@domain.com
CLOUDFLARE_API_TOKEN=your_token_here
CLOUDFLARE_DOMAIN=yourdomain.com
```

### Quick Start Script

Use the included start script for easy setup:

```bash
# Start without simulator
./start.sh

# Start with simulator
./start.sh --with-simulator

```

### Adding New Services

1. Create service in `backend/` or `threat-intel/`
2. Add Dockerfile
3. Add to `docker-compose.yml`
4. Configure Traefik labels for routing
5. Add Prometheus metrics endpoint

## Using the Simulator for Practice

### Getting Started

1. **Start the platform** (with or without simulator):

```bash
# Option 1: Start platform only
docker-compose up -d

# Option 2: Start with simulator
docker-compose --profile simulator up -d

# Option 3: Use start script
./start.sh --with-simulator

```

2. **Access the dashboard**: http://localhost (admin/admin)

3. **Run the simulator** (if running locally):

```bash
cd simulator
pip install -r requirements.txt
python main.py

```

### Simulator Workflow

```ini
┌─────────────────────────────────────────────────────────────┐
│                    Data Simulator                            │
├─────────────────────────────────────────────────────────────┤
│                                                              │
│  ┌──────────────┐     ┌──────────────┐     ┌─────────────┐ │
│  │   Normal     │     │   Attack     │     │   Mixed     │ │
│  │   Traffic    │     │  Scenarios   │     │    Mode     │ │
│  └──────┬───────┘     └──────┬───────┘     └──────┬──────┘ │
│         │                    │                    │        │
│         ▼                    ▼                    ▼        │
│  ┌─────────────────────────────────────────────────────┐   │
│  │                    Events Generated                  │   │
│  ├─────────────────────────────────────────────────────┤   │
│  │  • Firewall Logs (ALLOW/DENY/DROP)                  │   │
│  │  • IDS Alerts (Port scans, exploits)                 │   │
│  │  • Auth Events (Login success/failure)              │   │
│  │  • DNS Queries                                      │   │
│  │  • Network Flows                                    │   │
│  │  • Vulnerabilities                                  │   │
│  │  • Threat Intel Entries                             │   │
│  └─────────────────────────────────────────────────────┘   │
│         │                                                   │
│         ▼                                                   │
│  ┌─────────────────────────────────────────────────────┐   │
│  │              API Endpoints                           │   │
│  │  /api/incidents    /api/siem/logs                   │   │
│  │  /api/network      /api/vuln/vulnerabilities        │   │
│  │  /api/threatintel  /api/network/flows               │   │
│  └─────────────────────────────────────────────────────┘   │
│                                                              │
└─────────────────────────────────────────────────────────────┘

```

### Practice Scenarios

1. **Incident Response Practice**:

```bash
cd simulator
python attack_scenarios.py --scenario bruteforce
# Watch incidents appear in dashboard
# Practice triage, investigation, response

```

2. **SIEM Log Analysis**:

```bash
python data_generator.py --rate 10.0
# Analyze logs in SIEM dashboard
# Create detection rules

```

3. **Network Monitoring**:

```bash
python attack_scenarios.py --scenario portscan
# Detect port scans in network monitor
# Identify anomalous traffic

```

4. **Full SOC Simulation**:

```bash
# Terminal1: Run normal traffic
python data_generator.py --rate 5.0

# Terminal 2: Inject attacks periodically
python attack_scenarios.py
# Select "6. Run All Scenarios"

```

### Generated Data Types

| Type | Description | Fields |
|------|-------------|--------|
| **Firewall Log** | Network connection attempts | src/dst IP, port, action, protocol |
| **IDS Alert** | Intrusion detection events | alert type, severity, source IP |
| **Auth Log** | Authentication events | user, IP, success/failure, method |
| **DNS Log** | DNS queries | domain, query type, malicious flag |
| **Network Flow** | Traffic patterns | bytes, packets, duration, anomaly flag |
| **Incident** | Security incidents | title, severity, status, evidence |
| **Vulnerability** | CVE findings | CVE ID, CVSS, host, service |
| **Threat Intel** | IOC entries | type, value, confidence, source |

### Tips for Practice

1. **Set realistic rates**: Start with `--rate 1.0` and increase
2. **Combine modes**: Run normal traffic + inject attacks
3. **Use burst mode**: Test system performance under load
4. **Watch dashboards**: Grafana and frontend updates in real-time
5. **Create alerts**: Configure Prometheus alert rules
6. **Practice playbooks**: Execute incident response procedures

## Key Concepts Explained

Understanding these concepts will help you learn the codebase:

### 1. Authentication Flow (JWT + OAuth2)

```ini
┌──────────────┐     ┌──────────────┐     ┌──────────────┐
│   Frontend   │────▶│  Auth Service │────▶│   Database   │
│  (Login)     │     │  (Validate)   │     │  (Verify)    │
└──────────────┘     └──────────────┘     └──────────────┘
       │                    │
       │                    │ Issues JWT
       │                    ▼
       │             ┌──────────────┐
       │             │  JWT Token   │
       │             │  (24h expiry)│
       │             └──────────────┘
       │                    │
       │  Stores in ────────┘
       │  localStorage
       │
       │  Every request includes:
       │  Authorization: Bearer <token>
       │
       ▼
┌──────────────────────────────────────────────┐
│            Protected API Routes              │
│  - Validates token signature                 │
│  - Checks expiration                         │
│  - Extracts user info                        │
│  - Returns requested data                    │
└──────────────────────────────────────────────┘

```

**Key Files:**

- `backend/auth-service/app/main.py` - Token creation, validation
- `frontend/src/stores/auth.ts` - Token storage, login/logout
- `frontend/src/lib/api.ts` - Token attachment to requests

### 2. State Management (Zustand)

```ini
┌─────────────────────────────────────────┐
│           Zustand Store                  │
├─────────────────────────────────────────┤
│  State:                                 │
│  - user: User | null                     │
│  - token: string | null                 │
│  - isAuthenticated: boolean              │
│                                         │
│  Actions:                               │
│  - login(user, token)                   │
│  - logout()                            │
│                                         │
│  Persist Middleware:                   │
│  - Saves to localStorage               │
│  - Survives page refresh               │
└─────────────────────────────────────────┘
          │
          │ useAuthStore()
          ▼
┌─────────────────────────────────────────┐
│           Components                     │
│  const { user, login, logout } =       │
│    useAuthStore()                       │
│                                         │
│  - Access state directly                │
│  - Call actions to modify               │
│  - Auto-renders on change              │
└─────────────────────────────────────────┘

```

**Why Zustand over Redux?**

- Simpler API (no reducers, actions, dispatchers)
- Built-in persistence
- No provider wrappers needed
- Better TypeScript support

### 3. API Interceptors (Request/Response)

```javascript
// Request Interceptor: Add Auth Token
api.interceptors.request.use((config) => {
  const token = localStorage.getItem('token')
  if (token) {
    config.headers.Authorization = `Bearer ${token}`
  }
  return config
})

// Response Interceptor: Handle Errors
api.interceptors.response.use(
  (response) => response,              // Success: pass through
  (error) => {
    if (error.response?.status === 401) {
      localStorage.removeItem('token') // Clear invalid token
      window.location.href = '/login'  // Redirect to login
    }
    return Promise.reject(error)
  }
)

```

**Benefits:**

- Centralized auth handling
- No manual token management in components
- Automatic error handling
- Consistent request processing

### 4. Data Generation (Simulator)

```ini
┌─────────────────────────────────────────────────────────────┐
│                    Attack Patterns                           │
│                                                             │
│  ATTACK_TYPES = [                                           │
│    { name: "Port Scan", severity: MEDIUM },                 │
│    { name: "Brute Force", severity: HIGH },                 │
│    { name: "SQL Injection", severity: HIGH },               │
│    ...                                                       │
│  ]                                                           │
└─────────────────────────────────────────────────────────────┘
          │
          │ random.choice()
          ▼
┌─────────────────────────────────────────────────────────────┐
│                    Incident Generation                       │
│                                                             │
│  1. Select attack type (random)                             │
│  2. Generate source IP (attacker)                            │
│  3. Generate target asset (server)                          │
│  4. Create timestamp                                        │
│  5. Add evidence (pcap, logs)                               │
│  6. Set workflow status (new/investigating)                 │
│                                                             │
│  Result: Realistic incident for SOC practice                │
└─────────────────────────────────────────────────────────────┘

```

### 5. Incident Lifecycle

```ini
┌─────────────┐    ┌──────────────┐    ┌───────────┐    ┌─────────┐
│     NEW     │───▶│ INVESTIGATING │───▶│ RESOLVED  │───▶│ CLOSED  │
│             │    │               │    │           │    │         │
│ - Created   │    │ - Analyst     │    │ - Fixed   │    │ - Done  │
│ - Not triaged│   │   assigned    │    │ - Document│   │ - Archiv│
│ - No owner  │    │ - Active work │    │           │    │         │
└─────────────┘    └──────────────┘    └───────────┘    └─────────┘
      │                  │                    │              │
      └──────────────────┴────────────────────┴──────────────┘
                    Each state change logged in timeline
                    All evidence preserved for forensics

```

### 6. Network Flow (Five-Tuple)

Every network connection is uniquely identified by the "five-tuple":

```ini
┌──────────────────────────────────────────────────────────┐
│                    Network Flow                            │
├──────────────────────────────────────────────────────────┤
│  Source IP:      192.168.1.100   (Attacker)              │
│  Source Port:    54321           (Ephemeral port)        │
│  Destination IP: 10.0.1.50       (Target server)          │
│  Destination Port: 443           (HTTPS)                  │
│  Protocol:       TCP                                       │
├──────────────────────────────────────────────────────────┤
│  Additional metadata:                                     │
│  - Bytes transferred: 50,000                              │
│  - Packets: 75                                            │
│  - Duration: 5 seconds                                    │
│  - TCP Flags: [SYN, ACK, FIN]                             │
│  - Anomalous: true/false                                  │
└──────────────────────────────────────────────────────────┘

```

### 7. Severity Levels

| Level | Usage | Response Time | Example |
|-------|-------|---------------|---------|
| **LOW** | Minor issues | Days | Info disclosure, policy violation |
| **MEDIUM** | Notable issues | Hours | Port scan, failed login attempts |
| **HIGH** | Significant issues | < 1 hour | Brute force, SQL injection attempt |
| **CRITICAL** | Urgent issues | Immediate | Active breach, ransomware, data exfil |

## How to Study the Codebase

Follow this learning path to understand the platform:

### Step 1: Start at the Entry Point

```bash
# Read this file first
frontend/src/main.tsx

```

**What to learn:**

- How React apps initialize
- What providers wrap the app (Router, QueryClient)
- Why StrictMode is used

### Step 2: Understand Routing

```bash
# Next, read the routing structure
frontend/src/App.tsx

```

**What to learn:**

- How routes are organized
- Protected vs public routes
- Layout wrapper pattern

### Step 3: Study the API Layer

```bash
# Then understand how API calls work
frontend/src/lib/api.ts
frontend/src/types/api.ts

```

**What to learn:**

- Axios instance configuration
- Request/response interceptors
- All data types and their purpose
- Error handling patterns

### Step 4: Examine State Management

```bash
# Understand global state
frontend/src/stores/auth.ts

```

**What to learn:**

- Zustand store structure
- Persistence with localStorage
- Login/logout flow

### Step 5: Explore a Page Component

```bash
# Study a complete page
frontend/src/pages/Dashboard.tsx
frontend/src/pages/Incidents.tsx

```

**What to learn:**

- React Query data fetching
- Component structure
- UI patterns and styling

### Step 6: Backend Authentication

```bash
# Understand the auth service
backend/auth-service/app/main.py

```

**What to learn:**

- FastAPI app creation
- JWT token generation
- Password hashing
- Dependency injection for auth

### Step 7: Data Generation

```bash
# Understand how practice data is created
simulator/data_generator.py

```

**What to learn:**

- Attack patterns and their characteristics
- How realistic security events are generated
- Network flow structure
- Severity classification

### Recommended Learning Order

```ini
1. frontend/src/main.tsx          ← App initialization
2. frontend/src/App.tsx           ← Routing structure
3. frontend/src/lib/api.ts        ← API calls
4. frontend/src/stores/auth.ts    ← State management
5. frontend/src/types/api.ts      ← Data types
6. frontend/src/components/Layout.tsx ← Layout pattern
7. frontend/src/pages/Dashboard.tsx   ← Complete page example
8. backend/auth-service/app/main.py   ← Backend auth
9. simulator/data_generator.py    ← Security data patterns

```

### Practice Exercises

1. **Add a new severity level**

   - Edit `types/api.ts` to add "INFO" severity
   - Update severity colors in components

2. **Create a new page**

   - Copy `pages/Incidents.tsx`
   - Modify for a new data type
   - Add route in `App.tsx`

3. **Add a new API endpoint**

   - Create type in `types/api.ts`
   - Add API call function
   - Use in a component with React Query

4. **Extend the simulator**

   - Add a new attack type to `ATTACK_TYPES`
   - Create a new generator method
   - Connect to the attack_scenarios.py

### Key Files Reference

| Category | File | Purpose |
|----------|------|---------|
| __Entry__ | `frontend/src/main.tsx` | App bootstrap |
| __Routing__ | `frontend/src/App.tsx` | Route definitions |
| __API__ | `frontend/src/lib/api.ts` | HTTP client |
| __Types__ | `frontend/src/types/api.ts` | Type definitions |
| __State__ | `frontend/src/stores/auth.ts` | Auth state |
| __Backend Auth__ | `backend/auth-service/app/main.py` | JWT implementation |
| __Simulator__ | `simulator/data_generator.py` | Event generation |
| __Container Monitor__ | `backend/container-monitor/app/main.py` | Docker integration |
| __Docker__ | `docker-compose.yml` | Service orchestration |
| __Config__ | `.env.example` | Environment variables |

1. Change default passwords in production
2. Use HTTPS with proper certificates
3. Configure firewall rules
4. Enable audit logging
5. Regular security updates
6. **Never run simulator in production** - Only for testing/practice
7. Review generated data before analyzing in production systems

## License

MIT License - See LICENSE file for details.

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Submit a pull request

## Documentation

### Getting Started

- [Simulator Documentation](docs/SIMULATOR.md) - Detailed simulator usage guide
- [API Documentation](docs/API.md) - API endpoint reference (coming soon)
- [Architecture Guide](docs/ARCHITECTURE.md) - System architecture (coming soon)

### AI/ML Features

- **[Features Guide](docs/FEATURES.md)** - Complete usage guide for AI/ML capabilities
- **[Implementation Roadmap](docs/ROADMAP.md)** - Expansion roadmap and implementation templates

### AI/ML Documentation

#### Anomaly Detection

- Location: `backend/security-orchestrator/models/anomaly_detector.py`
- Features: Network traffic analysis, user behavior analytics, process monitoring
- Usage: Train on normal traffic, detect anomalies in real-time
- Guide: See [Features Guide](docs/FEATURES.md#1-anomaly-detection-engine)

#### Threat Intelligence

- Location: `backend/threat-intel/threat_correlator.py`
- Features: Multi-source enrichment, async queries, confidence scoring
- Sources: VirusTotal, AbuseIPDB, MISP, OTX, Hybrid Analysis
- Guide: See [Features Guide](docs/FEATURES.md#2-threat-intelligence-correlator)

#### Incident Classification

- Location: `backend/incident-response/app/services/incident_classifier.py`
- Features: Auto-categorization, severity assessment, playbook recommendation
- Categories: 12 incident types (malware, phishing, APT, etc.)
- Guide: See [Features Guide](docs/FEATURES.md#3-incident-classifier)

### Training AI Models

```bash
# Train anomaly detector
cd backend/security-orchestrator/models
python anomaly_detector.py

# Train incident classifier
cd backend/incident-response/app/services
python incident_classifier.py

# Test threat intelligence correlator
cd backend/threat-intel
python threat_correlator.py

```

See [docs/FEATURES.md](docs/FEATURES.md) for complete training instructions.

## Support

For issues and feature requests, please use the GitHub issue tracker.

## Troubleshooting

### Frontend Styles Not Loading

If CSS/styling is not loading properly:

1. **Check PostCSS config**: Ensure `frontend/postcss.config.js` exists
2. **Rebuild frontend**: `docker compose up -d --build frontend`
3. **Clear browser cache**: Hard refresh with `Ctrl+Shift+R` (Windows/Linux) or `Cmd+Shift+R` (Mac)
4. **Check console errors**: Open browser dev tools (F12) for CSS/JS errors

### Cannot Access from Remote Machine

If you can't access the dashboard from another machine:

1. **Check firewall**: Ensure port 80 is open on the host machine
2. **Verify routing**: Verify Traefik is running with `docker compose ps`
3. **Check logs**: Run `docker compose logs traefik` for routing errors

### Traefik Docker Provider Errors

If you see "client version too old" errors in Traefik logs:

- The Traefik imageversion in `docker-compose.yml` must be compatible with your Docker version
- We use `traefik:latest` to ensure compatibility

### Common Docker Issues

```bash
# Restart all services
docker compose down && docker compose up -d

# Rebuild all services
docker compose up -d --build

# View service logs
docker compose logs -f <service-name>

# Check container status
docker compose ps

```