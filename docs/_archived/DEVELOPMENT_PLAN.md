# ThreatPulse Development Plan

## Vision
Transform ThreatPulse into the definitive unified SOC platform—a single pane of glass that combines incident response, SIEM, network monitoring, vulnerability scanning, threat intelligence, malware analysis, and AI-powered automation for security teams of all sizes.

## Current State Assessment

### ✓ Implemented
| Component | Status | Notes |
|-----------|--------|-------|
| Auth Service | ✅ Stable | JWT + RBAC |
| SIEM | ✅ Working | Log aggregation, search, basic rules |
| Incident Response | ✅ Working | Lifecycle management, basic playbooks |
| Network Monitor | ✅ Working | Traffic analysis, basic IDS |
| Vulnerability Scanner | ✅ Working | CVE scanning |
| Threat Intelligence | ✅ Working | MISP, VirusTotal integration |
| Security Orchestrator | ✅ Working | AI/ML (anomaly detection, incident classification) |
| Container Monitor | ✅ Working | Docker integration |
| n8n Integration | ✅ Working | Workflow automation |
| Data Simulator | ✅ Working | Practice scenarios |
| SSL/Traefik | ✅ Working | Cloudflare Let's Encrypt |

### 🔄 In Progress
| Component | Status |
|-----------|--------|
| SLA tracking | In Progress |
| Custom detection rules | In Progress |
| Advanced automation | In Progress |
| More threat feeds | In Progress |
| Correlation Engine | In Progress |
| Data Enrichment Service | In Progress |

---

## Roadmap

### Phase 1: Foundation (Months 1-3)
**Focus**: Core reliability, API expansion, new threat sources

#### 1.1 API Expansion
- [x] GraphQL endpoint for flexible queries
- [x] Webhook support for external integrations
- [x] Rate limiting and throttling
- [ ] RESTful API for all services
- [ ] OpenAPI/Swagger documentation

#### 1.2 Threat Intelligence Expansion
- [x] AbuseIPDB integration
- [x] AlienVault OTX integration
- [x] Hybrid Analysis integration
- [x] URLhaus integration
- [x] Shodan integration
- [ ] Auto-IOC blocking (firewall integration)

#### 1.3 Automation/Workflows
- [x] Pre-built playbook templates (50+)
- [ ] Automated response actions (block IP, disable user, quarantine)
- [ ] Scheduled tasks
- [ ] Custom workflow builder UI
- [ ] SOAR integration hooks

#### 1.4 Reliability
- [ ] Comprehensive test suite
- [ ] Error handling improvements
- [ ] Health checks for all services
- [ ] Backup/restore functionality

#### 1.5 Modularization (New)
- [x] Correlation Engine service (from complete_SIEM)
- [x] Data Enrichment service (GeoIP, DNS, threat intel)
- [ ] Alerting service (multi-channel: Telegram, Discord, PagerDuty, Slack, Email)
- [ ] Log collection agents (Windows, Linux)
- [ ] Threat hunting service (Sigma, YARA, MITRE mapping)
- [ ] Evidence collection & forensics
- [ ] News/threat intelligence pipeline

---

### Phase 2: Intelligence (Months 4-6)
**Focus**: AI/ML enhancements, visualization, malware analysis

#### 2.1 Advanced AI/ML
- [ ] LLM-powered incident analysis (expand Ollama)
- [ ] Automated threat hunting queries
- [ ] Predictive analytics (breach likelihood)
- [ ] Natural language search for logs
- [ ] AI-generated incident summaries

#### 2.2 Visualization Enhancements
- [ ] Attack chain visualization
- [ ] Interactive network topology map
- [ ] Threat landscape dashboards
- [ ] Geographic IP mapping
- [ ] Real-time incident timeline

#### 2.3 Malware Analysis
- [ ] Sandbox integration (Cuckoo/CAPEv2)
- [ ] Static file analysis
- [ ] YARA rule management
- [ ] Malware repository
- [ ] Behavioral analysis dashboard

#### 2.4 Reporting
- [ ] Automated compliance reports (PCI-DSS, HIPAA, SOC2)
- [ ] Executive summary generation
- [ ] KPI dashboards
- [ ] Scheduled report delivery
- [ ] Custom report builder

---

### Phase 3: Platform (Months 7-12)
**Focus**: Enterprise features, scaling, ecosystem

#### 3.1 Enterprise Features
- [ ] Multi-tenant support
- [ ] LDAP/Active Directory integration
- [ ] SAML/OAuth SSO
- [ ] Audit logging (compliance)
- [ ] Role-based access (finer granularity)

#### 3.2 Scaling
- [ ] Horizontal scaling architecture
- [ ] Kubernetes deployment manifests
- [ ] Distributed TimescaleDB
- [ ] Message queue (RabbitMQ/Kafka)
- [ ] Auto-scaling rules

#### 3.3 Ecosystem
- [ ] Splunk integration
- [ ] TheHive integration
- [ ] Cortex integration
- [ ] Slack/Teams notifications
- [ ] ServiceNow ticketing
- [ ] Cloud SIEM connectors (AWS, Azure, GCP)

#### 3.4 EDR Integration
- [ ] OpenEDR integration
- [ ] CrowdStrike Falcon integration
- [ ] Microsoft Defender for Endpoint
- [ ] OSQuery fleet management

---

## Priority Matrix

| Feature | Impact | Effort | Priority |
|---------|--------|--------|----------|
| More threat feeds | High | Medium | P0 |
| API expansion | High | Medium | P0 |
| Automation templates | High | Medium | P0 |
| Advanced visualizations | Medium | High | P1 |
| LLM incident analysis | High | High | P1 |
| Malware sandbox | Medium | High | P1 |
| Enterprise auth (LDAP) | High | Medium | P2 |
| Multi-tenancy | High | High | P2 |
| K8s deployment | Medium | High | P2 |

---

## Technical Debt

1. **Frontend**
   - Migrate from JavaScript to TypeScript (partial)
   - Add unit tests (Jest/Vitest)
   - E2E tests (Playwright)
   - Component library standardization

2. **Backend**
   - Add comprehensive test coverage
   - API versioning strategy
   - Deprecation roadmap
   - Performance profiling

3. **Infrastructure**
   - Prometheus metrics standardization
   - Structured logging
   - Distributed tracing (Jaeger)
   - Chaos engineering

---

## Success Metrics

- **User Adoption**: Active users, session duration
- **Incident Response Time**: Mean time to detect (MTTD), mean time to respond (MTTR)
- **Automation Usage**: Playbooks executed, time saved
- **Threat Coverage**: IOCs enriched, feeds integrated
- **System Reliability**: Uptime, error rates, response times

---

## Contributing

See [DEVELOPMENT.md](DEVELOPMENT.md) for setup instructions.

---

## Active Development

### Current Focus (P0)
1. ~~More Threat Feeds~~ — ✅ Completed
2. ~~API Expansion~~ — ✅ Completed
3. ~~Automation Templates~~ — ✅ Completed
4. ~~GraphQL Frontend~~ — ✅ Completed
5. **EDR Integration** — In Progress

### Frontend Integration Complete ✓
- Feed Status panel added to Threat Intelligence page
- Side panel shows 8 threat feeds with status indicators
- Quick lookup input wired to API
- Handles missing API keys gracefully ("Not configured" state)

### API Expansion Complete ✓
- GraphQL schema defined (query, mutation, subscription types)
- Rate limiting middleware (requests per minute + burst)
- Webhook manager (register, delete, list webhooks)
- New endpoints:
  - `/api/threatintel/webhooks` (GET, POST, DELETE)
  - `/api/threatintel/rate-limit/status` (GET)
  - `/api/threatintel/rate-limit/reset` (POST)
  - `/api/threatintel/feeds/status` (GET)
  - `/api/graphql` (POST)
- Webhook client with retry logic and HMAC signing
- Environment variables: RATE_LIMIT, RATE_BURST

### Automation Templates Complete ✓
- **54 playbook templates** created in `automation/playbooks/templates.py`
- Categories: Malware, Phishing, Ransomware, Brute Force, Data Exfil, DDoS, Insider Threat, Network, Vulnerability, Privilege Escalation, C2, SQL Injection, MITM, Zero-Day, Credential Theft, and more
- Each with 3-7 automated steps
- Tools integration: EDR, SIEM, Firewall, AD, Sandbox, Forensics, etc.

### GraphQL for Frontend Complete ✓
- Added GraphQL client in `frontend/src/lib/api.ts`
- `graphql()` function for queries
- `gql()` tag function for queries
- Predefined `DASHBOARD_QUERIES` object
- Backend endpoint: `/api/graphql`
- TypeScript types for GraphQL responses

---

### EDR Integration Complete ✓
- Added EDR stats card to Dashboard
  - Shows: 148/152 endpoints, 2 isolated
- Click card opens EDR side panel
- Side panel shows:
  - Stats: Healthy/Isolated/Compromised/Quarantined
  - Active threats list with severity
  - Quick actions: Scan All, Isolate, View All

### Dashboard Tweaks (April 14, 2026)
- Replaced "Real-time Threat Intelligence" title with "Dashboard"
- Added custom SVG logo: Shield with Pulse line
- Single search box on dashboard (removed duplicate from header)
- Moved tagline "Real-time Threat Intel" to sidebar under logo
- Made tagline smaller (text-[10px])
- Card click actions: Open Incidents → /incidents, Critical Alerts → /siem, Vulnerabilities → /vulnerabilities

### Logo Redesign
- New logo: Shield with heartbeat/pulse line inside
- Applied to: Dashboard header, Sidebar
- Fits brand name "ThreatPulse"

### Network Monitor Enhancements (April 14, 2026)
- Integrated scanners into Network Monitor API:
  - Port Scanner: `/api/v1/scanner/scan`
  - Vuln Scanner: `/api/v1/vuln/scan`
  - Threat Detector: `/api/v1/detect/analyze`
  - WiFi Scanner: `/api/v1/wifi/scan`
  - SIEM Correlation: `/api/v1/siem/correlate`
- Added scanner modules: `network-monitor/app/scanners/`
- Network Monitor UI: Tabbed interface with 6 tabs:
  - Overview, Port Scan, Vuln Scan, Threats, WiFi, SIEM

### Threat Intel Feed Wiring (April 14, 2026)
- Added API key env vars to `.env`, `.env.example`, and `docker-compose.yml`:
  - `ABUSEIPDB_API_KEY`, `OTX_API_KEY`, `SHODAN_API_KEY`, `HYBRID_ANALYSIS_API_KEY`
- Wired `ThreatIntelAggregator` into `threat-intel/app/main.py`:
  - `/api/threatintel/lookup/{ioc}` now queries real feeds (falls back to local DB)
  - New `/api/threatintel/enrich/{ioc}` endpoint returns full aggregated results
- Bug fixes in feed modules:
  - `hybrid_analysis.py`: `query()` now returns results from `_query_by_hash`/`_query_by_url` (was discarding them); fixed `_map_verdict(threat_level)` → `_map_verdict(verdict)`; fixed escaped dict keys
  - `abuseipdb.py`: Fixed broken dict key `"public\_proxy\_ VPS"` → `"public_proxy_or_vps"`
- Frontend ThreatIntel page now fetches live feed status from `/api/threatintel/feeds/status`
- IOC lookup uses `/api/threatintel/enrich/` for aggregated multi-source results

### Auth System & Landing Page (April 14, 2026)
- Auth service rewritten with PostgreSQL persistence:
  - SQLAlchemy `users` table replaces in-memory `fake_users_db`
  - Auto-seeds `admin/admin` and `analyst/analyst` on startup
  - Login endpoint now accepts JSON (`{username, password}`) instead of form-encoded
  - `JWT_EXPIRATION` env var renamed to `JWT_EXPIRATION_HOURS` (fixes bug where `3600` was 3600 hours)
  - New admin-only endpoints: `GET /users`, `PATCH /users/{id}`, `DELETE /users/{id}`
  - `POST /register` now requires admin auth
  - `POST /change-password` endpoint added
  - `last_login` tracked in DB
- Frontend landing page (`/`): Hero section, features grid, stats, CTA, with login modal
- Auth guard component: unauthenticated users redirected to landing page
- Routing changed: `/` = Landing, `/dashboard` = app root (was `/`)
- Layout updated: logout navigates to landing, role badge shown in header, Users nav item admin-only
- Login modal component: modal dialog for sign-in (replaces separate Login page)
- UserManagement page: fully wired to real API (CRUD via `/api/auth/users`)
- Old `Login.tsx` page removed from routing

### Network Monitor Host Networking (April 14, 2026)
- `network-monitor` service switched to `network_mode: host` in docker-compose
  - Allows port scanning, vuln scanning, and WiFi scanning to reach external/LAN hosts
  - DB/Redis URLs changed from Docker service names to `127.0.0.1:5432` / `127.0.0.1:6379`
- Traefik file provider added (`config/traefik-dynamic.yml`) for routing `/api/network` to host-networked service via `host.docker.internal:8000`
- Traefik config updated: `--providers.file` added, `extra_hosts` for host gateway resolution
- WiFi scanner rewritten: attempts real `iwlist` → `nmcli` scans, falls back to mock data
- Port/vuln scanner APIs: added DNS resolution checks with helpful error messages for Docker networking
- Fixed `vuln.py`: `critical` count was doubled (was `critical + critical`, now just `critical`)
- Fixed `correlation.py`: moved `import asyncio` from bottom-of-file to imports

### Network Monitor Frontend Rewrite (April 14, 2026)
- All 6 tabs now fully functional with real API calls:
  - **Overview**: Dynamic flow data + alerts from live APIs
  - **Port Scan**: Input + scan button calls `/api/network/api/v1/scanner/scan`
  - **Vuln Scan**: Input + scan button calls `/api/network/api/v1/vuln/scan`
  - **Threats**: Log/flow analysis via `/api/network/api/v1/detect/analyze/log|flow`, quick-select patterns, alert history
  - **WiFi**: Scan button calls `/api/network/api/v1/wifi/scan`, shows real results with trusted/rogue status
  - **SIEM**: Correlate indicator via `/api/network/api/v1/siem/correlate`
- Fixed all API paths from `/api/v1/...` to `/api/network/api/v1/...` (Traefik strip prefix)
- Added error banner for failed requests with dismiss button
- Severity color coding across all tabs

### Network Monitor Live Data (April 14, 2026)
- Overview tab rewired to pull real data from backend APIs:
  - Stats cards from `/api/v1/dashboard/summary` (flows, alerts, critical, port scans)
  - Top Attack Sources from dashboard API
  - Protocol Distribution bar chart from `/api/v1/traffic/stats`
  - Traffic section with stats bar, top talkers (up/down), protocol chart
  - All overview data auto-refreshes every 15 seconds
- Threats tab merges alerts from both `/api/v1/detection/alerts` (DB-backed) and `/api/v1/detect/alerts` (in-memory)
- Alert count badge shown on Threats tab
- SIEM tab pulls events from `/api/v1/siem/events` API instead of hardcoded array
- Removed all hardcoded traffic data from the component
- Flows table shows helpful message when no data ("ingest traffic via POST /api/v1/traffic/ingest")

### Auth & Routing Fixes (April 14, 2026)
- Fixed Traefik config: `--providers.file=` → `--providers.file.filename=` (was crashing Traefik)
- Removed auth service strip-prefix middleware (backend expects full `/api/auth/` paths)
- Fixed `auth-service/app/main.py`: moved Pydantic schemas before `get_current_user`/`require_admin` (NameError on startup)
- Fixed `frontend/src/lib/api.ts`: 401 interceptor only redirects on auth endpoint failures, not all 401s
- Fixed `frontend/src/stores/auth.ts`: removed stale `_hasHydrated`, simplified persist config
- Fixed `frontend/src/components/AuthGuard.tsx`: checks both `isAuthenticated` and `token` for hydration edge case
- Fixed `frontend/src/pages/Landing.tsx`: auto-redirects to `/dashboard` if already authenticated
- Fixed `frontend/src/App.tsx`: routes at root level (`/incidents`, `/siem`) instead of nested under `/dashboard`
- Fixed `frontend/src/pages/Login.tsx`: deleted (replaced by LoginModal)
- Fixed `frontend/src/pages/index.ts`: replaced `Login` export with `Landing`
- TypeScript fixes: added `React` imports where `React.FormEvent`/`React.ReactNode` used, removed unused imports (`FiX`, `FiShield`, `FiZap`, `FiAlertCircle`, `LineChart`, `Line`)

---

## Known Issues / Technical Debt

### To Assess Later
- ~~**API Keys not configured**: Threat feeds require API keys (AbuseIPDB, OTX, Shodan, Hybrid Analysis)~~ — env vars wired, keys need to be filled in by user
- ~~**Frontend container not rebuilt**: Changes made today need rebuild to reflect~~ — rebuilt multiple times, all latest
- **GraphQL mutations**: Currently read-only, mutations not implemented
- **No rate limiting active**: Middleware exists but not enforced

### Frontend Improvements (Future)
- Missing images/icons on some pages
- Toast notifications inconsistent
- No loading skeletons
- Mobile responsive issues on some pages

### Backend Improvements (Future)
- OpenAPI documentation not fully exposed
- No health checks on some services
- Database not populated with demo data

### Progress Log

| Date | Item | Status | Notes |
|------|------|--------|-------|
| 2026-04-14 | Development plan created | ✅ | Initial roadmap defined |
| 2026-04-14 | P0 priorities confirmed | ✅ | Threat feeds + API expansion |
| 2026-04-14 | Threat feeds module created | ✅ | 5 new feeds: AbuseIPDB, OTX, URLhaus, Hybrid Analysis, Shodan |
| 2026-04-14 | Aggregator implemented | ✅ | Multi-source correlation with confidence scoring |
| 2026-04-14 | Feed Status panel added | ✅ | Side panel in ThreatIntel page showing feed status |
| 2026-04-14 | API expansion complete | ✅ | GraphQL, webhooks, rate limiting |
| 2026-04-14 | Automation templates | ✅ | 54 playbook templates |
| 2026-04-14 | GraphQL frontend | ✅ | Client + dashboard queries |
| 2026-04-14 | EDR integration | ✅ | Stats card + side panel |
| 2026-04-14 | Dashboard UI refresh | ✅ | New logo, single search, clickable cards |
| 2026-04-14 | Network Monitor scanners | ✅ | Port, Vuln, Threat, WiFi, SIEM |
| 2026-04-14 | Network Monitor UI tabs | ✅ | 6 new tabs with scanner functionality |
| 2026-04-14 | Threat intel API keys wired | ✅ | 4 new env vars + docker-compose + aggregator integration |
| 2026-04-14 | Feed bugs fixed | ✅ | hybrid_analysis return values, abuseipdb dict key, aggregator lookup |
| 2026-04-14 | Network Monitor host networking | ✅ | `network_mode: host` + Traefik file provider |
| 2026-04-14 | Network Monitor frontend rewrite | ✅ | All 6 tabs functional, correct API paths, error handling |
| 2026-04-14 | WiFi scanner real scanning | ✅ | iwlist → nmcli → mock fallback |
| 2026-04-14 | Auth service PostgreSQL | ✅ | SQLAlchemy users table, admin CRUD endpoints |
| 2026-04-14 | Landing page + login modal | ✅ | Hero, features, CTA; modal replaces separate page |
| 2026-04-14 | Auth guard + routing | ✅ | `/` = Landing, `/dashboard` = protected app |
| 2026-04-14 | UserManagement wired to API | ✅ | Real CRUD via /api/auth/users, admin-only nav |
| 2026-04-14 | Network Monitor live data | ✅ | Overview, stats, traffic, top talkers from real APIs |
| 2026-04-14 | Network Monitor alerts merged | ✅ | Detection alerts (DB) + detect alerts (in-memory) |
| 2026-04-14 | SIEM events from API | ✅ | Replaced hardcoded array with /siem/events endpoint |
| 2026-04-14 | Auth & routing fixes | ✅ | Traefik config, Pydantic ordering, 401 interceptor, auth guard hydration |
| 2026-04-14 | TypeScript build fixes | ✅ | React imports, unused imports, barrel file |
| 2026-04-16 | Correlation Engine service | ✅ | New FastAPI microservice with 10 correlation rules, threshold/sequence/aggregation types, MITRE ATT&CK mapping |
| 2026-04-16 | Enrichment Service | ✅ | New FastAPI microservice with GeoIP (MaxMind + IPInfo fallback), reverse DNS, threat intel checks |
| 2026-04-16 | Docker-compose integration | ✅ | Both services added with Traefik routing (/api/correlation, /api/enrichment) |
| 2026-04-16 | Redis pub/sub bridge | ✅ | siem-app now publishes events to correlation-service via Redis channel |
| 2026-04-16 | Frontend correlation tab | ✅ | New "Correlation" tab in SIEM page showing correlation alerts |

---

### Session Summary (April 14, 2026)

**Completed:**
- Development Plan with 3-phase roadmap
- Threat Intelligence: 5 new feeds (AbuseIPDB, OTX, URLhaus, Hybrid Analysis, Shodan)
- Feed Status panel in Threat Intel page (now fetches live status from API)
- API Expansion: GraphQL, webhooks, rate limiting, feeds/status endpoint
- 54 Automation playbook templates
- GraphQL client for frontend
- EDR integration: Dashboard stats card + side panel
- Dashboard UI refresh: New logo, single search, clickable cards
- Network Monitor: Scanner integrations (Port, Vuln, Threat, WiFi, SIEM)
- Threat Intel: API keys wired (env vars, docker-compose, aggregator)
- Threat Intel: Bug fixes (hybrid_analysis, abuseipdb, aggregator lookup)
- Network Monitor: Host networking for external scanning
- Traefik: File provider for host-networked service routing
- Network Monitor: Frontend — all 6 tabs functional with real API calls
- WiFi Scanner: Real scanning (iwlist/nmcli) with mock fallback
- Auth: PostgreSQL-persisted users, admin CRUD, login JSON, JWT expiration fix
- Landing page: Hero + features + CTA + login modal
- Auth guard: Protected routes redirect to landing page
- UserManagement: Wired to real API with CRUD operations
- Network Monitor: Live data — dashboard stats, traffic stats, top talkers, protocol distribution, merged alerts, SIEM events from API
- Auth & routing: Traefik fix, Pydantic ordering, 401 interceptor scoped to auth only, auth guard hydration, landing auto-redirect
- TypeScript: React imports for FormEvent/ReactNode, removed unused imports, deleted old Login page

**Files Created/Modified:**
- `threat-intel/feeds/` - 5 new feed modules
- `threat-intel/api/` - GraphQL, rate limiting, webhooks
- `automation/playbooks/templates.py` - 54 playbooks
- `frontend/src/pages/ThreatIntel.tsx` - Live feed status + enriched lookup
- `frontend/src/lib/api.ts` - GraphQL client
- `frontend/src/pages/Dashboard.tsx` - EDR card + logo
- `network-monitor/app/scanners/` - Scanner modules (port, vuln, threat, wifi)
- `frontend/src/pages/NetworkMonitor.tsx` - Full rewrite, all tabs functional
- `network-monitor/app/api/v1/` - Scanner + detect + correlation + wifi endpoints
- `threat-intel/app/main.py` - Aggregator integration + enrich endpoint
- `threat-intel/feeds/hybrid_analysis.py` - Bug fixes
- `threat-intel/feeds/abuseipdb.py` - Bug fix
- `docker-compose.yml` - Host networking, Traefik file provider, API key env vars
- `config/traefik-dynamic.yml` - New Traefik file provider config
- `.env` / `.env.example` - Added API key variables
- `backend/auth-service/app/main.py` - Full rewrite: SQLAlchemy, PostgreSQL, admin CRUD
- `docker-compose.yml` - JWT_EXPIRATION_HOURS env var fix
- `frontend/src/pages/Landing.tsx` - New landing page
- `frontend/src/components/LoginModal.tsx` - New login modal
- `frontend/src/components/AuthGuard.tsx` - New auth guard
- `frontend/src/components/Layout.tsx` - Logout navigation, role badge, admin nav
- `frontend/src/pages/UserManagement.tsx` - Wired to real API
- `frontend/src/pages/Login.tsx` - Removed from routing (replaced by modal)
- `frontend/src/App.tsx` - New routing: landing at `/`, app routes at root level
- `frontend/src/pages/NetworkMonitor.tsx` - Live data: dashboard stats, traffic stats, top talkers, detection alerts, SIEM events
- `frontend/src/lib/api.ts` - 401 interceptor scoped to auth endpoints only
- `frontend/src/stores/auth.ts` - Simplified persist config, removed _hasHydrated
- `frontend/src/components/AuthGuard.tsx` - Token + isAuthenticated double-check
- `frontend/src/pages/Landing.tsx` - Auto-redirect when authenticated
- `backend/auth-service/app/main.py` - Moved Pydantic schemas before function definitions
- `docker-compose.yml` - Removed auth strip-prefix, fixed JWT_EXPIRATION → JWT_EXPIRATION_HOURS
- `backend/correlation-service/` - NEW: Full FastAPI microservice (main.py, config.py, database.py, models/correlation.py, schemas/correlation.py, services/correlation_engine.py, api/v1/*)
- `backend/enrichment-service/` - NEW: Full FastAPI microservice (main.py, config.py, database.py, services/enrichment.py, api/v1/enrich.py, schemas/enrichment.py)
- `backend/correlation-service/Dockerfile` - Docker build configuration
- `backend/enrichment-service/Dockerfile` - Docker build configuration
- `backend/correlation-service/requirements.txt` - Python dependencies
- `backend/enrichment-service/requirements.txt` - Python dependencies
- `backend/siem-app/app/core/config.py` - Added CORRELATION_CHANNEL config
- `backend/siem-app/app/services/security_service.py` - Added Redis publish to correlation channel
- `docker-compose.yml` - Added correlation-service and enrichment-service with Traefik routing, frontend env vars
- `frontend/src/vite-env.d.ts` - Added VITE_CORRELATION_URL, VITE_ENRICHMENT_URL
- `frontend/src/lib/api.ts` - Added correlationApi and enrichmentApi clients
- `frontend/src/types/api.ts` - Added CorrelationAlert, CorrelationAlertStats, GeoEnrichment types
- `frontend/src/pages/SIEM.tsx` - Added "Correlation" tab with alerts table

---

*Last Updated: April 16, 2026*
*Review Quarterly*
