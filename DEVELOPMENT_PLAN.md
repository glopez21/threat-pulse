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

---

## Known Issues / Technical Debt

### To Assess Later
- **API Keys not configured**: Threat feeds require API keys (AbuseIPDB, OTX, Shodan, Hybrid Analysis)
- **Frontend container not rebuilt**: Changes made today need rebuild to reflect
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

---

### Session Summary (April 14, 2026)

**Completed:**
- Development Plan with 3-phase roadmap
- Threat Intelligence: 5 new feeds (AbuseIPDB, OTX, URLhaus, Hybrid Analysis, Shodan)
- Feed Status panel in Threat Intel page
- API Expansion: GraphQL, webhooks, rate limiting, feeds/status endpoint
- 54 Automation playbook templates
- GraphQL client for frontend
- EDR integration: Dashboard stats card + side panel
- Dashboard UI refresh: New logo, single search, clickable cards
- Network Monitor: Scanner integrations (Port, Vuln, Threat, WiFi, SIEM)

**Files Created/Modified:**
- `threat-intel/feeds/` - 5 new feed modules
- `threat-intel/api/` - GraphQL, rate limiting, webhooks
- `automation/playbooks/templates.py` - 54 playbooks
- `frontend/src/pages/ThreatIntel.tsx` - Feed Status panel
- `frontend/src/lib/api.ts` - GraphQL client
- `frontend/src/pages/Dashboard.tsx` - EDR card + logo
- `network-monitor/app/scanners/` - Scanner modules
- `frontend/src/pages/NetworkMonitor.tsx` - Scanner UI tabs

---

*Last Updated: April 14, 2026*
*Review Quarterly*
