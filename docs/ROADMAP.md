# ThreatPulse Roadmap

## Vision

Transform ThreatPulse into the definitive unified SOC platform—a single pane of glass that combines incident response, SIEM, network monitoring, vulnerability scanning, threat intelligence, malware analysis, and AI-powered automation for security teams of all sizes.

---

## Phase 1: Foundation (Months 1-3)

**Focus**: Core reliability, API expansion, new threat sources

### 1.1 API Expansion
- [ ] RESTful API for all services
- [ ] OpenAPI/Swagger documentation

### 1.2 Threat Intelligence Expansion
- [x] AbuseIPDB integration
- [x] AlienVault OTX integration
- [x] Hybrid Analysis integration
- [x] URLhaus integration
- [x] Shodan integration
- [ ] Auto-IOC blocking (firewall integration)

### 1.3 Automation/Workflows
- [x] Pre-built playbook templates (54+)
- [x] Automated response actions (block IP, disable user, quarantine)
- [x] Scheduled tasks
- [x] Custom workflow builder UI
- [x] SOAR integration hooks

### 1.4 Reliability
- [ ] Comprehensive test suite
- [ ] Error handling improvements
- [ ] Health checks for all services
- [ ] Backup/restore functionality

### 1.5 Modularization (Phase 2)

| Module | Priority | Status |
|--------|----------|--------|
| alerting-service | P0 | ✅ Completed |
| hunting-service | P0 | Planned |
| forensics-service | P1 | Planned |
| playbook-builder | P1 | Planned |
| news-intel-service | P2 | Planned |

See [IMPLEMENTATION.md](IMPLEMENTATION.md) for detailed module specifications.

---

## Phase 2: Intelligence (Months 4-6)

**Focus**: AI/ML enhancements, visualization, malware analysis

### 2.1 Advanced AI/ML
- [ ] LLM-powered incident analysis (expand Ollama)
- [ ] Automated threat hunting queries
- [ ] Predictive analytics (breach likelihood)
- [ ] Natural language search for logs
- [ ] AI-generated incident summaries

### 2.2 Visualization Enhancements
- [ ] Attack chain visualization
- [ ] Interactive network topology map
- [ ] Threat landscape dashboards
- [ ] Geographic IP mapping
- [ ] Real-time incident timeline

### 2.3 Malware Analysis
- [ ] Sandbox integration (Cuckoo/CAPEv2)
- [ ] Static file analysis
- [ ] YARA rule management
- [ ] Malware repository
- [ ] Behavioral analysis dashboard

### 2.4 Reporting
- [ ] Automated compliance reports (PCI-DSS, HIPAA, SOC2)
- [ ] Executive summary generation
- [ ] KPI dashboards
- [ ] Scheduled report delivery
- [ ] Custom report builder

---

## Phase 3: Platform (Months 7-12)

**Focus**: Enterprise features, scaling, ecosystem

### 3.1 Enterprise Features
- [ ] Multi-tenant support
- [ ] LDAP/Active Directory integration
- [ ] SAML/OAuth SSO
- [ ] Audit logging (compliance)
- [ ] Role-based access (finer granularity)

### 3.2 Scaling
- [ ] Horizontal scaling architecture
- [ ] Kubernetes deployment manifests
- [ ] Distributed TimescaleDB
- [ ] Message queue (RabbitMQ/Kafka)
- [ ] Auto-scaling rules

### 3.3 Ecosystem
- [ ] Splunk integration
- [ ] TheHive integration
- [ ] Cortex integration
- [ ] Slack/Teams notifications
- [ ] ServiceNow ticketing
- [ ] Cloud SIEM connectors (AWS, Azure, GCP)

### 3.4 EDR Integration
- [ ] OpenEDR integration
- [ ] CrowdStrike Falcon integration
- [ ] Microsoft Defender for Endpoint
- [ ] OSQuery fleet management

---

## Priority Matrix

| Feature | Impact | Effort | Priority |
|---------|--------|--------|----------|
| alerting-service | High | Medium | P0 |
| hunting-service | High | Medium | P0 |
| forensics-service | Medium | Medium | P1 |
| playbook-builder | High | High | P1 |
| news-intel-service | Medium | Medium | P2 |
| Advanced visualizations | Medium | High | P1 |
| LLM incident analysis | High | High | P1 |
| Malware sandbox | Medium | High | P1 |
| Enterprise auth (LDAP) | High | Medium | P2 |
| Multi-tenancy | High | High | P2 |
| K8s deployment | Medium | High | P2 |

---

## Technical Debt

### Frontend
- [ ] Migrate from JavaScript to TypeScript (partial)
- [ ] Add unit tests (Jest/Vitest)
- [ ] E2E tests (Playwright)
- [ ] Component library standardization

### Backend
- [ ] Add comprehensive test coverage
- [ ] API versioning strategy
- [ ] Deprecation roadmap
- [ ] Performance profiling

### Infrastructure
- [ ] Prometheus metrics standardization
- [ ] Structured logging
- [ ] Distributed tracing (Jaeger)
- [ ] Chaos engineering

---

## Success Metrics

- **User Adoption**: Active users, session duration
- **Incident Response Time**: Mean time to detect (MTTD), mean time to respond (MTTR)
- **Automation Usage**: Playbooks executed, time saved
- **Threat Coverage**: IOCs enriched, feeds integrated
- **System Reliability**: Uptime, error rates, response times

---

## Quick Wins (Can Do Now)

These are small improvements that can be done in a day each:

1. **Merge 30+ detection patterns** from `soc-siem/config.py` → `threat-pulse/backend/siem-app/` ✅ (seeded via `rule_catalog.py`)
2. **Add blocklist manager** from `soc-automation/threat-intel/blocklist_manager.py` → `threat-pulse/backend/threat-intel/`
3. **Add IOC extractor** from `soc-automation/scripts/ioc_extractor.py` → `threat-pulse/backend/threat-intel/`
4. **Deploy Grafana dashboards** from `soc-automation/dashboards/` → `threat-pulse/monitoring/grafana/`
5. **Add password tools** to `threat-pulse/tools/password-tools/`
6. **Fill empty placeholders** in `threat-pulse/tools/network-scanner/`

---

## Contributing

See [DEVELOPMENT.md](DEVELOPMENT.md) for setup instructions.

---

*Last Updated: April 16, 2026*
*Review Quarterly*
