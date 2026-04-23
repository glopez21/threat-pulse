# ThreatPulse Modularization Strategy

> Audit and strategy for extracting reusable modules from existing projects to serve ThreatPulse as the central platform, while identifying projects that should remain standalone.

---

## 1. Executive Summary

Across 16 audited projects, there is substantial overlap with ThreatPulse and significant unique functionality trapped in isolated repos. This strategy identifies **7 extractable modules** that should be pulled into ThreatPulse as core services, **4 standalone projects** that should remain independent, and **5 portfolio/learning projects** that should be archived or merged.

The guiding principles are:

1. **ThreatPulse is the core** — it already has a microservices architecture (FastAPI + React). New modules plug in as microservices.
2. **Avoid duplication** — overlapping SIEM implementations (soc-siem, complete_SIEM, siem-dashboard) should be consolidated.
3. **Standalone projects serve different audiences** — tools like tshark-capture, wazuh-traffic-generator, and opsforge solve different problems and should remain independent.
4. **Extract unique logic, discard redundant shells** — many projects duplicate auth, database, and routing boilerplate. Extract only the novel logic.

---

## 2. Current Project Inventory

### 2.1 ThreatPulse (Core Platform)

**Tech Stack:** FastAPI (Python), React/TypeScript, PostgreSQL, TimescaleDB, Redis, Traefik, Docker Compose, Prometheus/Grafana

**Existing Services:**
| Service | Purpose |
|---|---|
| auth-service | JWT auth, RBAC, user management |
| siem-app | Log ingestion, detection rules, event correlation |
| incident-response | Incident lifecycle, evidence, playbooks |
| network-monitor | Traffic analysis, port/vuln/wifi scanning, anomaly detection |
| vuln-scanner | CVE tracking, CVSS scoring, nmap scanning |
| security-orchestrator | ML anomaly detection, AI agent, security prediction |
| container-monitor | Docker container monitoring and management |
| threat-intel | IOC lookup, multi-source feed aggregation |
| siem-dashboard | Legacy SIEM dashboard (Flask) |
| security-automation | Standalone Python security tools |
| frontend | React/TypeScript SPA with 15 pages |

**Gaps Identified:**
- No correlation engine (only regex-based detection)
- No multi-channel alerting (only basic alerts in DB)
- No GeoIP/data enrichment
- No SIEM query client (Splunk/Elastic/Graylog)
- No IOC extraction utility
- No alert triage/scoring
- No threat hunting module
- No evidence collection tooling
- No playbook templates (54 templates exist but no execution engine)
- No Suricata IDS integration
- No tshark/packet capture
- No PDF/report generation
- No Sigma/YARA rule management
- No news/threat intel scraping
- No log collection agents (Windows/Linux)
- n8n automation directory is empty

---

### 2.2 Audited Projects Summary

| Project | Type | Overlap with ThreatPulse | Unique Value | Recommendation |
|---|---|---|---|---|
| soc-automation | Toolkit | Medium (playbooks, threat-intel) | Alert correlation, IOC extraction, SIEM query client, triage, blocklists | **Extract as modules** |
| soc-siem | App | High (full SIEM) | Windows/Linux agents, email/Slack alerting, 30 detection patterns | **Extract agents + patterns** |
| complete_SIEM | App | Very High (full SIEM) | Correlation engine, GeoIP enrichment, multi-output, PDF reporting | **Extract as modules** |
| siem-dashboard | App | High (subset of ThreatPulse) | Minimal unique value | **Archive** |
| threat-hunting-analytics | Toolkit | Low (playbooks, rules) | Sandbox analyzer, Sigma/YARA rules, MITRE mapping, hunt reports | **Extract as module** |
| incident-response | Toolkit | Medium (IR playbooks) | Evidence collector, checklists, report templates | **Extract as module** |
| netwatch | App | High (network monitoring) | Suricata IDS integration, advanced ML detection | **Merge unique parts** |
| tshark-capture | Tool | Low (packet analysis) | TShark integration, statistical + ML detectors, flow aggregation | **Standalone project** |
| wazuh-traffic-generator | Tool | None | Realistic SOC test data generation | **Standalone project** |
| real-time-pipeline | Infra | Low (data pipeline pattern) | Kafka→Spark→ES streaming architecture | **Standalone project** |
| Network_Analitics | Collection | Medium (network tools) | ML anomaly detection, multi-language analyzers, pcap processing | **Extract ML models** |
| News_Analytics | Collection | Low (threat intel) | News scraping, ML summarization, ETL pipeline | **Extract as threat intel module** |
| soc-analyst-portfolio | Portfolio | High (SIEM, IR, detection) | Sigma rules, IDS/PACKET analysis, AD attack simulation | **Extract Sigma rules + IDS** |
| cybersecurity-portfolio | Portfolio | High (SIEM, scanner, orchestrator) | Go network scanner, password tools | **Extract password tools** |
| opsforge | Infra | None | Full DevOps lab stack | **Standalone project** |
| concept-master | UI Template | None | Admin dashboard template | **Archive** |

---

## 3. Module Extraction Plan

### Module 1: `tp-correlation` — Alert Correlation Engine

**Source:** `complete_SIEM/src/correlation/`

**What it provides:**
- 10 built-in correlation rules (SSH brute force, port scanning, privilege escalation, data exfiltration, web attack chains, malware indicators, account compromise, lateral movement, service disruption, suspicious process)
- Threshold, sequence, and aggregation correlation types
- `StateTracker` for session-based analysis
- Risk scoring with MITRE ATT&CK technique mapping
- Kill chain staging

**How to integrate:**
- New FastAPI microservice: `backend/correlation-service/`
- Consumes events from ThreatPulse SIEM via Redis pub/sub or internal API
- Outputs correlated alerts back to ThreatPulse alert system
- Replace ThreatPulse's current simple regex detection with this engine

**Priority:** HIGH — This is the biggest gap in ThreatPulse.

---

### Module 2: `tp-enrichment` — Data Enrichment Service

**Source:** `complete_SIEM/src/enrichment/`

**What it provides:**
- GeoIP lookups (MaxMind GeoIP2 + IPinfo fallback)
- Reverse DNS resolution
- Threat intelligence integration (abuse.ch Feodo Tracker, URLhaus, Emerging Threats)
- `ThreatIntelProvider` for IP/URL reputation checking
- `AssetDatabase` for infrastructure context

**How to integrate:**
- New FastAPI microservice: `backend/enrichment-service/`
- Enriches SIEM events and alerts with geographic, DNS, and threat intel context
- Caches results in Redis with TTL
- Extends ThreatPulse's existing threat-intel feed aggregator

**Priority:** HIGH — Enrichment is critical for SOC analysts.

---

### Module 3: `tp-alerting` — Multi-Channel Alert Service

**Sources:** `soc-siem/alerts.py` (email/Slack), `complete_SIEM/src/alerts/` (Telegram/Discord/PagerDuty/Slack/Email)

**What it provides:**
- Unified multi-channel alerting: Telegram, Discord, PagerDuty, Slack, Email (SMTP with HTML)
- Rate limiting per channel
- Template-based alert formatting
- Severity-based routing (critical → PagerDuty, high → Slack, info → Email)

**How to integrate:**
- New FastAPI microservice: `backend/alerting-service/`
- Receives alerts from ThreatPulse services via Redis pub/sub
- Extends ThreatPulse's current minimal alert system
- Configuration via existing ThreatPulse config system

**Priority:** MEDIUM — ThreatPulse currently stores alerts in DB but doesn't push them.

---

### Module 4: `tp-agents` — Log Collection Agents

**Source:** `soc-siem/agents/`

**What it provides:**
- `WindowsAgent`: Collects Windows Event Logs (Security, System, Application, PowerShell) with MITRE mapping for 15+ Event IDs
- `LinuxAgent`: Tails `/var/log/auth.log`, `/var/log/syslog`, `/var/log/cron`, `/var/log/kern.log` with SSH/sudo parsing
- `DockerCollector`: Real-time container log streaming (already exists in ThreatPulse's container-monitor)

**How to integrate:**
- Standalone Python packages (not microservices — they run on remote hosts)
- Package as `threatpulse-agent-win` and `threatpulse-agent-linux`
- Agents push events to ThreatPulse SIEM API endpoint
- Add agent registration/authentication to auth-service

**Priority:** MEDIUM — Critical for production SIEM deployments.

---

### Module 5: `tp-hunting` — Threat Hunting Toolkit

**Sources:** `threat-hunting-analytics/`, `soc-analyst-portfolio/detection-rules-sigma/`, `soc-analyst-portfolio/ids-packet-analysis/`

**What it provides:**
- Sigma rule management (conversion to Wazuh/Splunk/Elastic formats)
- YARA rule management
- Sandbox report analyzer (Cuckoo/Any.Run)
- MITRE ATT&CK coverage mapping
- Hunt playbook templates (YAML)
- Hunt report templates (JSON)
- Grafana dashboards for hunting visualizations

**How to integrate:**
- New FastAPI microservice: `backend/hunting-service/`
- Sigma rule CRD endpoint for rule management and conversion
- YARA rule storage and deployment endpoint
- MITRE coverage heatmap in frontend
- Sandbox report upload and analysis
- Links to ThreatPulse's incident-response playbooks

**Priority:** MEDIUM — Proactive threat hunting differentiates ThreatPulse.

---

### Module 6: `tp-forensics` — Evidence Collection & Forensics

**Source:** `incident-response/scripts/evidence_collector.py`, `incident-response/`

**What it provides:**
- Automated forensic evidence collection (memory dumps, system logs, registry hives, browser history)
- Chain-of-custody metadata (JSON manifests)
- IR checklists (phase-based markdown)
- IR report templates (JSON)
- Phishing, malware, and data breach playbook templates (YAML)

**How to integrate:**
- Extend ThreatPulse's existing `backend/incident-response/` service
- Add evidence collection API endpoints
- Integrate evidence with ThreatPulse's existing evidence module
- Add playbook template browser to frontend

**Priority:** LOW — Extends existing functionality.

---

### Module 7: `tp-news-intel` — Threat Intelligence News Pipeline

**Source:** `News_Analytics/`

**What it provides:**
- Multi-source cybersecurity news scraping (The Hacker News, NetworkWorld, The Register, CyberNews, GBHackers)
- ML-based abstractive summarization (BART-large-CNN)
- NLP pipeline: topic classification, sentiment analysis, NER
- CVE prioritization model
- IOC extraction from news articles
- ETL pipeline (SQLite → PostgreSQL)

**How to integrate:**
- New FastAPI microservice: `backend/news-intel-service/`
- Scheduled scraping (cron/n8n) feeds articles into ThreatPulse
- Summarized threat intelligence surfaced in ThreatPulse dashboard
- IOC extraction feeds into ThreatPulse's threat-intel service
- CVE prioritization enriches ThreatPulse's vuln-scanner

**Priority:** LOW — Nice-to-have enrichment source.

---

### Additional Extractions (Not Full Modules)

| What | Source | Integration Point |
|---|---|---|
| Detection patterns (30+ regex) | `soc-siem/config.py` | Merge into ThreatPulse siem-app rules engine |
| Blocklist manager | `soc-automation/threat-intel/blocklist_manager.py` | Add to ThreatPulse threat-intel feeds |
| IOC extractor | `soc-automation/scripts/ioc_extractor.py` | Add to ThreatPulse threat-intel as utility |
| Alert triage | `soc-automation/scripts/alert_triage.py` | Add to ThreatPulse correlation-service |
| SIEM query client | `soc-automation/integrations/siem/` | Add to ThreatPulse as external SIEM integration |
| Report generation (PDF) | `complete_SIEM/src/reporting/` | Add to ThreatPulse reports page |
| Multi-output (ES/Splunk/Syslog) | `complete_SIEM/src/outputs/` | Add to ThreatPulse siem-app as forwarding outputs |
| Extension/plugin system | `complete_SIEM/src/extensions/` | Adopt pattern in ThreatPulse siem-app |
| Suricata IDS config | `netwatch/configs/suricata/` | Add as optional IDS integration in ThreatPulse network-monitor |
| ML anomaly models (isolation forest, autoencoder) | `Network_Analitics/network-anomaly-*` | Add to ThreatPulse security-orchestrator |
| Password tools (Python+Go) | `cybersecurity-portfolio/password-tools*` | Add to ThreatPulse `tools/` (currently empty) |
| Grafana dashboards | `soc-automation/dashboards/`, `threat-hunting-analytics/visualizations/` | Deploy alongside ThreatPulse monitoring stack |

---

## 4. Standalone Projects

These projects solve fundamentally different problems and should remain independent repos with their own release cycles.

### 4.1 `tshark-capture` — Network Packet Capture & Analysis

**Why standalone:** Low-level packet capture tool that operates as a CLI/API, not a web service. Targets network engineers and forensics analysts who don't need a full SOC platform. Different user persona.

**Action:** Keep as standalone. Add a ThreatPulse integration endpoint (tshark-capture can optionally POST parsed events to ThreatPulse SIEM API).

---

### 4.2 `wazuh-traffic-generator` — SOC Test Data Generator

**Why standalone:** Testing/validation tool. No runtime dependency on ThreatPulse. Used to test ANY SIEM, not just ThreatPulse.

**Action:** Keep as standalone. Add ThreatPulse-compatible event format as an output option.

---

### 4.3 `real-time-pipeline` — Streaming Data Infrastructure

**Why standalone:** Infrastructure pattern (Kafka→Spark→ES) applicable to any data domain, not just security. Could evolve into a general-purpose streaming framework.

**Action:** Keep as standalone. Consider creating a `threatpulse-streaming` adapter that uses this pipeline pattern for high-volume log ingestion.

---

### 4.4 `opsforge` — DevOps Infrastructure Lab

**Why standalone:** Full-stack DevOps platform. Different audience (DevOps engineers, not SOC analysts). ThreatPulse can reference opsforge for deployment infrastructure.

**Action:** Keep as standalone. Use OpsForge patterns for ThreatPulse's own deployment automation.

---

### 4.5 `Network_Analitics` (Multi-Language Analyzers)

**Why standalone:** Language experiment collection (Go, Rust, Zig implementations). Not suitable as a ThreatPulse module. However, the ML models should be extracted.

**Actions:**
- Extract ML anomaly models (isolation forest, autoencoder, PyTorch) into ThreatPulse security-orchestrator
- Keep language-specific implementations (Go, Rust, Zig) as standalone portfolio/experiment projects
- `pcap-processor` and `network-traffic-analyzer` can be merged into `tshark-capture` or kept standalone

---

## 5. Projects to Archive or Merge

| Project | Action | Reason |
|---|---|---|
| `siem-dashboard` (standalone) | **Archive** | Subset of soc-siem, which is itself a subset of ThreatPulse. No unique value. |
| `concept-master` | **Archive** | Unrelated admin template. No security value. |
| `cysec` | **Archive** | Contains only a README and empty logs directory. |
| `soc-analyst-portfolio/siem-dashboard` | **Merge detection patterns** → ThreatPulse, then archive | 20+ patterns already covered by soc-siem/complete_SIEM |
| `soc-analyst-portfolio/siem-home-lab` | **Keep** as learning guide | Valuable onboarding documentation |
| `cybersecurity-portfolio/siem-dashboard` | **Archive** | Duplicate of soc-siem/siem-dashboard |
| `cybersecurity-portfolio/siem-app` | **Archive** | Subset of ThreatPulse siem-app |
| `cybersecurity-portfolio/security-automation` | **Archive** | Already in ThreatPulse security-automation |
| `cybersecurity-portfolio/security-orchestrator` | **Archive** | Already in ThreatPulse security-orchestrator |
| `cybersecurity-portfolio/network-monitor` | **Archive** | Already in ThreatPulse network-monitor |
| `cybersecurity-portfolio/vuln-scanner` | **Archive** | Already in ThreatPulse vuln-scanner |
| `cybersecurity-portfolio/incident-response` | **Merge playbook templates** → ThreatPulse, then archive | Already in ThreatPulse |

---

## 6. Implementation Phases

### Phase 1: Foundation (4-6 weeks)

Extract the two highest-priority modules that fill the biggest gaps in ThreatPulse:

1. **`tp-correlation`** — Pull correlation engine from `complete_SIEM/src/correlation/`
   - Create `backend/correlation-service/` with FastAPI microservice
   - Wire to Traefik routing in `docker-compose.yml`
   - Build Redis pub/sub bridge between siem-app and correlation-service
   - Frontend: Add correlation alerts view to SIEM page

2. **`tp-enrichment`** — Pull enrichment from `complete_SIEM/src/enrichment/`
   - Create `backend/enrichment-service/` with FastAPI microservice
   - Add GeoIP database to Docker Compose
   - Wire enrichment into siem-app log processing pipeline
   - Frontend: Add geo/location data to event views

### Phase 2: Alerting & Agents (4-6 weeks)

3. **`tp-alerting`** — Pull multi-channel alerting
   - Create `backend/alerting-service/` with FastAPI microservice
   - Add Telegram/Discord/PagerDuty/Slack/Email channels
   - Wire to ThreatPulse alert events via Redis
   - Frontend: Add alert channel configuration to Settings page

4. **`tp-agents`** — Package log collection agents
   - Create `agents/` directory at project root
   - Package `threatpulse-agent-linux` and `threatpulse-agent-win`
   - Add agent registration API to auth-service
   - Add agent management to frontend

### Phase 3: Hunting & Forensics (4-6 weeks)

5. **`tp-hunting`** — Pull hunting toolkit
   - Create `backend/hunting-service/` with FastAPI microservice
   - Sigma rule management UI in frontend
   - YARA rule management
   - Sandbox report upload and analysis
   - MITRE coverage heatmap

6. **`tp-forensics`** — Extend incident-response
   - Add evidence collection endpoints to existing incident-response service
   - Integrate playbook templates from `incident-response/playbooks/`
   - Frontend: evidence timeline and collection UI

### Phase 4: Intelligence & Polish (4-6 weeks)

7. **`tp-news-intel`** — Pull news intelligence pipeline
   - Create `backend/news-intel-service/` with FastAPI microservice
   - Scheduled scraping via n8n workflows
   - Frontend: News intelligence feed in ThreatIntel page

8. **Merged utilities** — Pull detection patterns, blocklists, IOC extractor, reports, Suricata configs, password tools, Grafana dashboards
   - Merge 30+ detection patterns from soc-siem into siem-app
   - Add blocklist manager to threat-intel
   - Add IOC extractor to threat-intel
   - Add PDF report generation to backend
   - Add Suricata config as optional network-monitor integration
   - Re-export ML anomaly models into security-orchestrator
   - Deploy additional Grafana dashboards

---

## 7. Architecture After Modularization

```
                        ┌─────────────────────────┐
                        │    React Frontend SPA    │
                        │  (15 pages + 6 new)      │
                        └────────────┬────────────┘
                                     │
                        ┌────────────┴────────────┐
                        │   Traefik API Gateway    │
                        │   (PathPrefix routing)   │
                        └────────────┬────────────┘
                                     │
       ┌──────┬──────┬──────┬──────┬──────┬──────┬──────┬──────┬──────┬──────┐
       │      │      │      │      │      │      │      │      │      │      │
    auth   siem   inc-   net-  vuln  secu  cont  threat corr  enri  alert
    svc    app    resp   mon   scan  orch  mon   intel  svc    chm   svc
                            │     │     │
                          (+suricata)  │
                                     │
       ┌──────┬──────┬──────┬──────┐
       │      │      │      │      │
     hunt   foren  news   agents  ...
     svc    sics   intel  (remote)

                    ┌─────────┐
                    │  Redis  │ (pub/sub between services)
                    └─────────┘
                    ┌───────────────────┐
                    │ PostgreSQL         │
                    │ + TimescaleDB     │
                    └───────────────────┘
                    ┌─────────┐
                    │GeoIP DB │ (MaxMind)
                    └─────────┘
```

**New Services Added:**
- `correlation-service` — Alert correlation engine
- `enrichment-service` — GeoIP, DNS, threat intel enrichment
- `alerting-service` — Multi-channel alert routing
- `hunting-service` — Threat hunting toolkit
- `news-intel-service` — Cybersecurity news intelligence

**Extended Services:**
- `incident-response` — Evidence collection and forensics
- `threat-intel` — Blocklists, IOC extraction, news feed
- `network-monitor` — Suricata IDS integration
- `security-orchestrator` — Additional ML models
- `siem-app` — Multi-output forwarding, detection patterns

---

## 8. Recommended Target Architecture for Monorepo

To make this manageable, consider restructuring ThreatPulse as a monorepo:

```
threat-pulse/
├── backend/
│   ├── auth-service/
│   ├── siem-app/
│   ├── incident-response/
│   ├── network-monitor/
│   ├── vuln-scanner/
│   ├── security-orchestrator/
│   ├── container-monitor/
│   ├── siem-dashboard/
│   ├── security-automation/
│   ├── threat-intel/
│   ├── correlation-service/        ← NEW (from complete_SIEM)
│   ├── enrichment-service/         ← NEW (from complete_SIEM)
│   ├── alerting-service/           ← NEW (from soc-siem + complete_SIEM)
│   ├── hunting-service/            ← NEW (from threat-hunting-analytics)
│   ├── news-intel-service/         ← NEW (from News_Analytics)
│   └── gateway/                    (Traefik proxy)
├── frontend/
├── agents/                         ← NEW (from soc-siem/agents)
│   ├── threatpulse-agent-linux/
│   └── threatpulse-agent-win/
├── automation/
│   ├── playbooks/
│   └── n8n/
├── monitoring/
├── simulator/
├── config/
├── tools/
│   ├── network-scanner/            ← NEW (from cybersecurity-portfolio)
│   └── password-tools/             ← NEW (from cybersecurity-portfolio)
├── docker-compose.yml
└── ...
```

---

## 9. Risk Assessment

| Risk | Mitigation |
|---|---|
| Breaking existing ThreatPulse services during integration | Use Redis pub/sub for async communication; no direct DB coupling between new services |
| Duplicate code between extraction sources | Extract once, delete from source; don't maintain two copies |
| ML model compatibility (scikit-learn, PyTorch, TensorFlow versions) | Standardize on scikit-learn + PyTorch only; drop TensorFlow dependencies |
| Frontend complexity increases with new pages | Lazy-load pages; maintain existing React Router pattern |
| Docker Compose becomes unwieldy with 15+ services | Use profiles (existing pattern) — core, security, intel, hunting |
| Agent security (remote log collection) | Require API token auth; use mTLS for agent→SIEM communication |
| GeoIP database licensing (MaxMind) | Support both MaxMind GeoIP2 (requires license) and IPinfo (free tier) |

---

## 10. Quick Wins (Can Do Now)

These are small extractions that can be done in a day each:

1. **Merge 30+ detection patterns** from `soc-siem/config.py` → `threat-pulse/backend/siem-app/`
2. **Add blocklist manager** from `soc-automation/threat-intel/blocklist_manager.py` → `threat-pulse/backend/threat-intel/`
3. **Add IOC extractor** from `soc-automation/scripts/ioc_extractor.py` → `threat-pulse/backend/threat-intel/`
4. **Add alert triage** from `soc-automation/scripts/alert_triage.py` → `threat-pulse/backend/siem-app/` or new `correlation-service/`
5. **Deploy Grafana dashboards** from `soc-automation/dashboards/` → `threat-pulse/monitoring/grafana/`
6. **Add password tools** to `threat-pulse/tools/password-tools/`
7. **Fill empty placeholders** in `threat-pulse/tools/network-scanner/` with Go scanner

---

## 11. Summary Decision Matrix

| Project | Extract Modules | Merge Into ThreatPulse | Keep Standalone | Archive |
|---|---|---|---|---|
| soc-automation | ✅ 5 utilities | ✅ | | |
| soc-siem | ✅ agents, patterns, alerting | ✅ | | |
| complete_SIEM | ✅ correlation, enrichment, alerting, reporting | ✅ | | |
| siem-dashboard | | | | ✅ |
| threat-hunting-analytics | ✅ hunting toolkit | ✅ | | |
| incident-response | ✅ evidence, playbooks | ✅ | | |
| netwatch | ✅ Suricata config | ✅ | | |
| tshark-capture | | | ✅ | |
| wazuh-traffic-generator | | | ✅ | |
| real-time-pipeline | | | ✅ | |
| Network_Analitics | ✅ ML models | ✅ | ✅ (language variants) | |
| News_Analytics | ✅ scraping + NLP | ✅ | | |
| soc-analyst-portfolio | ✅ Sigma + IDS rules | ✅ | | |
| cybersecurity-portfolio | ✅ unique tools | ✅ | | ✅ (duplicates) |
| opsforge | | | ✅ | |
| concept-master | | | | ✅ |
| cysec | | | | ✅ |