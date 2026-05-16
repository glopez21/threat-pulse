# ThreatPulse Module Implementation Plan

## Executive Summary

This plan outlines the implementation of 5 new modular services for ThreatPulse, following the modularization strategy defined in `MODULARIZATION_STRATEGY.md`. Each module is designed as a standalone FastAPI microservice that integrates with the existing ThreatPulse architecture via Redis pub/sub and REST APIs.

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                           ThreatPulse Platform                                │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  ┌─────────────┐     ┌─────────────┐     ┌─────────────┐                   │
│  │  Frontend   │────▶│   Traefik   │────▶│  Auth Svc   │                   │
│  │   (React)   │     │  (Gateway)  │     │  (JWT/RBAC) │                   │
│  └─────────────┘     └─────────────┘     └─────────────┘                   │
│         │                   │                                                │
│         │                   ▼                                                │
│         │    ┌──────────────────────────────────────────┐                   │
│         │    │         Existing Services                 │                   │
│         │    ├──────────────────────────────────────────┤                   │
│         │    │ auth-service    │ siem-app              │                   │
│         │    │ incident-resp   │ network-monitor        │                   │
│         │    │ vuln-scanner    │ security-orchestrator  │                   │
│         │    │ threat-intel    │ container-monitor      │                   │
│         │    │ correlation-svc │ enrichment-svc          │                   │
│         │    └──────────────────────────────────────────┘                   │
│         │                                                                 │
│         │    ┌──────────────────────────────────────────┐                   │
│         │    │         NEW MODULES (Phase 2)            │                   │
│         │    ├──────────────────────────────────────────┤                   │
│         │    │ alerting-service  │ hunting-service      │                   │
│         │    │ forensics-svc    │ playbook-builder      │                   │
│         │    │ news-intel-svc  │                       │                   │
│         │    └──────────────────────────────────────────┘                   │
│         │                                                                  │
│         └───────────────────────────────────────────────────────────────────▶│
│                         React Pages (15 + 5 new)                              │
│                                                                              │
├─────────────────────────────────────────────────────────────────────────────┤
│                           Shared Infrastructure                               │
│  ┌────────────────┐  ┌────────────────┐  ┌────────────────┐                │
│  │  PostgreSQL    │  │     Redis      │  │  TimescaleDB   │                │
│  │  (Main DB)     │  │  (Pub/Sub)     │  │  (SIEM Logs)   │                │
│  └────────────────┘  └────────────────┘  └────────────────┘                │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## Module 1: tp-alerting — Multi-Channel Alert Service

### Purpose
Send security alerts via Email, Slack, Discord, Telegram, and PagerDuty with severity-based routing and rate limiting.

### Source Code
- `complete_SIEM/src/alerts/` — Telegram, Discord, PagerDuty channels
- `soc-siem/alerts.py` — Email and Slack channels

### Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                    Alerting Service                              │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  ┌──────────┐    ┌──────────┐    ┌──────────┐    ┌──────────┐ │
│  │  Email   │    │  Slack   │    │ Discord  │    │Telegram  │ │
│  │ Channel  │    │ Channel  │    │ Channel  │    │ Channel  │ │
│  └────┬─────┘    └────┬─────┘    └────┬─────┘    └────┬─────┘ │
│       │               │               │               │        │
│       └───────────────┴───────┬───────┴───────────────┘        │
│                               │                                 │
│                        ┌──────▼──────┐                          │
│                        │ AlertRouter │                          │
│                        │(Severity    │                          │
│                        │ Routing)    │                          │
│                        └──────┬──────┘                          │
│                               │                                 │
│  ┌──────────────────────────────────────────────────────────┐  │
│  │                    Event Sources                          │  │
│  │  • SIEM alerts (Redis: alert:new)                        │  │
│  │  • Correlation alerts (Redis: correlation:alerts)        │  │
│  │  • Threat intel hits (Redis: threatintel:hits)           │  │
│  │  • Incidents (API: /api/incident/*)                      │  │
│  └──────────────────────────────────────────────────────────┘  │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

### File Structure
```
backend/alerting-service/
├── app/
│   ├── __init__.py
│   ├── main.py                 # FastAPI app
│   ├── config.py                # Configuration
│   ├── database.py              # SQLAlchemy models
│   ├── schemas/
│   │   ├── __init__.py
│   │   ├── alerts.py            # Pydantic schemas
│   │   └── channels.py          # Channel configs
│   ├── models/
│   │   ├── __init__.py
│   │   ├── alert.py             # Alert model
│   │   └── notification.py      # Notification log
│   ├── services/
│   │   ├── __init__.py
│   │   ├── alert_router.py      # Severity routing logic
│   │   └── rate_limiter.py      # Rate limiting
│   ├── channels/
│   │   ├── __init__.py
│   │   ├── base.py              # BaseChannel class
│   │   ├── email.py             # SMTP email
│   │   ├── slack.py             # Slack webhook
│   │   ├── discord.py           # Discord webhook
│   │   ├── telegram.py          # Telegram Bot API
│   │   └── pagerduty.py        # PagerDuty Events API
│   ├── api/
│   │   ├── __init__.py
│   │   └── v1/
│   │       ├── __init__.py
│   │       ├── alerts.py        # Alert endpoints
│   │       ├── channels.py      # Channel config endpoints
│   │       └── notifications.py # Notification history
│   └── subscriber.py            # Redis subscriber
├── tests/
├── Dockerfile
├── requirements.txt
└── README.md
```

### API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/v1/alerts` | Send a new alert |
| GET | `/api/v1/alerts` | List all alerts |
| GET | `/api/v1/alerts/{id}` | Get alert details |
| GET | `/api/v1/channels` | List configured channels |
| POST | `/api/v1/channels` | Add channel configuration |
| PATCH | `/api/v1/channels/{id}` | Update channel |
| DELETE | `/api/v1/channels/{id}` | Remove channel |
| GET | `/api/v1/channels/{id}/test` | Test channel connection |
| GET | `/api/v1/notifications` | Notification history |
| POST | `/api/v1/notifications/{id}/resend` | Resend notification |

### Database Schema

```sql
-- Alert subscriptions
CREATE TABLE alert_subscriptions (
    id SERIAL PRIMARY KEY,
    user_id INTEGER,
    severity VARCHAR(20),
    channels TEXT[],  -- ['email', 'slack', 'discord']
    filters JSONB,    -- Optional: filter by source, category, etc.
    created_at TIMESTAMP DEFAULT NOW(),
    updated_at TIMESTAMP DEFAULT NOW()
);

-- Notification log
CREATE TABLE notification_log (
    id SERIAL PRIMARY KEY,
    alert_id VARCHAR(100),
    channel VARCHAR(50),
    status VARCHAR(20),  -- sent, failed, rate_limited
    error_message TEXT,
    sent_at TIMESTAMP DEFAULT NOW()
);

-- Channel configurations
CREATE TABLE channel_configs (
    id SERIAL PRIMARY KEY,
    channel_type VARCHAR(50),  -- email, slack, discord, telegram, pagerduty
    name VARCHAR(100),
    config JSONB,  -- Channel-specific config (webhook URLs, tokens, etc.)
    enabled BOOLEAN DEFAULT true,
    severity_min VARCHAR(20),  -- Minimum severity for this channel
    created_at TIMESTAMP DEFAULT NOW(),
    updated_at TIMESTAMP DEFAULT NOW()
);
```

### Severity Routing Rules

| Severity | Channels | Rate Limit |
|----------|----------|------------|
| CRITICAL | PagerDuty + Slack + Email | 60/min |
| HIGH | Slack + Email | 30/min |
| MEDIUM | Slack | 10/min |
| LOW | Email (digest) | 5/min |
| INFO | (disabled) | - |

### Dependencies
- `fastapi`, `uvicorn`
- `sqlalchemy`, `asyncpg`
- `redis[hiredis]` (async)
- `aiosmtplib` (async email)
- `pydantic`, `pydantic-settings`

---

## Module 2: tp-hunting — Threat Hunting Service

### Purpose
Proactive threat hunting with Sigma rules, YARA rules, MITRE ATT&CK mapping, and sandbox analysis.

### Source Code
- `threat-hunting-analytics/rules/` — Sigma rule definitions
- `threat-hunting-analytics/TTPs/mitre_mapping.yaml` — MITRE mapping
- `threat-hunting-analytics/malware/sandbox_analyzer.py` — Sandbox analysis

### File Structure
```
backend/hunting-service/
├── app/
│   ├── __init__.py
│   ├── main.py
│   ├── config.py
│   ├── database.py
│   ├── schemas/
│   │   ├── __init__.py
│   │   ├── hunts.py
│   │   ├── sigma_rules.py
│   │   ├── yara_rules.py
│   │   └── mitre.py
│   ├── models/
│   │   ├── __init__.py
│   │   ├── hunt_session.py
│   │   ├── sigma_rule.py
│   │   ├── yara_rule.py
│   │   └── hunt_result.py
│   ├── services/
│   │   ├── __init__.py
│   │   ├── sigma_engine.py      # Sigma → query conversion
│   │   ├── yara_engine.py       # YARA matching
│   │   ├── mitre_mapper.py      # ATT&CK technique mapping
│   │   └── hunt_executor.py     # Execute hunt queries
│   ├── api/
│   │   ├── __init__.py
│   │   └── v1/
│   │       ├── __init__.py
│   │       ├── hunts.py
│   │       ├── sigma_rules.py
│   │       ├── yara_rules.py
│   │       ├── mitre.py
│   │       └── sandbox.py
│   └── templates/
│       ├── __init__.py
│       └── hunt_playbooks.py    # Pre-built hunt templates
├── rules/
│   ├── sigma/                   # Bundled Sigma rules
│   └── yara/                   # Bundled YARA rules
├── tests/
├── Dockerfile
├── requirements.txt
└── README.md
```

### API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/v1/hunts` | List hunt sessions |
| POST | `/api/v1/hunts` | Start new hunt |
| GET | `/api/v1/hunts/{id}` | Get hunt results |
| POST | `/api/v1/hunts/{id}/stop` | Stop hunt |
| GET | `/api/v1/rules/sigma` | List Sigma rules |
| POST | `/api/v1/rules/sigma` | Add Sigma rule |
| GET | `/api/v1/rules/sigma/{id}` | Get rule details |
| POST | `/api/v1/rules/sigma/{id}/convert` | Convert to SIEM query |
| DELETE | `/api/v1/rules/sigma/{id}` | Delete rule |
| GET | `/api/v1/rules/yara` | List YARA rules |
| POST | `/api/v1/rules/yara` | Add YARA rule |
| GET | `/api/v1/rules/yara/{id}/match` | Match rule against file |
| GET | `/api/v1/mitre` | Get ATT&CK matrix |
| GET | `/api/v1/mitre/coverage` | Get technique coverage |
| POST | `/api/v1/sandbox/upload` | Upload file for analysis |
| GET | `/api/v1/sandbox/{id}` | Get analysis result |
| GET | `/api/v1/playbooks` | List hunt playbooks |
| POST | `/api/v1/playbooks/{id}/execute` | Execute playbook |

### Database Schema

```sql
-- Hunt sessions
CREATE TABLE hunt_sessions (
    id SERIAL PRIMARY KEY,
    name VARCHAR(200),
    description TEXT,
    status VARCHAR(20),  -- running, completed, cancelled
    started_at TIMESTAMP DEFAULT NOW(),
    completed_at TIMESTAMP,
    created_by INTEGER
);

-- Sigma rules
CREATE TABLE sigma_rules (
    id SERIAL PRIMARY KEY,
    name VARCHAR(200),
    description TEXT,
    rule_content YAML,  -- Full Sigma rule
    mitre_tactics TEXT[],
    mitre_techniques TEXT[],
    severity VARCHAR(20),
    enabled BOOLEAN DEFAULT true,
    created_at TIMESTAMP DEFAULT NOW(),
    updated_at TIMESTAMP DEFAULT NOW()
);

-- Hunt results
CREATE TABLE hunt_results (
    id SERIAL PRIMARY KEY,
    hunt_id INTEGER REFERENCES hunt_sessions(id),
    rule_id INTEGER REFERENCES sigma_rules(id),
    event_count INTEGER,
    findings JSONB,
    matched_events JSONB,  -- Sample of matched events
    created_at TIMESTAMP DEFAULT NOW()
);

-- YARA rules
CREATE TABLE yara_rules (
    id SERIAL PRIMARY KEY,
    name VARCHAR(200),
    description TEXT,
    rule_content TEXT,  -- YARA rule text
    mitre_techniques TEXT[],
    category VARCHAR(100),
    enabled BOOLEAN DEFAULT true,
    created_at TIMESTAMP DEFAULT NOW()
);

-- MITRE ATT&CK coverage
CREATE TABLE mitre_coverage (
    id SERIAL PRIMARY KEY,
    technique_id VARCHAR(20),
    technique_name VARCHAR(200),
    tactic VARCHAR(100),
    hunt_count INTEGER DEFAULT 0,
    last_hunted TIMESTAMP,
    UNIQUE(technique_id)
);
```

### Pre-built Hunt Playbooks

1. **Suspicious PowerShell Activity** — Hunt for PowerShell execution patterns
2. **Lateral Movement Detection** — Hunt for authentication anomalies
3. **Data Exfiltration Signs** — Hunt for large outbound transfers
4. **Privilege Escalation** — Hunt for admin account misuse
5. **C2 Communication** — Hunt for beaconing patterns
6. **Credential Dumping** — Hunt for LSASS access patterns

---

## Module 3: tp-forensics — Evidence Collection Service

### Purpose
Automated forensic evidence collection for incident response with chain-of-custody tracking.

### Source Code
- `incident-response/scripts/evidence_collector.py` — Evidence collection script
- `incident-response/checklists/` — IR checklists
- `incident-response/templates/` — Report templates

### File Structure
```
backend/forensics-service/
├── app/
│   ├── __init__.py
│   ├── main.py
│   ├── config.py
│   ├── database.py
│   ├── schemas/
│   │   ├── __init__.py
│   │   ├── evidence.py
│   │   ├── collection.py
│   │   └── chain_of_custody.py
│   ├── models/
│   │   ├── __init__.py
│   │   ├── evidence_item.py
│   │   ├── collection_task.py
│   │   └── custody_record.py
│   ├── services/
│   │   ├── __init__.py
│   │   ├── memory_collector.py   # Memory dump
│   │   ├── disk_collector.py     # Disk image/evidence
│   │   ├── log_collector.py       # System logs
│   │   ├── registry_collector.py  # Windows registry
│   │   ├── browser_collector.py  # Browser history
│   │   ├── network_collector.py  # Netstat, connections
│   │   └── hash_calculator.py     # File hashing
│   ├── collectors/
│   │   ├── __init__.py
│   │   ├── base.py               # BaseCollector
│   │   ├── linux.py              # Linux evidence
│   │   └── windows.py            # Windows evidence
│   ├── api/
│   │   ├── __init__.py
│   │   └── v1/
│   │       ├── __init__.py
│   │       ├── evidence.py
│   │       ├── collections.py
│   │       ├── custody.py
│   │       └── checklists.py
│   └── manifests/
│       ├── __init__.py
│       └── templates.py          # Collection manifests
├── tests/
├── Dockerfile
├── requirements.txt
└── README.md
```

### API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/v1/evidence` | List evidence items |
| POST | `/api/v1/evidence` | Create evidence record |
| GET | `/api/v1/evidence/{id}` | Get evidence details |
| POST | `/api/v1/evidence/{id}/collect` | Trigger collection |
| GET | `/api/v1/evidence/{id}/files` | List collected files |
| POST | `/api/v1/evidence/{id}/verify` | Verify evidence integrity |
| GET | `/api/v1/evidence/{id}/custody` | Get chain of custody |
| POST | `/api/v1/evidence/{id}/custody` | Add custody record |
| GET | `/api/v1/collections` | List collection tasks |
| POST | `/api/v1/collections` | Create collection task |
| GET | `/api/v1/collections/{id}` | Get collection status |
| POST | `/api/v1/collections/{id}/cancel` | Cancel collection |
| GET | `/api/v1/checklists` | List IR checklists |
| GET | `/api/v1/checklists/{id}` | Get checklist |
| POST | `/api/v1/reports/incident` | Generate IR report |

### Evidence Types

| Type | Description | Platforms |
|------|-------------|-----------|
| memory_dump | RAM acquisition | Linux, Windows |
| disk_image | Forensic disk image | Linux, Windows |
| system_logs | OS logs | Linux, Windows |
| application_logs | App-specific logs | Linux, Windows |
| network_connections | Netstat, active connections | Linux, Windows |
| process_list | Running processes | Linux, Windows |
| registry | Windows registry hives | Windows |
| browser_history | Chrome, Firefox, Edge | Linux, Windows |
| bash_history | Shell command history | Linux |
| event_logs | Windows Event Viewer | Windows |
| screenshots | Desktop screenshots | Linux, Windows |
| timeline | File system timeline | Linux, Windows |

### Chain of Custody Schema

```json
{
  "evidence_id": "EV-2026-001",
  "items": [
    {
      "item_id": "EV-2026-001-001",
      "type": "memory_dump",
      "hash": "sha256:abc123...",
      "custody": [
        {
          "custodian": "analyst-001",
          "action": "collected",
          "timestamp": "2026-04-16T10:30:00Z",
          "location": "/forensics/evidence/EV-2026-001/memory.raw",
          "notes": "Memory acquired via LiME"
        },
        {
          "custodian": "analyst-002",
          "action": "transferred",
          "timestamp": "2026-04-16T11:00:00Z",
          "to": "external-lab",
          "notes": "Sent for analysis"
        }
      ]
    }
  ]
}
```

---

## Module 4: tp-playbook-builder — Visual Workflow Automation

### Purpose
Visual workflow builder for creating and executing SOAR automation playbooks.

### Source Code
- `automation/playbooks/templates.py` — Existing playbook templates
- `docs/ROADMAP.md` — Playbook builder design

### File Structure
```
backend/playbook-builder/
├── app/
│   ├── __init__.py
│   ├── main.py
│   ├── config.py
│   ├── database.py
│   ├── schemas/
│   │   ├── __init__.py
│   │   ├── playbooks.py
│   │   ├── steps.py
│   │   ├── actions.py
│   │   └── executions.py
│   ├── models/
│   │   ├── __init__.py
│   │   ├── playbook.py
│   │   ├── step.py
│   │   └── execution.py
│   ├── services/
│   │   ├── __init__.py
│   │   ├── executor.py           # Playbook execution engine
│   │   ├── action_registry.py    # Available actions
│   │   ├── approval_service.py  # Approval workflow
│   │   └── scheduler.py         # Scheduled execution
│   ├── actions/
│   │   ├── __init__.py
│   │   ├── base.py              # BaseAction
│   │   ├── block_ip.py          # Firewall actions
│   │   ├── isolate_host.py      # EDR actions
│   │   ├── disable_account.py   # AD actions
│   │   ├── notify.py            # Notification actions
│   │   ├── enrich_ioc.py        # Threat intel actions
│   │   ├── create_ticket.py     # Ticketing actions
│   │   ├── collect_evidence.py  # Forensics actions
│   │   └── run_query.py         # SIEM actions
│   ├── api/
│   │   ├── __init__.py
│   │   └── v1/
│   │       ├── __init__.py
│   │       ├── playbooks.py
│   │       ├── steps.py
│   │       ├── executions.py
│   │       ├── actions.py
│   │       └── approvals.py
│   └── templates/
│       └── __init__.py
├── tests/
├── Dockerfile
├── requirements.txt
└── README.md
```

### API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/v1/playbooks` | List playbooks |
| POST | `/api/v1/playbooks` | Create playbook |
| GET | `/api/v1/playbooks/{id}` | Get playbook |
| PUT | `/api/v1/playbooks/{id}` | Update playbook |
| DELETE | `/api/v1/playbooks/{id}` | Delete playbook |
| POST | `/api/v1/playbooks/{id}/execute` | Execute playbook |
| POST | `/api/v1/playbooks/{id}/validate` | Validate playbook |
| GET | `/api/v1/executions` | List executions |
| GET | `/api/v1/executions/{id}` | Get execution details |
| POST | `/api/v1/executions/{id}/stop` | Stop execution |
| POST | `/api/v1/executions/{id}/approve` | Approve pending step |
| POST | `/api/v1/executions/{id}/reject` | Reject pending step |
| GET | `/api/v1/actions` | List available actions |
| GET | `/api/v1/actions/{name}` | Get action details |
| POST | `/api/v1/actions/{name}/test` | Test action |
| GET | `/api/v1/templates` | List playbook templates |

### Playbook JSON Schema

```json
{
  "id": "playbook-001",
  "name": "Malware Containment",
  "version": "1.0.0",
  "description": "Automated response to malware detection",
  "trigger": {
    "type": "event",
    "conditions": {
      "severity": ["HIGH", "CRITICAL"],
      "category": "malware"
    }
  },
  "variables": {
    "incident_id": "{{trigger.incident_id}}",
    "affected_host": "{{trigger.source}}"
  },
  "steps": [
    {
      "id": "step-1",
      "name": "Enrich Indicators",
      "action": "enrich_ioc",
      "parameters": {
        "indicators": "{{variables.affected_host}}",
        "sources": ["virustotal", "abuseipdb"]
      },
      "on_success": "step-2",
      "on_failure": "step-5"
    },
    {
      "id": "step-2",
      "name": "Block Malicious IPs",
      "action": "block_ip",
      "parameters": {
        "ip": "{{step-1.malicious_ips}}",
        "duration": "24h"
      },
      "conditions": [{
        "field": "step-1.malicious_count",
        "operator": "greater_than",
        "value": 0
      }],
      "auto_approve": false,
      "on_success": "step-3",
      "on_failure": "step-5"
    },
    {
      "id": "step-3",
      "name": "Isolate Host",
      "action": "isolate_host",
      "parameters": {
        "host": "{{variables.affected_host}}"
      },
      "auto_approve": false,
      "on_success": "step-4"
    },
    {
      "id": "step-4",
      "name": "Create Ticket",
      "action": "create_ticket",
      "parameters": {
        "title": "Malware Incident - {{variables.affected_host}}",
        "priority": "{{trigger.severity}}"
      },
      "on_success": null
    },
    {
      "id": "step-5",
      "name": "Notify SOC",
      "action": "notify",
      "parameters": {
        "channel": "slack",
        "message": "Playbook failed: {{execution.error}}"
      }
    }
  ]
}
```

### Available Actions

| Category | Actions |
|----------|---------|
| **Network** | block_ip, unblock_ip, isolate_host, unisolate_host |
| **Identity** | disable_account, enable_account, reset_password |
| **Forensics** | collect_evidence, run_scan, take_screenshot |
| **Intelligence** | enrich_ioc, lookup_hash, check_domain |
| **Ticketing** | create_ticket, update_ticket, assign_ticket |
| **Notification** | notify_slack, notify_email, notify_pagerduty |
| **SIEM** | run_query, create_alert, add_to_watchlist |
| **General** | delay, http_request, condition |

---

## Module 5: tp-news-intel — Threat Intelligence News Pipeline

### Purpose
Aggregate cybersecurity news and automatically extract IOCs, CVE mentions, and threat actor information.

### Source Code
- `News_Analytics/news-etl-pipeline/` — ETL pipeline
- `News_Analytics/news_articles/` — Article scraper

### File Structure
```
backend/news-intel-service/
├── app/
│   ├── __init__.py
│   ├── main.py
│   ├── config.py
│   ├── database.py
│   ├── schemas/
│   │   ├── __init__.py
│   │   ├── articles.py
│   │   ├── iocs.py
│   │   └── summaries.py
│   ├── models/
│   │   ├── __init__.py
│   │   ├── article.py
│   │   ├── extracted_ioc.py
│   │   └── cve_mention.py
│   ├── services/
│   │   ├── __init__.py
│   │   ├── scraper.py           # News aggregation
│   │   ├── summarizer.py        # Article summarization
│   │   ├── ioc_extractor.py     # IOC extraction (regex+NLP)
│   │   ├── cve_extractor.py     # CVE extraction
│   │   ├── nlp_pipeline.py      # NER, classification
│   │   └── cve_prioritizer.py   # CVE risk scoring
│   ├── sources/
│   │   ├── __init__.py
│   │   ├── base.py              # BaseScraper
│   │   ├── hackernews.py        # The Hacker News
│   │   ├── darkreading.py       # Dark Reading
│   │   ├── zdnet.py             # ZDNet
│   │   ├── threatpost.py        # Threatpost
│   │   └── gbhackers.py         # GBHackers
│   ├── api/
│   │   ├── __init__.py
│   │   └── v1/
│   │       ├── __init__.py
│   │       ├── articles.py
│   │       ├── iocs.py
│   │       ├── cves.py
│   │       └── feeds.py
│   └── scheduled/
│       ├── __init__.py
│       └── scraper_tasks.py     # n8n/cron tasks
├── tests/
├── Dockerfile
├── requirements.txt
└── README.md
```

### API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/v1/articles` | List articles |
| GET | `/api/v1/articles/{id}` | Get article |
| GET | `/api/v1/articles/recent` | Recent articles |
| GET | `/api/v1/iocs` | List extracted IOCs |
| GET | `/api/v1/iocs/feed` | IOC threat feed (STIX/CSV) |
| GET | `/api/v1/cves` | List mentioned CVEs |
| GET | `/api/v1/cves/{id}` | CVE details |
| GET | `/api/v1/feeds` | List configured sources |
| POST | `/api/v1/feeds` | Add news source |
| POST | `/api/v1/scrape` | Trigger manual scrape |
| GET | `/api/v1/summaries` | AI-generated summaries |

### Database Schema

```sql
-- Articles
CREATE TABLE articles (
    id SERIAL PRIMARY KEY,
    title VARCHAR(500),
    url VARCHAR(1000) UNIQUE,
    source VARCHAR(100),
    author VARCHAR(200),
    published_at TIMESTAMP,
    fetched_at TIMESTAMP DEFAULT NOW(),
    content TEXT,
    summary TEXT,
    sentiment VARCHAR(20),
    tags TEXT[],
    entities JSONB  -- Extracted entities (actors, malware, etc.)
);

-- Extracted IOCs
CREATE TABLE extracted_iocs (
    id SERIAL PRIMARY KEY,
    article_id INTEGER REFERENCES articles(id),
    ioc_type VARCHAR(50),  -- ip, domain, hash, url, email
    value VARCHAR(500),
    context TEXT,
    extracted_at TIMESTAMP DEFAULT NOW()
);

-- CVE mentions
CREATE TABLE cve_mentions (
    id SERIAL PRIMARY KEY,
    article_id INTEGER REFERENCES articles(id),
    cve_id VARCHAR(20),  -- CVE-YYYY-NNNNN
    severity VARCHAR(20),
    cvss_score DECIMAL(3,1),
    description TEXT,
    mentioned_at TIMESTAMP DEFAULT NOW()
);
```

### News Sources

| Source | URL | Category |
|--------|-----|----------|
| The Hacker News | thehackernews.com | Breaking news |
| Dark Reading | darkreading.com | Analysis |
| ZDNet | zdnet.com | Enterprise security |
| Threatpost | threatpost.com | Vulnerability news |
| GBHackers | gbhackers.com | APT/malware |
| BleepingComputer | bleepingcomputer.com | Malware/ransomware |
| Krebs on Security | krebsonsecurity.com | Investigative |

---

## Implementation Order

### Phase 1: Core Services (Week 1-2)
1. **tp-alerting** — All modules need alerting
2. Wire alerting to existing correlation-service events

### Phase 2: Hunting & Forensics (Week 3-4)
3. **tp-hunting** — Sigma/YARA integration
4. **tp-forensics** — Evidence collection

### Phase 3: Automation (Week 5-6)
5. **tp-playbook-builder** — Visual workflow builder

### Phase 4: Intelligence (Week 7-8)
6. **tp-news-intel** — News aggregation

---

## Frontend Pages

| Module | Page | Path |
|--------|------|------|
| alerting | Alert Settings | `/alerts` |
| alerting | Notification History | `/alerts/history` |
| hunting | Threat Hunting | `/hunting` |
| hunting | Sigma Rules | `/hunting/rules` |
| hunting | MITRE Coverage | `/hunting/mitre` |
| forensics | Evidence Vault | `/forensics` |
| forensics | Collection Tasks | `/forensics/collections` |
| forensics | Chain of Custody | `/forensics/custody` |
| playbook | Playbook Builder | `/playbooks` |
| playbook | Execution History | `/playbooks/executions` |
| news | Threat News | `/news` |
| news | IOC Feed | `/news/iocs` |

---

## Docker Integration

All new services follow the same pattern:

```yaml
# docker-compose.yml additions

alerting-service:
  build: ./backend/alerting-service
  environment:
    DATABASE_URL: postgresql://threatpulse:${DB_PASSWORD}@postgres:5432/threatpulse
    REDIS_URL: redis://redis:6379
    JWT_SECRET: ${JWT_SECRET}
  depends_on:
    postgres:
      condition: service_healthy
    redis:
      condition: service_healthy
  networks:
    - threat-pulse-net
  labels:
    - "traefik.enable=true"
    - "traefik.http.routers.alerting.rule=PathPrefix(`/api/alerting`)"
    - "traefik.http.services.alerting.loadbalancer.server.port=8000"
    - "traefik.http.middlewares.alerting-stripprefix.stripprefix.prefixes=/api/alerting"
    - "traefik.http.routers.alerting.middlewares=alerting-stripprefix"
```

---

## Testing Strategy

1. **Unit Tests** — Each service has `tests/` with pytest
2. **Integration Tests** — Test Redis pub/sub between services
3. **E2E Tests** — Test full flow via frontend

---

## Documentation

Each module includes:
- `README.md` — Setup and usage
- `API.md` — Endpoint documentation
- Inline docstrings for all classes/methods

---

## Dependencies Summary

| Service | Python Dependencies | External Services |
|---------|--------------------|--------------------|
| alerting | aiosmtplib, pydantic | SMTP, Slack, Discord, Telegram, PagerDuty APIs |
| hunting | pyyaml, sigmatools | - |
| forensics | pymem, artifacts | - |
| playbook | - | EDR APIs, Firewall APIs, Ticketing APIs |
| news-intel | beautifulsoup4, newspaper3k, transformers | News RSS/HTML feeds |

---

## Next Steps

1. **Approve this plan** — Confirm module scope
2. **Start Module 1** — Implement alerting-service
3. **Iterate** — Review each module before starting the next

---

*Last Updated: April 16, 2026*
*Status: Ready for Review*
