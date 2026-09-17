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
- [x] LLM-powered threat intel Q&A (RAG service with Neo4j + Cypher generation)
- [ ] Automated threat hunting queries
- [ ] Predictive analytics (breach likelihood)
- [ ] Natural language search for logs
- [ ] AI-generated incident summaries

### 2.2 Visualization Enhancements
- [x] Attack chain visualization (NetworkGraph.tsx with blast radius)
- [x] Real-time attack graph with blast radius computation
- [ ] Interactive network topology map
- [ ] Threat landscape dashboards
- [ ] Geographic IP mapping
- [ ] Real-time incident timeline

### 2.2b Autonomous SOC Agent
- [x] ReAct agent loop with 11 platform tools
- [x] Real-time alert ingestion via Redis pub/sub
- [x] Human-approval workflow for destructive actions
- [x] Streaming event output (thinking, tool calls, conclusions)
- [ ] Multi-agent specialization (SIEM agent, Forensics agent, Intel agent)
- [ ] Commander agent orchestration

### 2.2c Multi-Modal UEBA
- [x] Auth behavior baseline (logon times, locations, devices)
- [x] Data access behavior baseline (file downloads, sensitive access)
- [x] Network behavior baseline (connection patterns, beaconing detection)
- [x] Process execution baseline (parent/child, command lines)
- [x] Impossible travel detection
- [x] Data hoarding detection
- [x] C2 beaconing detection
- [x] Cross-axis anomaly fusion
- [ ] Physical access correlation (badge data)
- [ ] Concept drift detection and model retraining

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
| alerting-service | High | Medium | P0 ✅ |
| hunting-service | High | Medium | P0 |
| RAG Threat Intel Q&A | High | Medium | P0 ✅ |
| SOC Analyst Agent | High | High | P0 ✅ |
| Attack Graph / Blast Radius | High | Medium | P1 ✅ |
| UEBA Service | High | High | P1 ✅ |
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
- [x] Migrate from JavaScript to TypeScript (completed)
- [x] ESLint configuration (.eslintrc.cjs)
- [ ] Add unit tests (Jest/Vitest)
- [ ] E2E tests (Playwright)
- [ ] Component library standardization

### Backend
- [x] SIEM → Redis → SOC Agent event pipeline with severity mapping
- [x] SIEM → UEBA event forwarding (auth/network/data categories)
- [x] Neo4j seed data for graph, blast radius, and RAG features
- [x] NODE_LABELS/EDGE_TYPES constants in graph-service
- [ ] Comprehensive test coverage
- [ ] API versioning strategy
- [ ] Deprecation roadmap
- [ ] Performance profiling
- [ ] **mypy strict-gate completion** — get `make typecheck-py` fully green.
      The fixed per-directory typecheck target reports ~545 errors across 18
      backend services (real counts now that imports are followed; earlier
      `--follow-imports=skip` runs understated them).
  - **Classification rule:** errors whose message contains `Column[` are the
    ORM typing false positive (see SQLAlchemy migration below) — ~341 of them;
    everything else (~204 across ~66 files) is genuine.
  - **Genuine-error patterns seen so far:** untyped `**kwargs` dict splats,
    `x = None` attributes that later hold real objects (need `| None`
    annotations or asserts), Optional API keys flowing into http headers
    (bind a narrowed local first), `BaseTool.execute` signature mismatches in
    soc-agent, int/float `/=` mixes, assorted `Any` returns.
  - **Already clean — do not redo:** `threat-intel/` (root),
    `backend/threat-intel/`, `agents/threatpulse-agent/`, `simulator/`,
    `tests/`.
  - **Execution plan (low → high risk):**

    **P1 — Pure annotations, zero runtime change (~55 errors + 18 done)**
    `no-any-return` ×~40 → `cast()`/`isinstance` (no-op at runtime);
    wifi `MOCK_NETWORKS` + `current` dict annotations (10);
    `dict[str, object]` → `dict[str, Any]` (ollama:105, siem:72);
    security_model_v2 annotation-only parts (layer_norms list type, idf
    local-dict); missing `Any` import (runner:61); `types-PyYAML` stubs
    (manager:10); var-annotated (incident_service:305); verify
    container-monitor's 18 in-tree fixes.

    **P2 — Invariant guards (asserts / Optional plumbing) (~30)**
    None-init ML attrs: incident_classifier ×11, security_model_v2
    `network` asserts; `Redis | None` pubsub ×3; syslog `Queue | None`
    ×3; logs.py Redis assert; PromptBuilder assert; `UserModel | None`
    ×2 (check 404 path semantics).

    **P3 — Type-shape alignments (~45)**
    soc-agent 9 `execute()` overrides → align to `BaseTool`; alerting
    severity ×5 → pass declared type; return-shape corrections
    (security_service:145, rag router:61, classifier:680, llm/client:33,
    cypher_generator:16, orchestrator:73); ORM-adjacent arithmetic
    (ueba ×5, network_service ×4, siem _tokenize ×2, engine/c2,
    `Reversible` indexed assignments ×3); untyped collections
    (network_service globals, scanner_service ×6).

    **P4 — Likely runtime bugs, behavior-changing fixes (~30 / 15 sites)**
    Missing `await` before `json.loads`/`len` (correlation/enrichment
    ×5); `Callable / int` (notifications:121); `HTTP_404` on str ×2;
    unused coroutine (siem main:20); abstract `BaseChannel` instantiated;
    `send_async` missing ×2; rag `Settings()` missing 4 fields;
    model drift ×4 (`incident_id`, `is_active`, `ip_address`,
    `ReportResponse`); `where(bool)` (vulnerabilities:112); dashboard
    iterating count as rows (network dashboard); `or 0` coalescing ×9.

    **P5 — Suppress 341 false positives (scripted) — must run LAST**
    After P1–P4: regenerate dump → exact-code `# type: ignore[code]`
    per line → handle E501 fallout. Safeguard: exact codes only (never
    bare ignores) so `warn_unused_ignores` and P6 can auto-find them.

    **P6 — SQLAlchemy 2.0 `mapped_column` migration** (see below)
    Removes all 341 suppressions from P5.

    *Risk = chance a change alters runtime behavior. P1–P2 cover ~40%
    of genuine errors at near-zero risk. P5 is mechanical. The real
    thinking lives in P3 (judgment) and P4 (bug fixes). Each phase ends
    with full-gate verification and its own commit.*
- [ ] **SQLAlchemy 2.0 typed-model migration** (`Mapped[]` + `mapped_column()`) —
      487 legacy `Column()` declarations across 23 model files produce ~341 mypy
      false positives (ORM instance attrs typed `Column[T]` instead of `T`).
      Interim (added by the mypy completion phase above): line-level
      `# type: ignore[...]` suppressions at the consumer sites;
      `warn_unused_ignores` will flag every one for removal once the
      migration lands.
  - **Conversion rule (DDL-preserving):** PK or `nullable=False` → `Mapped[T]`;
    every other column (implicitly *or* explicitly nullable) → `Mapped[T | None]`.
    Legacy `Column()` defaults to nullable for non-PK columns while
    `mapped_column()` derives nullability from the annotation — following this
    rule keeps the generated DDL byte-identical. Getting it wrong silently
    flips columns to NOT NULL for fresh volumes / alembic autogenerate.
  - **Pre-flight:** verify each service's `Base` is `class Base(DeclarativeBase)`
    (required for mypy), inventory `relationship()` declarations, check for
    alembic migrations that could drift.
  - **Per-service verification:** sqlite `create_all` + insert/round-trip smoke
    test, service mypy clean, strip now-unused ignores, run service tests, then
    full `make typecheck-py` green with zero suppressions.

### Infrastructure
- [x] GitHub Actions CI/CD (lint, test, build, security audit, deploy)
- [x] GitLab CI/CD (Kaniko builds, staging, manual prod)
- [x] CI/CD reference documentation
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
7. ✅ **Seed Neo4j graph data** — `backend/graph-service/seed.cypher`
8. ✅ **Wire SIEM → SOC Agent** — severity mapping on Redis `siem:events` channel
9. ✅ **Wire SIEM → UEBA** — category-based event forwarding to ingestion endpoints

---

## Contributing

See [DEVELOPMENT.md](DEVELOPMENT.md) for setup instructions.

---

*Last Updated: Sep 15, 2026*
*Review Quarterly*
    **Issue manifest (auto-generated worklist — genuine footprint, 204 errors
    across 15 services).** Full per-line dump: `/tmp/opencode/genuine.txt`.
    Each service's errors are grouped per file (single-context sites appear
    on one line; multi-context sites have per-error detail in the course dump,
    so use `mypy <svc> --ignore-missing-imports` to see full messages before
    editing). Done count reflects fixes already applied in the working tree.


**alerting-service — 14**
  - alerts.py 115: [attr-defined×1,call-arg×1] Unexpected keyword argument "incident_id" for "AlertEvent"
  - notifications.py 121: [operator×1] Unsupported operand types for / ("Callable[[Any], int]" and "int")
  - __init__.py 161: [abstract×1] Cannot instantiate abstract class "BaseChannel" with abstract attributes "_form…
  - base.py 99: [assignment×1] Incompatible types in assignment (expression has type "float", variable has typ…
  - discord.py 234: [arg-type×1] Argument "severity" to "AlertEvent" has incompatible type "str"
  - pagerduty.py 275: [arg-type×1] Argument "severity" to "AlertEvent" has incompatible type "str"
  - slack.py 242: [arg-type×1] Argument "severity" to "AlertEvent" has incompatible type "str"
  - telegram.py 239: [arg-type×1,no-any-return×1] Argument "severity" to "AlertEvent" has incompatible type "str"
  - webhook.py 224: [arg-type×1] Argument "severity" to "AlertEvent" has incompatible type "str"
  - alert_router.py 85: [no-any-return×1] Returning Any from function declared to return "list[str]"
  - escalation.py 88: [attr-defined×1] "BaseChannel" has no attribute "send_async"
  - subscriber.py 434: [union-attr×1] Item "None" of "Redis | None" has no attribute "pubsub"

**auth-service — 3**
  - agents.py 106: [attr-defined×1] "AgentModel" has no attribute "is_active"
  - auth_routes.py 141: [union-attr×2] Item "None" of "UserModel | None" has no attribute "hashed_password"

**container-monitor — 18**
  - main.py 99: [arg-type×17,assignment×1] Argument 2 to "request" of "ClientSession" has incompatible type "**dict[str, o…

**correlation-service — 15**
  - alerts.py 188: [index×1] Unsupported target for indexed assignment ("Reversible[Any]")
  - c2_detector.py 105: [assignment×1] Incompatible types in assignment (expression has type "float", variable has typ…
  - correlation_engine.py 300: [arg-type×1,assignment×1,index×2,no-any-return×2] Argument 1 to "_compile_rule_patterns" has incompatible type "object"
  - enrichment.py 134: [arg-type×3,assignment×1,misc×1,no-any-return×2] Argument 1 to "loads" has incompatible type "Awaitable[Any] | Any"

**enrichment-service — 6**
  - enrichment.py 143: [arg-type×2,assignment×1,no-any-return×3] Argument 1 to "loads" has incompatible type "Awaitable[Any] | Any"

**graph-service — 3**
  - blast_radius.py 205: [no-any-return×1] Returning Any from function declared to return "float"
  - graph_builder.py 238: [assignment×1,union-attr×1] Item "None" of "Redis | None" has no attribute "pubsub"

**incident-response — 17**
  - incidents.py 95: [attr-defined×1] "str" has no attribute "HTTP_404_NOT_FOUND"
  - security.py 13: [no-any-return×4] Returning Any from function declared to return "bool"
  - incident_classifier.py 276: [attr-defined×10,return-value×1] "None" has no attribute "fit"
  - incident_service.py 305: [var-annotated×1] Need type annotation for "chain"

**network-monitor — 30**
  - dashboard.py 55: [arg-type×4,attr-defined×3] "int" has no attribute "source_ip"
  - detect.py 39: [arg-type×1] Argument 2 to "analyze_log" of "ThreatDetector" has incompatible type "str | No…
  - threat_detector.py 134: [no-any-return×2] Returning Any from function declared to return "bool"
  - vuln_scanner.py 95: [arg-type×1] Argument 1 to "parsedate_to_datetime" has incompatible type "str | tuple[tuple[…
  - wifi_scanner.py 99: [arg-type×7,assignment×3,no-any-return×1] Returning Any from function declared to return "str"
  - network_service.py 22: [assignment×4,attr-defined×3,operator×1] "object" has no attribute "append"

**rag-service — 14**
  - router.py 42: [no-any-return×1,return-value×1] Returning Any from function declared to return "AskResponse"
  - config.py 19: [call-arg×4] Missing named argument "JWT_SECRET" for "Settings"
  - client.py 33: [no-any-return×2,return-value×1] Incompatible return value type (got "str", expected "dict[Any, Any]")
  - client.py 21: [no-any-return×2] Returning Any from function declared to return "list[Any]"
  - cypher_generator.py 16: [arg-type×1,assignment×1] Incompatible types in assignment (expression has type "str", variable has type …
  - router.py 81: [no-any-return×1] Returning Any from function declared to return "dict[Any, Any]"

**security-orchestrator — 23**
  - ollama_client.py 105: [arg-type×1,no-any-return×1] Argument "json" to "post" has incompatible type "dict[str, object]"
  - playbook_generator.py 106: [no-any-return×1] Returning Any from function declared to return "dict[str, Any] | None"
  - orchestrator.py 73: [assignment×1] Incompatible types in assignment (expression has type "dict[Any, str]", target …
  - ml_pipeline.py 55: [union-attr×1] Item "None" of "Redis | None" has no attribute "pubsub"
  - security_model.py 403: [attr-defined×1,operator×1] "object" has no attribute "replace"
  - security_model_v2.py 398: [arg-type×1,assignment×2,attr-defined×7,index×1] Argument 1 to "append" of "list" has incompatible type "None"
  - config.py 94: [call-overload×1,no-any-return×1] No overload variant of "join" matches argument types "object", "str"
  - runner.py 61: [attr-defined×1,name-defined×1] Name "Any" is not defined
  - manager.py 10: [import-untyped×1] Library stubs not installed for "yaml"

**siem-app — 15**
  - alerts.py 127: [arg-type×2,index×1] Argument 1 to "_tokenize" has incompatible type "ColumnElement[str]"
  - dashboard.py 60: [arg-type×4] Argument "total_logs_24h" to "DashboardSummary" has incompatible type "int | No…
  - logs.py 43: [return-value×1] Incompatible return value type (got "None", expected "Redis")
  - main.py 20: [unused-coroutine×1] Value of type "Coroutine[Any, Any, None]" must be used
  - security_service.py 145: [no-any-return×1,return-value×1] Incompatible return value type (got "list[Alert]", expected "list[dict[str, Any…
  - syslog_listener.py 111: [arg-type×2,union-attr×2] Argument 1 to "_SyslogProtocol" has incompatible type "Queue[Any] | None"

**soc-agent — 22**
  - loop.py 54: [no-any-return×1,union-attr×1] Item "None" of "PromptBuilder | None" has no attribute "build_messages"
  - client.py 30: [no-any-return×1] Returning Any from function declared to return "dict[Any, Any]"
  - blocking.py 34: [no-any-return×3,override×3] Signature of "execute" incompatible with supertype "tools.base.BaseTool"
  - incident.py 20: [no-any-return×2,override×2] Signature of "execute" incompatible with supertype "tools.base.BaseTool"
  - notification.py 33: [no-any-return×1,override×1] Signature of "execute" incompatible with supertype "tools.base.BaseTool"
  - siem.py 25: [arg-type×1,no-any-return×2,override×2] Signature of "execute" incompatible with supertype "tools.base.BaseTool"
  - threat_intel.py 27: [no-any-return×1,override×1] Signature of "execute" incompatible with supertype "tools.base.BaseTool"

**ueba-service — 9**
  - router.py 250: [arg-type×1] Argument "total" to "AlertListResponse" has incompatible type "int | None"
  - database.py 9: [misc×1] The return type of an async generator function should be "AsyncGenerator" or on…
  - data_features.py 47: [assignment×3] Incompatible types in assignment (expression has type "ColumnElement[int] | int…
  - net_features.py 53: [assignment×2] Incompatible types in assignment (expression has type "ColumnElement[int] | int…
  - consumer.py 26: [arg-type×1,no-any-return×1] Argument 2 to "xadd" of "StreamCommands" has incompatible type "dict[str, Any]"

**vuln-scanner — 11**
  - scans.py 155: [arg-type×1,attr-defined×1] "Scan" has no attribute "ip_address"
  - vulnerabilities.py 112: [arg-type×1,attr-defined×1,index×1] Argument 1 to "where" of "Select" has incompatible type "bool"
  - scanner_service.py 137: [attr-defined×2,index×2,operator×2] "object" has no attribute "__iter__"

**wazuh-adapter — 4**
  - collector.py 36: [no-any-return×1] Returning Any from function declared to return "str"
  - indexer_client.py 27: [no-any-return×1] Returning Any from function declared to return "dict[Any, Any]"
  - mapper.py 82: [index×1] Value of type "Any | None" is not indexable
  - wazuh_client.py 39: [no-any-return×1] Returning Any from function declared to return "str"
