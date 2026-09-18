# ThreatPulse - Development Roadmap

## Completed (2026-05-17)

### Async SQLAlchemy Migration (Phase 1.2 ✅)
- All 12 services with `database.py` migrated: sync `Session` → `AsyncSession` via `create_async_engine` + `async_sessionmaker`
- 7 sync→async: siem-app, correlation, enrichment, incident-response, network-monitor, vuln-scanner, auth-service
- 5 confirmed already async: alerting, forensics, hunting, news-intel, playbook-builder
- Zero `Session`, `db.query`, `create_engine`, or `psycopg2` references remain

### Auth-Service Refactor
- Monolithic 463-line `main.py` → `core/config.py`, `core/database.py`, `core/security.py`, `models/user.py`, `schemas/auth.py`, `api/v1/auth_routes.py`

### Threat-Intel DB Persistence (Phase 1.3 ✅)
- New async FastAPI wrapper with PostgreSQL persistence via `backend/threat-intel/app/`
- Models, schemas, routes, config, correlator — replaces in-memory `fake_threat_db`

### CI/CD Pipeline (Phase 7.1 ✅)
- `.github/workflows/ci.yml` — 5 jobs: lint-python, lint-frontend, test, build (17-image matrix), audit
- `.github/workflows/cd.yml` — push images to GHCR, deploy staging + production with manual approval gate
- `Makefile` — `install/lint/test/build/audit` targets matching CI

### Repository Hygiene
- `frontend/node_modules/` (13,952 files) untracked from git
- `.gitignore` updated to exclude `node_modules/`, `*.lock`
- `modularization` branch deleted (merged into `d3v` then `main`)

### Completed Earlier (2026-05-15)

### Performance Optimization Pass
- `.dockerignore` — root-level file excludes `.git`, `.venv`, `node_modules`, `__pycache__` from Docker builds
- 14 Python Dockerfiles standardized: `PYTHONDONTWRITEBYTECODE`, `PYTHONUNBUFFERED`, `HEALTHCHECK`, non-root `appuser`, `uv pip install --system --no-cache`
- `frontend/Dockerfile` — `npm ci` instead of `npm install`
- `nginx.conf` — gzip compression + `Cache-Control: immutable` for `/assets/`
- `correlation_engine.py` — regex precompiled per rule, `RLock` fix (was deadlocking), O(n)→O(1) buffer pruning
- `aggregator.py` + 5 feeds — shared `httpx.AsyncClient` pool, top-level imports, precompiled IOC regexes
- `docker-compose.yml` — `restart: unless-stopped`, resource limits, pinned image tags

### threatpulse-agent
- Pip-installable agent, Linux + Windows log collectors, async batch HTTP, daemon + systemd + Docker

### tp-hunting
- FastAPI service, Sigma/YARA CRUD, MITRE ATT&CK matrix, 6 hunt playbooks, `/hunting` page

### tp-forensics
- FastAPI service, evidence management with chain of custody, 3 IR checklists, `/forensics` page

### tp-playbook-builder
- FastAPI service, playbook CRUD + steps, 14 SOAR actions, execution engine, 3 templates

### tp-news-intel
- FastAPI service, article management, IOC/CVE extraction, 5 articles, `/news` page

---

## Development Roadmap

### Legend
- **P0** = Must-have for production viability
- **P1** = High value, moderate effort
- **P2** = Differentiator, nice-to-have
- **P3** = Long-term vision

---

## Phase 0: Code Quality & Consistency Audit (P0) — 1-2 weeks

> **Status (2026-09-15): all 10 items complete.** Notes: 0.2/0.4 were already
> resolved in-repo (all deps pinned, all DB URLs asyncpg) — verified. 0.10
> decision recorded in docs/KNOWN_ISSUES.md "Threat-Intel directory duplication".

| # | Item | Area | Effort | Why |
|---|------|------|--------|-----|
| 0.1 | Dockerfile standardization: add missing `EXPOSE` + `HEALTHCHECK`, unify ENV format, fix WORKDIR ordering | Docker | 1d | 4 services missing EXPOSE, 1 missing HEALTHCHECK, 4 have apt-get before WORKDIR |
| 0.2 | Requirements pinning: pin all unpinned deps across 7 services, deduplicate versions | Deps | 1d | 6 partially pinned, 1 fully unpinned (security-orchestrator); version drift across services |
| 0.3 | DB URL case consistency: `DATABASE_URL` → `database_url` across all services (or vice versa) | DB | 0.5d | 7 services use lowercase, 6 use UPPERCASE — causes confusion and copy-paste bugs |
| 0.4 | DB URL protocol: convert remaining 4 services from `postgresql://` → `postgresql+asyncpg://` | DB | 0.5d | forensics, hunting, news-intel, playbook-builder still using sync protocol |
| 0.5 | DeclarativeBase style: unify on `declarative_base()` or `DeclarativeBase` across all services | DB | 0.5d | 9 services use old style, 4 use new style |
| 0.6 | Fix import/requirements mismatches in incident-response (missing jose, passlib, sklearn, etc.) | Deps | 0.5d | Code imports packages not listed in requirements.txt |
| 0.7 | Fix root `pyproject.toml` duplicate `dependencies` key | Config | 0.1d | Invalid TOML — has two `dependencies` blocks (lines 31-33 and 42-48) |
| 0.8 | Fix `tests/api/test_webhooks.py` ambiguous import paths | Testing | 0.5d | `from app.main import app` doesn't resolve from root test dir |
| 0.9 | Remove unused `dnspython` dep from security-automation/requirements.txt | Deps | 0.1d | Listed in requirements but never imported |
| 0.10 | Resolve duplicate threat-intel directories (root vs backend/) | Structure | 0.5d | Two directories confuse mypy and future maintenance |

### Phase 0 files
```
backend/*/Dockerfile                 → EXPOSE, HEALTHCHECK, ENV format
backend/*/requirements.txt           → pin all versions
backend/*/app/core/config.py         → DB_URL case consistency
backend/*/app/core/database.py       → protocol + DeclarativeBase style
backend/incident-response/requirements.txt → add missing deps
pyproject.toml                       → fix duplicate dependencies
tests/api/test_webhooks.py           → fix import paths
```

---

## Phase 1: Production Hardening (P0) — 2-3 weeks

| # | Item | Area | Effort | Why | Status |
|---|------|------|--------|-----|--------|
| 1.1 | Cross-service integrations: hunting→alerting, forensics→incidents, playbook→automation | Integration | 3d | Services currently siloed, no end-to-end workflows | Pending |
| 1.2 | Async SQLAlchemy migration: `sqlalchemy[asyncio]` + `asyncpg` across all services | DB | 5d | Sync SQLAlchemy blocks event loop — biggest single bottleneck | ✅ Done |
| 1.3 | Replace in-memory `fake_threat_db` in threat-intel with PostgreSQL + async queries | DB | 2d | Data lost on restart, no persistence | ✅ Done |
| 1.4 | Add `pytest` + `pytest-asyncio` suites for all backend services | Testing | 4d | Only 1/18 services has tests (alerting) | Pending |
| 1.5 | Keyset cursor pagination on siem-app logs, alerts, incidents | API | 2d | `OFFSET` pagination goes O(n) on large tables (common in SIEM) | Pending |
| 1.6 | Docker Compose profiles: `core`, `security`, `intel`, `dev` | Infra | 1d | Currently all 20+ services start at once — 1GB+ RAM minimum | Pending |
| 1.7 | `Makefile` with `dev/build/lint/test/clean` targets | DevX | 0.5d | No standardized entry point | ✅ Done |

---

## Phase 2: Code Quality Deep Clean (P0) — 1-2 weeks

| # | Item | Area | Effort | Why |
|---|------|------|--------|-----|
| 2.1 | Bulk fix: auto-fix 1,327 auto-fixable ruff errors (`ruff --fix`) | Lint | 0.5d | 1,766 total errors; 75% are auto-fixable (non-PEP585, whitespace, imports, etc.) |
| 2.2 | Format all Python with black (114 files) | Format | 0.5d | 114 files don't conform to black standards |
| 2.3 | Fix mypy errors (366 total across all services) | Types | 3d | Worst offenders: alerting (92), threat-intel (72), network (37) |
| 2.4 | Redundant config.py cleanup: remove `extra = "ignore"` workaround from 13 Settings classes | Config | 0.5d | Was added as emergency fix for .env validation — solve root cause instead |
| 2.5 | Add conftest.py + test fixtures for DB mocking | Testing | 1d | Zero conftest files exist; tests can't share fixtures |
| 2.6 | Rename `frontend/package-lock.json` → keep but verify `.gitignore` covers `*.lock` correctly | Git | 0.1d | `*.lock` in gitignore but package-lock.json is tracked — contradictory |

---

## Phase 3: Data Layer & Alerting (P0/P1) — 2-3 weeks

| # | Item | Area | Effort | Why |
|---|------|------|--------|-----|
| 3.1 | Redis connection pooling: `BlockingConnectionPool` in threat-intel + correlation | Cache | 1d | Currently creates raw connections, no pool limits |
| 3.2 | MinIO evidence store for forensics-service | Storage | 2d | Local filesystem doesn't survive container restarts; no immutability |
| 3.3 | Multi-channel alerting wiring: correlation→alerting→Slack/Email/Discord/Telegram | Alerting | 2d | Engine generates alerts, but no real push notifications configured |
| 3.4 | Alert deduplication + throttling in alerting-service | Alerting | 1d | Same alert fires every time window; needs coalescing |
| 3.5 | Pre-commit hooks: `ruff`, `mypy`, `tsc --noEmit` | DevX | 0.5d | Catch issues before they hit CI |
| 3.6 | `__slots__` on `IOCResult`, `AggregatedResult`, `CorrelationAlert` dataclasses | Memory | 0.5d | ~60% memory reduction per dataclass at high throughput |
| 3.7 | Audit logging middleware on auth-service | Security | 1d | Required for SOC compliance |

---

## Phase 4: Enterprise Foundation (P1) — 3-4 weeks

| # | Item | Area | Effort | Why |
|---|------|------|--------|-----|
| 4.1 | Multi-tenant isolation: org_id on all models + row-level security | Auth | 5d | Required for MSSP/SOC-as-a-service deployments |
| 4.2 | LDAP/AD authentication provider | Auth | 3d | Enterprise customers require AD integration |
| 4.3 | SAML/OAuth SSO (Google, Azure, Okta) | Auth | 4d | Zero-trust orgs require SSO |
| 4.4 | Agent registration + API token auth for threatpulse-agent | Agents | 2d | Currently no auth for agent ingestion endpoint |
| 4.5 | Rate limiting middleware on Traefik (per-IP, per-token) | Gateway | 1d | Prevent abuse of SIEM ingestion API |
| 4.6 | Health check aggregation endpoint (`/api/status`) | Observability | 1d | Single endpoint to check health of all 20+ services |

---

## Phase 5: Streaming & Scale (P1/P2) — 4-6 weeks

| # | Item | Area | Effort | Why |
|---|------|------|--------|-----|
| 5.1 | Kafka event bus: replace Redis pub/sub for correlation event stream | Stream | 5d | Redis pub/sub drops messages if subscriber is down; no partitioning, no replay |
| 5.2 | gRPC agent mesh: bidirectional streaming + mTLS for log collection | Agents | 5d | Lower latency than REST polling, push-based, cert-based auth |
| 5.3 | Hot reload: `uvicorn --reload` dev profile, Vite HMR for frontend | DevX | 1d | Slow dev cycle currently requires full rebuild |
| 5.4 | Devcontainers: `.devcontainer/` with all services + volume mounts | DevX | 2d | Zero-setup onboarding for new contributors |

---

## Phase 6: Intelligence (P2) — 4-6 weeks

| # | Item | Area | Effort | Why |
|---|------|------|--------|-----|
| 6.1 | Vectorized alert triage: sentence-transformer embeddings + HDBSCAN clustering | ML | 5d | Auto-priority alerts by similarity to known-severe clusters |
| 6.2 | Graph investigation: neo4j layer linking IP→user→process→file | Graph | 5d | Current SIEM is log-linear; analysts need relationship traversal |
| 6.3 | WASM plugin sandbox: user-defined detection/response in Rust/Go/C | Extensibility | 8d | Users can write custom detectors without Python dependency |
| 6.4 | IOC enrichment pipeline: automated enrichment of every observed IP/domain/hash | Intel | 3d | Currently on-demand only; should enrich proactively via Kafka stream |

---

## Phase 7: Polish & Scale (P2/P3) — 4-6 weeks

| # | Item | Area | Effort | Why |
|---|------|------|--------|-----|
| 7.1 | SIEM query client: Splunk/ElasticSearch/Graylog as external data sources | Integration | 5d | ThreatPulse can query existing SIEM investments instead of replacing |
| 7.2 | PDF report generation: SOC summary, incident report, threat brief | Reporting | 3d | Stakeholders need printable/compliance reports |
| 7.3 | Suricata IDS integration in network-monitor | Detection | 3d | Add IDS rules to network monitoring pipeline |
| 7.4 | GeoIP heatmap on SIEM dashboard: world map of source IPs | UI | 2d | Visual context for SOC analysts |
| 7.5 | Agent auto-update: threatpulse-agent pulls latest version from control plane | Agents | 2d | Remote agent fleet management |
| 7.6 | **SOC Reporting** (per-alert reports + daily digest, TP+Augur, ready-for-review) | Reporting | 4d | Supervisor review of all triage work → see `docs/REPORTING.md` |

---

## Dependency Graph

```
Phase 0 ────────────────────────────────────────────────────┐
  ├── 0.1 Dockerfile standardization                        │
  ├── 0.2 Requirements pinning                              │ (blocks: reliable builds)
  ├── 0.3-5 DB URL / protocol / DeclarativeBase consistency │
  └── 0.6-10 Import fixes, pyproject fix, test path fix     │
                                                              ▼
Phase 1 ────────────────────────────────────────────────────┐
  ├── 1.4 Test suites (blocks: regression safety)           │
  ├── 1.1 Cross-service integrations                        │
  ├── 1.5 Keyset pagination                                 │
  └── 1.6 Compose profiles (blocks: dev velocity)           │
                                                              ▼
Phase 2 ───────────────────────────────────────────── Phase 3
  ├── 2.1 Ruff fix + black                          ├── 3.1 Redis pooling
  ├── 2.2 Mypy fix (blocks: type safety)            ├── 3.2 MinIO
  ├── 2.3 Redundant config cleanup                  ├── 3.3 Alerting wiring
  ├── 2.4 conftest + fixtures                       └── 3.5 Pre-commit hooks
  └── 2.5 `*.lock` gitignore cleanup                 └── 3.7 Audit logging
                                                       │
                                                       ▼
Phase 4 ─────────────────────────────────── Phase 5
  ├── 4.1 Multi-tenant                  ├── 5.1 Kafka
  ├── 4.2 LDAP/AD                       ├── 5.2 gRPC agents
  ├── 4.3 SSO                           ├── 5.3 Hot reload
  └── 4.4 Agent auth                    └── 5.4 Devcontainers
  └── 4.5 Rate limiting                                      │
  └── 4.6 Health aggregation                                 ▼
                                                Phase 6 ─── Phase 7
                                                  ├── 6.1 ML triage    ├── 7.1 SIEM query client
                                                  ├── 6.2 Neo4j        ├── 7.2 PDF reports
                                                  ├── 6.3 WASM         ├── 7.3 Suricata IDS
                                                  └── 6.4 IOC pipeline └── 7.4 GeoIP heatmap
                                                                        └── 7.5 Agent auto-update
                                                                              │
                                                                              ▼
                                                                    Phase 8: Tier 1 Advanced ──┐
                                                                      ├── 8.1 Network graph      │
                                                                      ├── 8.2 Alert similarity   │
                                                                      ├── 8.3 LLM playbook gen   │
                                                                      └── 8.4 IOC enrichment     │
                                                                                                    ▼
                                                                                          Phase 9: Flagship
                                                                                            ├── 9.1 Baselining
                                                                                            ├── 9.2 Multi-env
                                                                                            ├── 9.3 Snapshots
                                                                                            ├── 9.4 Sim coverage
                                                                                            ├── 9.5 SOC agent
                                                                                            ├── 9.6 WASM plugins
                                                                                            ├── 9.7 Attack paths
                                                                                            └── 9.8 Cross-tenant
```

---

## Effort Summary

| Phase | P0 | P1 | P2 | P3 | Total Effort |
|-------|----|----|----|----|-------------|
| 0: Code Quality & Consistency | 10 | — | — | — | ~5.5d (1 week) |
| 1: Production Hardening | 4 | — | — | — | ~10d (2 weeks) |
| 2: Code Quality Deep Clean | 6 | — | — | — | ~5.5d (1 week) |
| 3: Data Layer & Alerting | 3 | 4 | — | — | ~8d (1.5 weeks) |
| 4: Enterprise Foundation | — | 6 | — | — | ~16d (3 weeks) |
| 5: Streaming & Scale | — | 2 | 2 | — | ~13d (2.5 weeks) |
| 6: Intelligence | — | — | 4 | — | ~21d (4 weeks) |
| 7: Polish & Scale | — | — | 3 | 2 | ~15d (3 weeks) |
| **Total** | **23** | **12** | **9** | **2** | **~94d (~19 weeks)** |

---

## Quick Wins (Can Do in <1 Day Each)

1. **`ruff --fix`** — auto-fixes 1,327 of 1,766 errors (75%) with one command
2. **`__slots__` on IOC dataclasses** — single-file change, immediate memory savings
3. **Pre-commit hooks** — one-time setup, catches lint errors on every commit
4. **Fix incident-response requirements.txt** — add missing `jose`, `passlib`, `sklearn`, `numpy`, `joblib`
5. **Fix root pyproject.toml** — remove duplicate `dependencies` key (invalid TOML)
6. **Remove unused `dnspython` dep** from security-automation/requirements.txt
7. **DB URL protocol fix** — convert 4 services from `postgresql://` → `postgresql+asyncpg://`
8. **Add EXPOSE** to 4 Dockerfiles (forensics, hunting, news-intel, playbook-builder)
9. **Audit logging middleware** — add to auth-service `main.py`, ~20 lines
10. **Rate limiting on Traefik** — add middleware labels to docker-compose.yml
11. **Health aggregation endpoint** — new FastAPI route or simple Traefik config

---

## Optimization Priority Matrix

Ordered by impact/effort ratio. T-shirt sizes: S < 1d, M 1-3d, L 3-5d, XL 1-2w, XXL 2-4w.

### P0 — Do Before Anything Else
| # | Item | Size | Why |
|---|------|------|-----|
| 1 | `ruff --fix` on all Python | S | Removes 1,327/1,766 errors instantly |
| 2 | Pin deps in 7 unpinned/partial services | S | Prevents "works on my machine" |
| 3 | Fix 4 sync DB URLs → `postgresql+asyncpg://` | S | Forensics, hunting, news-intel, playbook-builder block event loop |
| 4 | Add `EXPOSE` + `HEALTHCHECK` to 4 Dockerfiles | S | Missing metadata breaks orchestrators |
| 5 | Fix root `pyproject.toml` duplicate deps key | S | Invalid TOML breaks tools |
| 6 | Fix `tests/api/test_webhooks.py` import paths | S | Test literally cannot run |

### P1 — Critical
| # | Item | Size | Why |
|---|------|------|-----|
| 7 | black-format 114 files | M | PRs show formatting noise instead of logic |
| 8 | Fix 366 mypy errors | L | Catching real type bugs now saves debugging later |
| 9 | Write `conftest.py` + shared DB fixtures | M | Tests are copy-pasting mocks |
| 10 | Unify `DATABASE_URL` vs `database_url` case across 13 services | M | Causes config copy-paste bugs |
| 11 | Unify `declarative_base()` vs `DeclarativeBase` across 13 services | S | Same reason |
| 12 | Resolve duplicate `threat-intel/` (root vs backend/) | S | Confuses mypy, IDE, future devs |
| 13 | Docker Compose profiles (`core`, `security`, `intel`, `dev`) | M | 20 services at once = ~1.5GB RAM |
| 14 | Write tests for the 17 untested services | XL | Only alerting has tests |

### P2 — High Value
| # | Item | Size | Why |
|---|------|------|-----|
| 15 | Cross-service wiring (hunting→alerting, forensics→incidents) | L | Services are isolated silos |
| 16 | Keyset cursor pagination on siem-app logs/alerts/incidents | M | OFFSET pagination is O(n) |
| 17 | Redis `BlockingConnectionPool` | S | Raw connections, no pool limits |
| 18 | MinIO object store for forensics evidence | L | Files don't survive container restarts |
| 19 | Alert deduplication + throttling | M | Same alert fires every window |

---

## Advanced Feature Catalog

Features beyond standard SIEM/SOC. Each is a potential project, module, or standalone service.

### Tier 1: Advanced (2-4 weeks each)

#### A1. Real-Time Network Graph
Build a live graph DB (Neo4j or DGraph) mapping every observed connection:
`IP → user → process → file → domain`. Analysts click any node to see all relationships.
- **Why**: Current SIEM tools are log-linear — analysts need graph-native investigation
- **Stack**: Neo4j/DGraph + Cytoscape.js or D3-force frontend
- **Effort**: 3-4 weeks
- **Integration**: Create `backend/graph-service/` that ingests events from Redis pub/sub

#### A2. Alert Similarity Engine
Embed every alert into a vector (sentence-transformers), store in pgvector/Qdrant/Chroma.
New alerts auto-cluster with historical ones. Every alert detail page gets a "show me like this" button.
- **Why**: "This looks like the X attack from last month" → find it instantly
- **Stack**: `sentence-transformers` + pgvector (already have PostgreSQL) + scikit-learn HDBSCAN
- **Effort**: 2-3 weeks
- **Integration**: Middleware in alerting-service, new API endpoint `/api/alerts/similar/{id}`

#### A3. LLM Playbook Generator
Use local LLM (via Ollama — no OpenAI dependency) to analyze resolved incidents and propose playbook templates.
"In the last 30 days, 12 phishing incidents followed this pattern — here's a playbook."
- **Why**: Turns incident data into automation without manual rule writing
- **Stack**: Ollama (local) + security-orchestrator's existing AI agent
- **Effort**: 3-4 weeks
- **Integration**: New endpoint in security-orchestrator, results feed into playbook-builder

#### A4. Passive IOC Enrichment Pipeline
Every IP/domain/hash observed by SIEM or network-monitor gets auto-enriched via AbuseIPDB,
VirusTotal, Shodan, etc. Results cached in Redis with TTL. Always-on, zero analyst effort.
- **Why**: Current system is on-demand only (analyst must click "enrich")
- **Stack**: Existing threat-intel feeds + Redis pub/sub subscriber
- **Effort**: 2-3 weeks
- **Integration**: Subscriber in threat-intel service listening to `siem:events` channel

---

### Tier 2: Very Advanced (4-8 weeks each)

#### A5. Behavioral Baselining per Host
For each host, build a statistical baseline: login times, process trees, network connections,
file access patterns. Deviation triggers alerts with explainable-AI output:
"Host X is anomalous because: 3 failed logins from unusual IP, process Y never runs at 3AM,
connection to Z is new in 90 days."
- **Why**: This is what premium EDR tools do, but open-source
- **Stack**: scikit-learn (isolation forest, autoencoder), Redis time-series, prometheus metrics
- **Effort**: 4-6 weeks

#### A6. Multi-Environment Correlation
Correlate alerts across physically separate environments (office, cloud VPC, OT/ICS).
Same attacker IP hitting both office VPN and cloud API gateway? Unified campaign detection.
- **Why**: Enterprise SOCs manage multiple environments; attackers cross them
- **Stack**: Global correlation layer in correlation-service, hash-based privacy matching
- **Effort**: 4-6 weeks

#### A7. Automated Forensic Snapshot on Alert
When a critical alert fires, auto-trigger forensic collection across affected hosts:
memory dump, process list, network connections, registry hives, browser history.
Collected via threatpulse-agent, stored in MinIO with chain of custody.
- **Why**: Analyst arrives to pre-collected evidence instead of starting from scratch
- **Stack**: threatpulse-agent + MinIO + forensics-service
- **Effort**: 4-6 weeks

#### A8. Simulation-Driven Detection Coverage
Extend the simulator to replay real ATT&CK techniques against the live platform.
After each replay, measure: was it detected? How fast? Did playbooks fire?
Generate a "detection coverage score" per technique — security's equivalent of code coverage.
- **Why**: "You have 65% ATT&CK coverage, up from 52% last month"
- **Stack**: simulator + correlation-service + MITRE ATT&CK dataset
- **Effort**: 4-6 weeks

---

### Tier 3: Extremely Advanced (8-16 weeks each)

#### A9. Autonomous SOC Agent
An AI agent (local LLM + function calling) that monitors the alert queue, investigates
low-severity alerts autonomously, and only escalates to humans when confidence is low.
It can: query SIEM logs, enrich IOCs, check host baselines, run playbooks, write investigation reports.
- **Why**: "Agent investigated 47 alerts tonight, closed 41 as false positives, escalated 6"
- **Stack**: Ollama + function-calling + all existing service APIs + agent loop
- **Effort**: 8-12 weeks
- **Architecture**: New `backend/soc-agent/` service with long-running agent loop

#### A10. WASM Plugin Sandbox
Allow users to write custom detection/response plugins in Rust, Go, C (any WASM-compilable language).
Plugins run in sandboxed env with resource limits and defined APIs (inspect logs, query DB, fire alerts).
- **Why**: Turns ThreatPulse into a platform — community-written rules, parsers, formatters
- **Stack**: Wasmtime/WASI runtime + plugin registry API + sandboxed execution
- **Effort**: 8-12 weeks

#### A11. ML-Generated Attack Path Simulation
Use reinforcement learning to discover the shortest path from "initial access" to "domain admin"
given the current environment. The ML agent probes defenses (simulated, not real) and finds gaps.
- **Why**: "Found 3 paths to domain compromise. Weakest link: unpatched SMB on host 10.0.1.45."
- **Stack**: RL (Stable-Baselines3) + network graph model + CVE database
- **Effort**: 8-16 weeks
- **Integration**: Results feed into security-orchestrator + vuln-scanner for prioritization

#### A12. Cross-Tenant Attack Detection (MSSP Mode)
For MSSP/SOC-as-a-service deployments: detect attacks spanning multiple tenants.
Same attacker IP hitting Tenant A's VPN and Tenant B's web app 5 minutes later? Coordinated campaign.
- **Why**: MSSP providers need privacy-preserving cross-tenant visibility
- **Stack**: Hash-based correlation (no raw data sharing), tenant-scoped auth layer
- **Effort**: 8-12 weeks
- **Prerequisite**: Multi-tenant isolation (Phase 4.1)

---

## Expanded Roadmap (Phases 8-9)

### Phase 8: Tier 1 Advanced Features (P2) — 10-14 weeks

| # | Item | Area | Effort | Feature |
|---|------|------|--------|---------|
| 8.1 | Real-time network graph (Neo4j + Cytoscape) | Graph | 3-4w | A1 |
| 8.2 | Alert similarity engine (pgvector + embeddings) | ML | 2-3w | A2 |
| 8.3 | LLM playbook generator (Ollama) | AI | 3-4w | A3 |
| 8.4 | Passive IOC enrichment pipeline | Intel | 2-3w | A4 |

### Phase 9: Tier 2-3 Flagship Features (P3) — 16-40 weeks

| # | Item | Area | Effort | Feature |
|---|------|------|--------|---------|
| 9.1 | Behavioral baselining per host | ML/EDR | 4-6w | A5 |
| 9.2 | Multi-environment correlation | Correlation | 4-6w | A6 |
| 9.3 | Automated forensic snapshots | Forensics | 4-6w | A7 |
| 9.4 | Simulation-driven detection coverage | Testing | 4-6w | A8 |
| 9.5 | Autonomous SOC agent | AI | 8-12w | A9 |
| 9.6 | WASM plugin sandbox | Platform | 8-12w | A10 |
| 9.7 | ML attack path simulation | AI/ML | 8-16w | A11 |
| 9.8 | Cross-tenant attack detection (MSSP) | Multi-tenant | 8-12w | A12 |

---

## Full Effort Summary

| Phase | P0 | P1 | P2 | P3 | Total Effort |
|-------|----|----|----|----|-------------|
| 0: Code Quality & Consistency | 10 | — | — | — | ~5.5d (1 week) |
| 1: Production Hardening | 4 | — | — | — | ~10d (2 weeks) |
| 2: Code Quality Deep Clean | 6 | — | — | — | ~5.5d (1 week) |
| 3: Data Layer & Alerting | 3 | 4 | — | — | ~8d (1.5 weeks) |
| 4: Enterprise Foundation | — | 6 | — | — | ~16d (3 weeks) |
| 5: Streaming & Scale | — | 2 | 2 | — | ~13d (2.5 weeks) |
| 6: Intelligence | — | — | 4 | — | ~21d (4 weeks) |
| 7: Polish & Scale | — | — | 3 | 2 | ~15d (3 weeks) |
| 8: Advanced Features (Tier 1) | — | — | 4 | — | ~10-14w |
| 9: Flagship Features (Tier 2-3) | — | — | — | 8 | ~16-40w |
| **Total (Phases 0-7)** | **23** | **12** | **9** | **2** | **~94d (~19 weeks)** |
| **Total (All Phases)** | **23** | **12** | **13** | **10** | **~120-200d (~6-10 months)** |

---

## Project Index

See: `/home/w01f/projects/PROJECT_INDEX.json`

---

*Last Updated: May 17, 2026*
