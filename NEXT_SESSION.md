# ThreatPulse - Development Roadmap

## Completed (2026-05-15)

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

## Phase 1: Production Hardening (P0) — 2-3 weeks

| # | Item | Area | Effort | Why |
|---|------|------|--------|-----|
| 1.1 | Cross-service integrations: hunting→alerting, forensics→incidents, playbook→automation | Integration | 3d | Services currently siloed, no end-to-end workflows |
| 1.2 | Async SQLAlchemy migration: `sqlalchemy[asyncio]` + `asyncpg` across all services | DB | 5d | Sync SQLAlchemy blocks event loop — biggest single bottleneck |
| 1.3 | Replace in-memory `fake_threat_db` in threat-intel with PostgreSQL + async queries | DB | 2d | Data lost on restart, no persistence, won't scale past 3 rows |
| 1.4 | Add `pytest` + `pytest-asyncio` suites for all backend services | Testing | 4d | Zero test coverage on new services |
| 1.5 | Keyset cursor pagination on siem-app logs, alerts, incidents | API | 2d | `OFFSET` pagination goes O(n) on large tables (common in SIEM) |
| 1.6 | Docker Compose profiles: `core`, `security`, `intel`, `dev` | Infra | 1d | Currently all 20+ services start at once — 1GB+ RAM minimum |
| 1.7 | `Makefile` with `dev/build/lint/test/clean` targets | DevX | 0.5d | No standardized entry point |

### Phase 1 files
```
backend/*/app/core/database.py       → async engine + sessionmaker
backend/threat-intel/app/main.py     → replace fake_threat_db with DB
backend/*/app/api/v1/*.py            → keyset cursor pagination
docker-compose.yml                   → profiles
Makefile                              → new root file
```

---

## Phase 2: Data Layer & Alerting (P0/P1) — 2-3 weeks

| # | Item | Area | Effort | Why |
|---|------|------|--------|-----|
| 2.1 | Redis connection pooling: `BlockingConnectionPool` in threat-intel + correlation | Cache | 1d | Currently creates raw connections, no pool limits |
| 2.2 | MinIO evidence store for forensics-service | Storage | 2d | Local filesystem doesn't survive container restarts; no immutability |
| 2.3 | Multi-channel alerting wiring: correlation→alerting→Slack/Email/Discord/Telegram | Alerting | 2d | Engine generates alerts, but no real push notifications configured |
| 2.4 | Alert deduplication + throttling in alerting-service | Alerting | 1d | Same alert fires every time window; needs coalescing |
| 2.5 | Pre-commit hooks: `ruff`, `mypy`, `tsc --noEmit` | DevX | 0.5d | Catch issues before they hit CI |
| 2.6 | `__slots__` on `IOCResult`, `AggregatedResult`, `CorrelationAlert` dataclasses | Memory | 0.5d | ~60% memory reduction per dataclass at high throughput |
| 2.7 | Audit logging middleware on auth-service | Security | 1d | Required for SOC compliance |

---

## Phase 3: Enterprise Foundation (P1) — 3-4 weeks

| # | Item | Area | Effort | Why |
|---|------|------|--------|-----|
| 3.1 | Multi-tenant isolation: org_id on all models + row-level security | Auth | 5d | Required for MSSP/SOC-as-a-service deployments |
| 3.2 | LDAP/AD authentication provider | Auth | 3d | Enterprise customers require AD integration |
| 3.3 | SAML/OAuth SSO (Google, Azure, Okta) | Auth | 4d | Zero-trust orgs require SSO |
| 3.4 | Agent registration + API token auth for threatpulse-agent | Agents | 2d | Currently no auth for agent ingestion endpoint |
| 3.5 | Rate limiting middleware on Traefik (per-IP, per-token) | Gateway | 1d | Prevent abuse of SIEM ingestion API |
| 3.6 | Health check aggregation endpoint (`/api/status`) | Observability | 1d | Single endpoint to check health of all 20+ services |

---

## Phase 4: Streaming & Scale (P1/P2) — 4-6 weeks

| # | Item | Area | Effort | Why |
|---|------|------|--------|-----|
| 4.1 | Kafka event bus: replace Redis pub/sub for correlation event stream | Stream | 5d | Redis pub/sub drops messages if subscriber is down; no partitioning, no replay |
| 4.2 | gRPC agent mesh: bidirectional streaming + mTLS for log collection | Agents | 5d | Lower latency than REST polling, push-based, cert-based auth |
| 4.3 | Hot reload: `uvicorn --reload` dev profile, Vite HMR for frontend | DevX | 1d | Slow dev cycle currently requires full rebuild |
| 4.4 | Devcontainers: `.devcontainer/` with all services + volume mounts | DevX | 2d | Zero-setup onboarding for new contributors |

---

## Phase 5: Intelligence (P2) — 4-6 weeks

| # | Item | Area | Effort | Why |
|---|------|------|--------|-----|
| 5.1 | Vectorized alert triage: sentence-transformer embeddings + HDBSCAN clustering | ML | 5d | Auto-priority alerts by similarity to known-severe clusters |
| 5.2 | Graph investigation: neo4j layer linking IP→user→process→file | Graph | 5d | Current SIEM is log-linear; analysts need relationship traversal |
| 5.3 | WASM plugin sandbox: user-defined detection/response in Rust/Go/C | Extensibility | 8d | Users can write custom detectors without Python dependency |
| 5.4 | IOC enrichment pipeline: automated enrichment of every observed IP/domain/hash | Intel | 3d | Currently on-demand only; should enrich proactively via Kafka stream |

---

## Phase 6: Polish & Scale (P2/P3) — 4-6 weeks

| # | Item | Area | Effort | Why |
|---|------|------|--------|-----|
| 6.1 | SIEM query client: Splunk/ElasticSearch/Graylog as external data sources | Integration | 5d | ThreatPulse can query existing SIEM investments instead of replacing |
| 6.2 | PDF report generation: SOC summary, incident report, threat brief | Reporting | 3d | Stakeholders need printable/compliance reports |
| 6.3 | Suricata IDS integration in network-monitor | Detection | 3d | Add IDS rules to network monitoring pipeline |
| 6.4 | GeoIP heatmap on SIEM dashboard: world map of source IPs | UI | 2d | Visual context for SOC analysts |
| 6.5 | Agent auto-update: threatpulse-agent pulls latest version from control plane | Agents | 2d | Remote agent fleet management |

---

## Dependency Graph

```
Phase 1 ─────────────────────────────────────────────┐
  ├── 1.2 Async SQLAlchemy (blocks: all async work)   │
  ├── 1.3 Real threat-intel DB (blocks: intel scale)  │
  └── 1.6 Compose profiles (blocks: dev velocity)     │
                                                       ▼
Phase 2 ────────────────────────────────────────── Phase 3
  ├── 2.1 Redis pooling                               ├── 3.1 Multi-tenant
  ├── 2.2 MinIO (blocks: forensics persistence)       ├── 3.2 LDAP/AD
  ├── 2.3 Alerting wiring                             ├── 3.3 SSO
  └── 2.5 Pre-commit hooks                            └── 3.4 Agent auth
                                                       │
                                                       ▼
Phase 4 ──────────────────────────────────────────────┐
  ├── 4.1 Kafka (replaces Redis pub/sub)              │
  ├── 4.2 gRPC agent mesh                             │
  └── 4.3 Hot reload + Devcontainers                  │
                                                       ▼
Phase 5 ────────────────────────────────── Phase 6
  ├── 5.1 ML alert triage               ├── 6.1 SIEM query client
  ├── 5.2 Neo4j graph                   ├── 6.2 PDF reports
  ├── 5.3 WASM plugins                  ├── 6.3 Suricata IDS
  └── 5.4 IOC enrichment pipeline       ├── 6.4 GeoIP heatmap
                                         └── 6.5 Agent auto-update
```

---

## Effort Summary

| Phase | P0 | P1 | P2 | P3 | Total Effort |
|-------|----|----|----|----|-------------|
| 1: Production Hardening | 7 | — | — | — | ~18d (3.5 weeks) |
| 2: Data Layer & Alerting | 3 | 4 | — | — | ~8d (1.5 weeks) |
| 3: Enterprise Foundation | — | 6 | — | — | ~16d (3 weeks) |
| 4: Streaming & Scale | — | 2 | 2 | — | ~13d (2.5 weeks) |
| 5: Intelligence | — | — | 4 | — | ~21d (4 weeks) |
| 6: Polish & Scale | — | — | 3 | 2 | ~15d (3 weeks) |
| **Total** | **10** | **12** | **9** | **2** | **~91d (~18 weeks)** |

---

## Quick Wins (Can Do in <1 Day Each)

1. `__slots__` on IOC dataclasses — single-file change, immediate memory savings
2. Pre-commit hooks — one-time setup, catches lint errors on every commit
3. Audit logging middleware — add to auth-service `main.py`, ~20 lines
4. Compose profiles — split existing services into named profiles
5. Rate limiting on Traefik — add middleware labels to docker-compose.yml
6. Health aggregation endpoint — new FastAPI route or simple Traefik config

---

## Project Index

See: `/home/w01f/projects/PROJECT_INDEX.json`

---

*Last Updated: May 15, 2026*
