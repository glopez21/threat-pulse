# ThreatPulse Platform Assessment — 2026-09-11

Grounded in live data from clu5t3r (docker stats, volume sizes, registry/repo state).
Status: discussion document — nothing below has been acted on yet.

## Inventory

**Deployed (CI matrix, 15 app services)**: alerting, auth, correlation, forensics,
graph, network-monitor (:8010), news-intel, playbook-builder, rag, security-orchestrator,
siem-app, ueba, vuln-scanner, frontend (Vite SPA / nginx), threat-intel.

**Data layer**: postgres 15-alpine (548MB), timescaledb 2.27.1-pg15 (9.7GB),
neo4j 5-community (5.7GB), redis 7 (48MB).

**Observability**: prometheus v2.55 (6 targets: only auth, network-monitor,
threat-intel instrumented of 15 apps), grafana 11.3, alertmanager v0.27,
node_exporter. Alert rules/receivers unverified.

**IR/automation tier**: n8n 1.75, TheHive 4, Cortex, 2× Elasticsearch
(thehive-es, cortex-es).

**threatpulse-agent**: host log shipper (mounts docker.sock, /var/log,
/run/log/journal read-only) → siem-app:8000. Defined ONLY in
docker-compose.clu5t3r.yml; image manually pushed to the local registry;
NOT in the CI build matrix (never rebuilt, rides `:latest`).

**Host context**: clu5t3r is shared by 6 stacks (devops, monitoring, wazuh,
augur, alertflow, threat-pulse) — 30GB RAM.

**Repo**: 8 undeployed backend dirs (dead code), ~19 test files,
Node 20 frontend builder, FastAPI 0.104.1/0.109.0 pins across 17 requirements
files. soc-agent was deliberately removed (Augur heavy triage + NIKI own this —
see SOC-PLAN-OF-ATTACK.md §3.3).

## Critical

### 1. Agent queue runaway — slow-motion disk-fill risk for the whole host
- `threat-pulse_agent-queue` volume: **queue.db 286GB + queue.db-wal 82GB ≈ 368GB**
  (68% of all host docker volumes)
- Agent burning **72% CPU** continuously (WAL churn / retry loop)
- Queue never drains: producer writes, consumer never catches up → unbounded growth
- Suspected cause: ingest to siem-app failing (auth rejection —
  `THREATPULSE_TOKEN: ${AGENT_TOKEN:-}` likely empty — or endpoint/format
  mismatch), events requeued forever; SQLite WAL never checkpoints
- Risk: this volume alone can fill the host disk and take down **every** stack
  on clu5t3r
- Remediation sketch: diagnose ingest failure (agent logs, siem-app 401s,
  token env), fix, purge/drain the 368GB (host log telemetry — likely safe to
  drop), checkpoint WAL, cap queue size, add agent to the CI matrix

### 2. No backups anywhere
- ~16GB of real data (timescale 9.7GB, neo4j 5.7GB, postgres 548MB) plus
  prometheus/grafana state, on a single shared host, zero backup evidence
- devops-minio exists on the same host (useful, but same-box ≠ backup)
- Needed: nightly pg_dump (pg + timescale), neo4j-admin dump, `.env`/secrets
  handling, and an off-box destination (second machine, off-site S3, or both)

## Remove candidates (~4.5GB RAM freed)
- TheHive 4 (EOL) + Cortex (upstream dead) + their 2 ES: data volumes are
  4.4MB / 380KB — never used
- n8n (2MB data — nothing wired), unless automation is planned
- Undeployed backend dirs: container-monitor, enrichment-service, gateway,
  hunting-service, incident-response, security-automation, siem-dashboard
- Unreachable GitHub `origin` remote

## Upgrade candidates
- Frontend builder `node:20-alpine` — Node 20 is EOL (April 2026) → node:22-alpine
- FastAPI 0.104.1 (3 files) / 0.109.0 (14 files) — early-2024, inconsistent →
  current, align pydantic v2 across services
- postgres 15 → 17 (timescaledb supports it) — coordinate with backup story
- grafana / prometheus / alertmanager minor bumps
- Optional: registry auth (currently unauthenticated, localhost-only exposure)

## Optimization candidates
- Instrument remaining 12 services with prometheus_client (same pattern as
  auth/threat-intel) — one sweep; verify alertmanager rules + receiver exist,
  else observability is decorative
- Consider merging app postgres + timescaledb instances (both pg15)
- Runner: capacity 1 (serial CI — acceptable), runs as root (rootless is a
  nice-to-have for a homelab)

## Suggested order
1. Agent queue incident (diagnose → fix → purge → cap → CI)
2. Backups (pg/timescale/neo4j dumps → off-box)
3. Removal sweep (TheHive/Cortex/ES/n8n, dead backend dirs, origin remote)
4. Dependency upgrades (Node 22, FastAPI, pg 17)
5. Instrumentation + alerting wiring
