# ThreatPulse CI/CD Reference

## Pipeline Architecture (Forgejo Actions)

Everything runs on the homelab. Forgejo (`git.4rch3.io`, container `devops-forgejo` on
clu5t3r) hosts the repo and Actions. A single self-hosted `forgejo-runner` on clu5t3r
(host execution, root, capacity 1 — jobs run serially) builds, pushes, and deploys.

```
push to main (git.4rch3.io)
        │
        ▼
Forgejo Actions: CI/CD (.forgejo/workflows/ci.yml)
        │
        ├─ build-images (matrix x15) ── docker build ── tag localhost:5122/threatpulse-<svc>:<sha12>
        │        (PR builds never touch :latest)
        │
        ├─ Push image (main only) ── tag :latest from SHA build ── push both to devops-registry (:5122)
        │
        └─ deploy (main only, needs all builds)
                 ├─ sync canonical deploy dir /home/x5pyd3rx/threat-pulse to pushed SHA (as x5pyd3rx)
                 ├─ docker compose -f docker-compose.yml -f docker-compose.clu5t3r.yml \
                 │      up -d --force-recreate --no-deps   (15 app services only; data layer never recreated)
                 ├─ health gate: healthchecked services must be healthy in 90s;
                 │      services without healthchecks pass if Running
                 ├─ success ── write /root/.tp-cd/current-release (rollback anchor)
                 └─ failure ── retag PREV release as :latest and force-recreate (rollback)
```

## App services in build/deploy matrix (15)

| Service | Context | Notes |
|---|---|---|
| alerting-service | backend/alerting-service | /metrics not exposed |
| auth-service | backend/auth-service | /metrics exposed |
| correlation-service | backend/correlation-service | |
| forensics-service | backend/forensics-service | |
| graph-service | backend/graph-service | |
| network-monitor | backend/network-monitor | /metrics on :8010 |
| news-intel-service | backend/news-intel-service | |
| playbook-builder | backend/playbook-builder | |
| rag-service | backend/rag-service | |
| security-orchestrator | backend/security-orchestrator | |
| siem-app | backend/siem-app | syslog 5514/udp published |
| ueba-service | backend/ueba-service | |
| vuln-scanner | backend/vuln-scanner | |
| frontend | frontend | nginx; healthcheck on http://localhost/ |
| threat-intel | threat-intel | /metrics exposed |

Infra (never recreated by deploys): postgres, timescaledb, neo4j, redis, prometheus,
grafana, alertmanager, node_exporter, n8n, thehive, cortex, 2x elasticsearch.

## Operational Notes

- **Canonical deploy dir**: `/home/x5pyd3rx/threat-pulse` — the deploy job syncs it to
  the pushed SHA and runs compose from there (correct project name, `.env`, bind mounts).
  Never run deploys from anywhere else (a stray workspace dir once spawned a rogue
  `hostexecutor-*` stack).
- **Rollback marker**: `/root/.tp-cd/current-release` (runner runs as root).
- **Registry**: `devops-registry` container on clu5t3r, port 5122, currently
  unauthenticated. `REGISTRY_USER`/`REGISTRY_PASSWORD` repo secrets are empty — the
  push step skips `docker login` when they are unset. Set them before ever enabling
  auth on the registry.
- **Rate limiting**: git.4rch3.io sits behind Traefik `rate-limit@file`. The workflow
  retries checkout fetches (429s were killing random matrix jobs).
- **Runner prerequisites**: docker CLI + compose plugin must be visible to root
  (system-wide plugin in `/usr/libexec/docker/cli-plugins/`) — a missing plugin caused
  every deploy failure from Aug 27 to Sep 11, 2026.
- **Image retention**: `scripts/image-retention.sh` (systemd timer
  `threatpulse-image-retention.timer`, weekly Sun 04:30, `KEEP_DAYS=21`) removes old
  SHA-tagged threatpulse images while protecting `:latest`, the current release, and
  anything referenced by a container.
- **Monitoring**: prometheus scrapes auth-service, network-monitor, threat-intel,
  node_exporter, traefik, and itself. The other app services expose no `/metrics`
  endpoint yet (prometheus_client instrumentation is a candidate follow-up).

## Local Development Workflow

```bash
make lint          # quick lint (no Docker needed)
make test          # unit tests
docker compose up -d
make logs
make down
```

## Branch Strategy

`main` is the only branch on forgejo and deploys automatically on push.
Older references to a GitHub/GitLab dual pipeline are obsolete.
