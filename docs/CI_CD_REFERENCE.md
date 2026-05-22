# ThreatPulse CI/CD Reference

## Pipeline Architecture

```
┌─────────────────────────────────────────────────────────────────────────┐
│                        DUAL-PLATFORM CI/CD                              │
│                                                                         │
│  ┌─────────────────────────────┐    ┌─────────────────────────────┐    │
│  │   GitHub (Production)       │    │   GitLab (Development)      │    │
│  │                             │    │                             │    │
│  │   .github/workflows/        │    │   .gitlab-ci.yml            │    │
│  │   ├── ci.yml  (full CI)    │    │   ├── lint + type-check     │    │
│  │   ├── cd.yml  (deploy)     │    │   ├── unit + int. tests     │    │
│  │   └── dev.yml (PR quick)  │    │   ├── build (Kaniko)        │    │
│  │                             │    │   ├── deploy staging         │    │
│  │   Triggers:                 │    │   ├── smoke test            │    │
│  │   - Push to main → CD      │    │   └── deploy prod (manual)  │    │
│  │   - PR → dev.yml (quick)  │    │                             │    │
│  │   - Any push → ci.yml     │    │   Triggers:                  │    │
│  │                             │    │   - Push to main → full CD   │    │
│  │   Registry: ghcr.io         │    │   - Push to develop → build │    │
│  │                             │    │   - MR → lint + test only    │    │
│  │                             │    │   - Schedule → security scan │    │
│  │                             │    │                             │    │
│  │                             │    │   Registry: GitLab local     │    │
│  └──────────────┬──────────────┘    └──────────────┬──────────────┘    │
│                 │                                   │                    │
│                 ▼                                   ▼                    │
│        ┌────────────────┐                ┌────────────────┐           │
│        │  GitHub Actions │                │  GitLab Runner   │           │
│        │  Runners        │                │  (self-hosted)   │           │
│        └────────────────┘                └────────────────┘           │
│                                                                         │
│        ┌─────────────────────────────────────────────────┐              │
│        │              Docker Registry                     │              │
│        │  ghcr.io/glopez21/threat-pulse/*   (GitHub)    │              │
│        │  gitlab.local:5050/threatpulse/*    (GitLab)     │              │
│        └─────────────────────────────────────────────────┘              │
└─────────────────────────────────────────────────────────────────────────┘
```

## Quick Reference

| | GitHub (Production) | GitLab (Development) |
|---|---|---|
| **Config file** | `.github/workflows/ci.yml`, `cd.yml`, `dev.yml` | `.gitlab-ci.yml` |
| **Trigger: push to main** | Full CI → CD (staging → smoke test → manual prod) | Full build → deploy staging |
| **Trigger: push to develop** | — | Lint + test + build |
| **Trigger: PR/MR** | `dev.yml` (quick lint + smart build) | Lint + test only |
| **Trigger: schedule** | — | Weekly security scan |
| **Container registry** | `ghcr.io/glopez21/threat-pulse/<service>` | `gitlab.local:5050/threatpulse/<service>` |
| **Deploy target** | Remote host via SSH | Remote host via SSH |
| **Rollback** | Manual `workflow_dispatch` trigger | Manual job in pipeline |
| **Build strategy** | Docker Buildx + GHA cache | Kaniko + GitLab cache |
| **Parallel jobs** | GitHub matrix strategy | GitLab `parallel:` keyword |

## Services in Build Matrix (22 total)

| Service | Path | Port |
|---------|------|------|
| auth-service | backend/auth-service | 8000 |
| incident-response | backend/incident-response | 8000 |
| siem-app | backend/siem-app | 8000 |
| vuln-scanner | backend/vuln-scanner | 8000 |
| security-orchestrator | backend/security-orchestrator | 8000 |
| correlation-service | backend/correlation-service | 8000 |
| enrichment-service | backend/enrichment-service | 8000 |
| alerting-service | backend/alerting-service | 8000 |
| container-monitor | backend/container-monitor | 8008 |
| hunting-service | backend/hunting-service | 8000 |
| forensics-service | backend/forensics-service | 8000 |
| playbook-builder | backend/playbook-builder | 8000 |
| news-intel-service | backend/news-intel-service | 8000 |
| network-monitor | backend/network-monitor | 8000 |
| graph-service | backend/graph-service | 8000 |
| threat-intel | threat-intel | 8000 |
| **rag-service** | **backend/rag-service** | **8000** |
| **soc-agent** | **backend/soc-agent** | **8000** |
| **ueba-service** | **backend/ueba-service** | **8000** |
| frontend | frontend | 80 |
| simulator | simulator | 8000 |

## Required Secrets

### GitHub (Settings → Secrets → Actions)
- `GITHUB_TOKEN` (automatic)
- `STAGING_HOST` / `STAGING_USER` / `STAGING_SSH_KEY`
- `PRODUCTION_HOST` / `PRODUCTION_USER` / `PRODUCTION_SSH_KEY`
- `DEPLOY_ENV_FILE` (contents of .env for deployment)

### GitLab (Settings → CI/CD → Variables)
- `STAGING_HOST` / `STAGING_USER` / `STAGING_SSH_KEY`
- `PRODUCTION_HOST` / `PRODUCTION_USER` / `PRODUCTION_SSH_KEY`
- `CI_REGISTRY_USER` / `CI_REGISTRY_PASSWORD` (automatic for GitLab registry)

## Local Development Workflow

```bash
# Quick lint (no Docker needed)
make lint

# Run unit tests
make test

# Build and start all services
docker compose up -d

# Build only changed services (development)
make build-py      # Python services
make build-frontend  # Frontend only

# Watch logs
make logs

# Stop everything
make down
```

## Recommended Branch Strategy

```
main ───────────────────────────────────── (production)
  │
  ├── develop ──────────────────────────── (staging)
  │     │
  │     ├── feature/rag-service ────────── (PR → develop)
  │     ├── feature/soc-agent ──────────── (PR → develop)
  │     └── feature/ueba-service ───────── (PR → develop)
  │
  └── hotfix/critical-fix ─────────────── (PR → main + develop)
```

- **main** → GitHub Actions CD deploys to production (with manual approval)
- **develop** → GitLab CI builds and deploys to staging
- **feature branches** → GitHub `dev.yml` quick lint + GitLab lint-only
- **hotfix/** → fast-track to both main and develop