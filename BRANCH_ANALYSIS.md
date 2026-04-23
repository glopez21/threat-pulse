# Branch Analysis: modularization vs d3v

## Overview

| Branch | Commit | Status | Purpose |
|--------|--------|--------|---------|
| `main` | a7e3598 | Stable | Production branch |
| `modularization` | a7e3598 | Clean | Original modularization work |
| `d3v` | a7e3598 + changes | Working copy | Integration layer (s3cIntegrate) |

Both `modularization` and `d3v` point to the same commit (`a7e3598`). The differences exist only as **unstaged local changes** in `d3v`.

---

## Key Differences

### New Files in d3v

| File/Directory | Description |
|----------------|-------------|
| `backend/alerting-service/` | New alerting microservice |
| `backend/correlation-service/` | New correlation microservice |
| `backend/enrichment-service/` | New enrichment microservice |
| `backend/security-orchestrator/app/api/v1/automation.py` | Automation API endpoints |
| `backend/security-orchestrator/orchestrator/automation.py` | Automation core logic |
| `backend/security-orchestrator/orchestrator/workflows/` | Playbook workflows |
| `backend/siem-app/app/api/v1/webhooks.py` | Webhook receiver |
| `backend/siem-app/app/services/rule_catalog.py` | Detection rule catalog |
| `tests/` | Unit tests |
| `demo_integration.py` | Integration demo script |
| `docs/API.md` | API documentation |
| `docs/ARCHITECTURE.md` | Architecture docs |
| `docs/IMPLEMENTATION.md` | Implementation docs |
| `docs/_archived/` | Archived documentation |
| `frontend/src/pages/Alerts.tsx` | Alerts UI page |
| `frontend/src/pages/Automation.tsx` | Automation UI page |
| `MODULARIZATION_STRATEGY.md` | Strategy document |
| `NEXT_SESSION.md` | Session notes |
| `work_summary_2026-04-16.md` | Work summary |

### Modified Files in d3v

| File | Changes |
|------|---------|
| `backend/auth-service/app/main.py` | Added service account authentication |
| `backend/siem-app/app/api/v1/logs.py` | Added batch log ingestion endpoint |
| `backend/siem-app/app/core/config.py` | Added WEBHOOK_SECRET config |
| `backend/siem-app/app/schemas/siem.py` | Added batch log schema |
| `backend/siem-app/app/services/security_service.py` | Updated security logic |
| `docker-compose.yml` | Added new services |
| `frontend/src/lib/api.ts` | Updated API client |
| `frontend/src/types/api.ts` | Added TypeScript types |
| `frontend/src/pages/SIEM.tsx` | Enhanced SIEM page |
| `docs/ROADMAP.md` | Updated roadmap |

### Deleted in d3v

| File |
|------|
| `DEVELOPMENT_PLAN.md` |

---

## d3v Features (Integration Layer)

The `d3v` branch adds the **s3cIntegrate** integration layer for connecting external security tools:

1. **Service Account Auth** - Machine-to-machine authentication via API keys
2. **Webhook Receiver** - Generic webhook endpoint for inbound events
3. **Batch Log Ingestion** - High-volume log submission endpoint
4. **New Microservices** - Alerting, Correlation, Enrichment services

---

## Current State

```
On branch d3v
Changes not staged for commit:
  20 files modified
  ~25 untracked files
```

To commit these changes:
```bash
git add -A
git commit -m "Add s3cIntegrate: service accounts, webhooks, batch ingestion, new services"
```

To discard and return to modularization state:
```bash
git checkout -- .
git clean -fd
```

---

## Related Projects

- `/home/w01f/projects/arclight/` - SOAR platform
- `/home/w01f/projects/s3cIntegrate/` - Integration package
- `/home/w01f/projects/archived/soc-automation/` - Original SOAR code
