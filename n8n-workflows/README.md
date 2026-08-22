# n8n Response Workflows (Augur SOAR Bridge)

These workflows are triggered by Augur's `threatpulse_action` playbook step type
(Phase 5 of the Augur ↔ ThreatPulse integration). Each exposes a POST webhook
that Augur calls over the shared `threat-pulse-net` docker network.

## Webhooks

| Workflow | Path | Action |
|----------|------|--------|
| augur-run-scan | `/webhook/augur-run-scan` | vuln-scanner `POST /api/v1/scans` |
| augur-enrich-ioc | `/webhook/augur-enrich-ioc` | threat-intel `GET /api/threatintel/enrich/{ioc}` |
| augur-block-ip | `/webhook/augur-block-ip` | incident-response `POST /api/v1/incidents` (records block decision) |
| augur-create-incident | `/webhook/augur-create-incident` | incident-response `POST /api/v1/incidents` |

## Request body (from Augur)

```json
{
  "source": "augur",
  "execution_id": "<playbook-execution-id>",
  "event_id": "<triggering-event-id>",
  "action": "run_scan",
  "target": "192.0.2.42",
  "params": { "scan_type": "quick" }
}
```

## Import

```bash
# From the threat-pulse host
docker cp n8n-workflows threat-pulse-n8n-1:/tmp/
docker exec threat-pulse-n8n-1 sh -c '
  for f in /tmp/n8n-workflows/*.json; do
    n8n import:workflow --input="$f"
  done
'
# Activate (replace IDs with output of `n8n list:workflow`)
docker exec threat-pulse-n8n-1 n8n update:workflow --id=<ID> --active=true
docker compose restart n8n
```

## Prerequisites

- The `analysts` table must have at least one row (FK target for
  `incidents.created_by`). Seed with `seed-analyst.sql` if empty:
  ```bash
  docker cp n8n-workflows/seed-analyst.sql threat-pulse-postgres-1:/tmp/
  docker exec threat-pulse-postgres-1 psql -U threatpulse -d threatpulse -f /tmp/seed-analyst.sql
  ```
- The incident-response workflow URLs include `?created_by=1` (the seeded
  analyst). Adjust if your analyst id differs.
