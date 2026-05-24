# ThreatPulse Integration Guide

Connecting remote hosts, containers, and third-party security tools to ThreatPulse for centralized monitoring, alerting, and automated response.

---

## Table of Contents

- [Architecture Overview](#architecture-overview)
- [Authentication for External Systems](#authentication-for-external-systems)
- [Remote Host Monitoring (threatpulse-agent)](#remote-host-monitoring-threatpulse-agent)
- [Container Monitoring](#container-monitoring)
- [Third-Party Tool Integration](#third-party-tool-integration)
- [Complementary Application Deployment (AlertFlow, LogSentry, EventFlow)](#complementary-application-deployment-alertflow-logsentry-eventflow)
- [Notification Channel Configuration](#notification-channel-configuration)
- [Event Bus & Automation Pipeline](#event-bus--automation-pipeline)
- [Troubleshooting](#troubleshooting)

---

## Architecture Overview

ThreatPulse exposes several integration points. All external data flows into a single pipeline:

```
External Systems
    │
    ├── threatpulse-agent ──► POST /api/siem/api/v1/logs/batch
    ├── Webhooks           ──► POST /api/siem/api/v1/webhooks
    ├── Direct API         ──► POST /api/siem/api/v1/logs
    ├── Alerting API       ──► POST /api/alerting/api/v1/alerts/
    │
    ▼
SIEM Service ──(Redis pub/sub)──► SOC Agent (auto-triage)
                                       │
                                       ▼
                              Alerting Service ──► Slack / Discord / Telegram
                                                       PagerDuty / Email
```

All integration endpoints sit behind the frontend reverse proxy at `http://192.168.1.30:8080`. No direct backend access is needed.

---

## Authentication for External Systems

External tools authenticate via **service account API keys** — machine-to-machine credentials distinct from user passwords.

### 1. Create a Service Account

Requires an admin JWT.

```bash
curl -X POST http://192.168.1.30:8080/api/auth/api/v1/service-accounts \
  -H "Authorization: Bearer <admin-jwt>" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "svc-production-servers",
    "permissions": ["ingest:logs", "read:alerts"]
  }'
```

Response:

```json
{
  "id": 1,
  "name": "svc-production-servers",
  "api_key": "tp_sk_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
  "permissions": ["ingest:logs", "read:alerts"],
  "created_at": "2026-05-24T14:00:00Z"
}
```

**Save the `api_key`** — it is shown once and cannot be retrieved later.

Available permissions: `ingest:logs`, `write:alerts`, `read:alerts`, `read:incidents`, `write:incidents`, `admin`.

### 2. Exchange API Key for JWT

All subsequent API calls use a short-lived JWT obtained from the API key:

```bash
curl -X POST http://192.168.1.30:8080/api/auth/api/v1/service-login \
  -H "Content-Type: application/json" \
  -d '{"api_key": "tp_sk_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"}'
```

Response:

```json
{
  "access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
  "token_type": "bearer",
  "service_account": {"id": 1, "name": "svc-production-servers"}
}
```

### 3. Use the JWT

Include the JWT in all API requests:

```
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
```

The JWT expires after 24 hours by default. Refresh by re-authenticating with the API key.

### 4. List and Revoke Service Accounts

```bash
# List all service accounts
curl -H "Authorization: Bearer <admin-jwt>" \
  http://192.168.1.30:8080/api/auth/api/v1/service-accounts

# Delete (revoke) a service account
curl -X DELETE -H "Authorization: Bearer <admin-jwt>" \
  http://192.168.1.30:8080/api/auth/api/v1/service-accounts/1
```

---

## Remote Host Monitoring (threatpulse-agent)

The `threatpulse-agent` is a lightweight, pip-installable agent for Linux (and Windows, with a collector stub) that collects system logs and forwards them to ThreatPulse.

### Installation

```bash
# From the project source
cd agents/threatpulse-agent
pip install -e .

# Or install directly
pip install threatpulse-agent
```

### Quick Start (Interactive Mode)

```bash
threatpulse-agent run \
  --api-url http://192.168.1.30:8080/api/siem \
  --token eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9... \
  --source webserver-prod-01
```

This tails `/var/log/auth.log`, `/var/log/syslog`, `/var/log/kern.log`, `/var/log/messages`, and `/var/log/audit/audit.log`, sending structured log entries every few seconds.

### Daemon Mode

```bash
threatpulse-agent run --daemon \
  --api-url http://192.168.1.30:8080/api/siem \
  --token eyJ... \
  --source webserver-prod-01
```

### systemd Service Installation

```bash
threatpulse-agent install \
  --api-url http://192.168.1.30:8080/api/siem \
  --token eyJ... \
  --source webserver-prod-01

systemctl enable --now threatpulse-agent
```

### Docker Deployment

```bash
docker run -d \
  --name threatpulse-agent \
  --restart unless-stopped \
  -v /var/log:/var/log:ro \
  -v /etc/machine-id:/etc/machine-id:ro \
  threatpulse-agent:latest \
  --api-url http://192.168.1.30:8080/api/siem \
  --token eyJ... \
  --source docker-host-01
```

### Configuration File

The agent also reads from `/etc/threatpulse-agent/config.yaml`:

```yaml
api_url: http://192.168.1.30:8080/api/siem
token: eyJ...
source: webserver-prod-01
collectors:
  - auth.log
  - syslog
  - kern.log
  - messages
  - audit.log
batch_size: 50
flush_interval: 5
```

### What the Agent Sends

```json
{
  "timestamp": "2026-05-24T14:30:00Z",
  "level": "info",
  "source": "webserver-prod-01",
  "source_name": "auth.log",
  "message": "Failed password for root from 10.0.0.1 port 22 ssh2",
  "category": "system",
  "raw_data": "May 24 14:30:00 webserver sshd[1234]: Failed password for root from 10.0.0.1 port 22 ssh2"
}
```

---

## Container Monitoring

### Same-Host Containers

The `container-monitor` service (already part of the docker-compose stack) watches Docker containers on the ThreatPulse host via the mounted Docker socket:

```
POST /api/container/containers              # List all containers
GET  /api/container/containers/{id}/stats   # Live resource stats
POST /api/container/containers/{id}/start   # Start a container
POST /api/container/containers/{id}/stop    # Stop a container
```

This service runs in ThreatPulse and requires no external setup.

### Remote Docker Hosts

For Docker hosts on other machines, deploy the `threatpulse-agent` either:

**Option A — Agent on the host (recommended):**

```bash
threatpulse-agent run \
  --api-url http://192.168.1.30:8080/api/siem \
  --token eyJ... \
  --source docker-host-02
```

The agent collects host-level logs. Application logs from containers that write to `/var/lib/docker/containers/*/*-json.log` can be collected via a file tail collector (requires additional configuration).

**Option B — Sidecar container in each remote container:**

Add a sidecar that sends structured logs directly to the SIEM API:

```python
import requests

def send_log(level, message, source="my-container"):
    requests.post(
        "http://192.168.1.30:8080/api/siem/api/v1/logs",
        headers={"Authorization": "Bearer <jwt>", "Content-Type": "application/json"},
        json={"level": level, "source": source, "message": message}
    )
```

---

## Third-Party Tool Integration

ThreatPulse provides four integration APIs. Use whichever fits your tool's capabilities.

### A. SIEM Log Ingestion API (Direct POST)

Ingest individual or batched log events. Events are normalized, correlated against detection rules, and forwarded to the alerting pipeline.

**Single log entry:**

```bash
curl -X POST http://192.168.1.30:8080/api/siem/api/v1/logs \
  -H "Authorization: Bearer eyJ..." \
  -H "Content-Type: application/json" \
  -d '{
    "timestamp": "2026-05-24T14:30:00Z",
    "level": "critical",
    "source": "my-security-tool",
    "message": "Suspicious outbound connection detected",
    "raw_data": {"dst_ip": "185.220.101.42", "dst_port": 443, "process": "nginx"},
    "ip_address": "10.0.0.101",
    "user": "svc-www",
    "category": "network"
  }'
```

**Batch ingestion (up to 1000 at once):**

```bash
curl -X POST http://192.168.1.30:8080/api/siem/api/v1/logs/batch \
  -H "Authorization: Bearer eyJ..." \
  -H "Content-Type: application/json" \
  -d '{
    "logs": [
      {"timestamp": "...", "level": "info", "source": "app1", "message": "started"},
      {"timestamp": "...", "level": "warning", "source": "app2", "message": "high memory"}
    ]
  }'
```

**Response:**

```json
{"ingested": 2, "failed": 0, "alerts_triggered": 0}
```

### B. SIEM Webhook API

For tools that send webhooks (CrowdStrike, SentinelOne, Wazuh, custom scripts, etc.):

```bash
curl -X POST http://192.168.1.30:8080/api/siem/api/v1/webhooks \
  -H "Authorization: Bearer eyJ..." \
  -H "X-Webhook-Source: crowdstrike" \
  -H "X-Webhook-Event: detection" \
  -H "X-Webhook-Signature: <hmac-sha256>" \
  -H "Content-Type: application/json" \
  -d '{
    "timestamp": "2026-05-24T14:30:00Z",
    "severity": "high",
    "detection_id": "CS-DET-12345",
    "endpoint": "workstation-42",
    "user": "jdoe",
    "technique": "T1059.001",
    "command_line": "powershell -enc ..."
  }'
```

The webhook endpoint extracts `timestamp`, `severity` → `level`, `source` (from header), `message` (from detection_id/technique), `source_ip`, `user`, and `category` fields. Everything else goes into `raw_data`.

**Optional HMAC signing** for request verification — set `WEBHOOK_SECRET` env var on the SIEM service. The signature is computed as `HMAC-SHA256(body, secret)`.

### C. Alerting API (Direct Notifications)

Create alerts that are routed through notification channels, bypassing SIEM processing. Use this when you already know something is a real alert:

```bash
curl -X POST http://192.168.1.30:8080/api/alerting/api/v1/alerts/ \
  -H "Authorization: Bearer eyJ..." \
  -H "Content-Type: application/json" \
  -d '{
    "title": "Critical Alert from External Tool",
    "message": "Ransomware detected on workstation-42",
    "severity": "critical",
    "source": "external-edr",
    "source_ip": "10.0.0.42",
    "user": "jdoe",
    "channels": ["slack", "pagerduty"],
    "metadata": {"detection_id": "EDR-98765", "technique": "T1486"}
  }'
```

Severity values: `critical`, `high`, `medium`, `low`, `info`.

If `channels` is omitted, routing defaults apply (critical → pagerduty+slack+email, high → slack+email, medium → slack, low/info → email only).

### D. Incident Creation API

Create incidents directly in the incident response system:

```bash
curl -X POST http://192.168.1.30:8080/api/incidents \
  -H "Authorization: Bearer eyJ..." \
  -H "Content-Type: application/json" \
  -d '{
    "title": "Ransomware outbreak — workstation-42",
    "description": "Automatically generated from external EDR alert",
    "severity": "critical",
    "status": "open",
    "tags": ["ransomware", "edr", "automated"],
    "assignee": "soc-team"
  }'
```

---

## Complementary Application Deployment (AlertFlow, LogSentry, EventFlow)

Each complementary application follows the same pattern:

### Deployment Pattern

1. Deploy the app anywhere (same host, different host, Kubernetes, etc.)
2. Create a service account in ThreatPulse for the app
3. Configure the app with:
   - ThreatPulse URL: `http://192.168.1.30:8080`
   - JWT token (from service account login)
   - Source name (e.g., `alertflow`, `logsentry`, `eventflow`)

### Application-Specific Integration

#### AlertFlow (Automated Alert Management)

AlertFlow classifies, deduplicates, and enriches alerts before forwarding them to ThreatPulse.

**Recommended API:** Alerting API (`POST /api/alerting/api/v1/alerts/`)

```bash
# AlertFlow sends enriched, deduplicated alerts
curl -X POST http://192.168.1.30:8080/api/alerting/api/v1/alerts/ \
  -H "Authorization: Bearer eyJ..." \
  -d '{
    "title": "AlertFlow: Brute force detected",
    "severity": "high",
    "source": "alertflow",
    "channels": ["slack"]
  }'
```

AlertFlow can also use the webhook endpoint if it wants events to go through SIEM correlation first:

```bash
curl -X POST http://192.168.1.30:8080/api/siem/api/v1/webhooks \
  -H "X-Webhook-Source: alertflow" \
  -H "Authorization: Bearer eyJ..." \
  -d '{"alertflow_id": "AF-12345", "severity": "high", "message": "..."}'
```

#### LogSentry (Log Aggregation & Filtering)

LogSentry collects, parses, and filters logs from various sources, then forwards normalized events.

**Recommended API:** SIEM batch ingestion (`POST /api/siem/api/v1/logs/batch`)

```python
import requests
import os

THREATPULSE_URL = os.environ["THREATPULSE_URL"]
JWT = os.environ["THREATPULSE_JWT"]

def forward_logs(entries):
    """Send filtered/normalized logs from LogSentry to ThreatPulse."""
    payload = {
        "logs": [
            {
                "timestamp": e["@timestamp"],
                "level": e.get("level", "info"),
                "source": "logsentry",
                "source_name": e.get("log_type", "unknown"),
                "message": e.get("message", ""),
                "category": e.get("category", "system"),
                "ip_address": e.get("client_ip"),
                "user": e.get("user"),
                "raw_data": e,
            }
            for e in entries
        ]
    }
    resp = requests.post(
        f"{THREATPULSE_URL}/api/siem/api/v1/logs/batch",
        headers={"Authorization": f"Bearer {JWT}"},
        json=payload,
    )
    return resp.json()
```

LogSentry filters: send only `warning`+ level events, or events matching detection rules. This reduces noise in ThreatPulse.

#### EventFlow (Event Stream Processing)

EventFlow processes high-volume event streams and emits summaries, anomalies, and alerts.

**Recommended API:** SIEM webhook (`POST /api/siem/api/v1/webhooks`) for alerts, or batch logs for continuous streams.

EventFlow can use Redis pub/sub for real-time event forwarding by publishing to the same `siem:events` Redis channel that the ThreatPulse SIEM uses:

```python
import redis

r = redis.Redis(host="192.168.1.30", port=6379)

# EventFlow publishes inferred events directly to the SIEM event bus
r.publish("siem:events", json.dumps({
    "type": "eventflow_alert",
    "severity": "high",
    "message": "Anomalous traffic pattern detected",
    "source": "eventflow",
}))
```

This is the lowest-latency path — events appear instantly to the SOC Agent for triage.

### All-in-One docker-compose snippet

If deploying complementary apps alongside ThreatPulse on the same Docker host:

```yaml
version: "3.8"
services:
  alertflow:
    image: alertflow:latest
    environment:
      THREATPULSE_URL: http://threatpulse-frontend-1:80
      THREATPULSE_JWT: "${ALERTFLOW_JWT}"
      SOURCE_NAME: alertflow
    networks:
      - threat-pulse-net

  logsentry:
    image: logsentry:latest
    environment:
      THREATPULSE_URL: http://threatpulse-frontend-1:80
      THREATPULSE_JWT: "${LOGSENTRY_JWT}"
    networks:
      - threat-pulse-net

networks:
  threat-pulse-net:
    external: true
    name: threat-pulse_default
```

---

## Notification Channel Configuration

### Slack

Set the environment variable on the `alerting-service`:

```
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/T00/B00/xxxxxxxx
SLACK_CHANNEL=#security-alerts
```

### Discord

```
DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/xxx/xxx
```

### Telegram

```
TELEGRAM_BOT_TOKEN=123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11
TELEGRAM_CHAT_ID=-1001234567890
```

### PagerDuty

```
PAGERDUTY_INTEGRATION_KEY=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
```

### Email (SMTP)

```
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=alerts@yourdomain.com
SMTP_PASSWORD=app-password
SMTP_FROM=threatpulse@yourdomain.com
SMTP_RECIPIENTS=soc@yourdomain.com,manager@yourdomain.com
SMTP_USE_TLS=true
```

### Channel Management via API

Channels can also be managed at runtime through the alerting API:

```bash
# List configured channels
curl -H "Authorization: Bearer eyJ..." \
  http://192.168.1.30:8080/api/alerting/api/v1/channels/

# Add a new channel
curl -X POST http://192.168.1.30:8080/api/alerting/api/v1/channels/ \
  -H "Authorization: Bearer eyJ..." \
  -d '{"type": "slack", "name": "incident-room", "config": {"webhook_url": "https://hooks.slack.com/..."}}'

# Test a channel
curl -X POST http://192.168.1.30:8080/api/alerting/api/v1/channels/1/test \
  -H "Authorization: Bearer eyJ..."
```

### Severity-Based Routing

Configure which channels fire at each severity level via the alerting service's environment:

```
ROUTING_CRITICAL_CHANNELS=pagerduty,slack,email
ROUTING_HIGH_CHANNELS=slack,email
ROUTING_MEDIUM_CHANNELS=slack
ROUTING_LOW_CHANNELS=email
ROUTING_INFO_CHANNELS=
```

---

## Event Bus & Automation Pipeline

All ingested events flow through Redis pub/sub, enabling real-time automation:

```
SIEM API ──► Redis:siem:events ──► SOC Agent (auto-triage)
    │                               │
    │                               ├── Investigates (queries SIEM, threat intel)
    │                               ├── Blocks IOCs (firewall, firewall rules)
    │                               ├── Isolates hosts (via container-monitor)
    │                               └── Creates incidents
    │
    └── Redis:alert:new ──► Alerting Service (Slack, PagerDuty, etc.)
```

The SOC Agent (`soc-agent`) automatically triages every alert that passes through the SIEM. You can also trigger ad-hoc investigations:

```bash
curl -X POST http://192.168.1.30:8080/api/agent/api/v1/triage \
  -H "Authorization: Bearer eyJ..." \
  -d '{"alert_id": "ext-001", "alert_data": {"source_ip": "10.0.0.1", "severity": "high"}}'
```

Stream investigation results:

```bash
curl -N http://192.168.1.30:8080/api/agent/api/v1/sessions/<session-id>/stream \
  -H "Authorization: Bearer eyJ..."
```

---

## Endpoint Reference

All endpoints are accessible at `http://192.168.1.30:8080`.

| Endpoint | Method | Purpose | Auth |
|----------|--------|---------|------|
| `/api/siem/api/v1/logs` | POST | Ingest single log entry | JWT |
| `/api/siem/api/v1/logs/batch` | POST | Ingest up to 1000 log entries | JWT |
| `/api/siem/api/v1/webhooks` | POST | Webhook receiver for external tools | JWT + HMAC (optional) |
| `/api/alerting/api/v1/alerts/` | POST | Create alert with notification routing | JWT |
| `/api/alerting/api/v1/channels/` | GET/POST | List/create notification channels | JWT |
| `/api/incidents` | POST | Create incident | JWT |
| `/api/incidents` | GET | List incidents | JWT |
| `/api/agent/api/v1/triage` | POST | Trigger SOC agent investigation | JWT |
| `/api/auth/api/v1/service-accounts` | POST | Create service account (admin only) | Admin JWT |
| `/api/auth/api/v1/service-login` | POST | Exchange API key for JWT | API key |
| `/api/auth/api/v1/login` | POST | User login (username + password) | None |

---

## Troubleshooting

### Agent won't connect

```
ERROR: Connection refused
```

Verify the agent can reach the ThreatPulse host:

```bash
curl -s http://192.168.1.30:8080/api/auth/api/v1/login -X POST \
  -d '{"username":"admin","password":"admin"}'
```

If this fails, the host may be firewalled or the frontend may be down.

### JWT expired

```
HTTP 401 Unauthorized
```

Refresh the token using the service account API key:

```bash
curl -X POST http://192.168.1.30:8080/api/auth/api/v1/service-login \
  -d '{"api_key": "tp_sk_..."}'
```

### Webhook signature mismatch

Ensure the sender computes HMAC-SHA256 over the raw request body using the same `WEBHOOK_SECRET` configured on the SIEM service.

### SIEM batch limit exceeded

```
{"detail": "Batch size exceeds maximum of 1000"}
```

Split the payload into chunks of 1000 or fewer entries.

### Container-monitor can't see remote Docker hosts

The `container-monitor` only watches the Docker socket on the ThreatPulse host. For remote hosts, deploy the `threatpulse-agent` or use the SIEM API directly.

---

## Quick-Start Checklist

- [ ] Deploy ThreatPulse (`docker compose up -d`)
- [ ] Create service accounts for each external system
- [ ] Configure notification channels (Slack, PagerDuty, etc.)
- [ ] Install `threatpulse-agent` on remote Linux hosts
- [ ] Point complementary apps (AlertFlow, LogSentry, EventFlow) at the SIEM API
- [ ] Configure webhooks from existing security tools (CrowdStrike, Wazuh, etc.)
- [ ] Verify events appear in the SIEM and alerts fire through notification channels
