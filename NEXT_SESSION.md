# ThreatPulse - Next Session

## In Progress

### tp-alerting (COMPLETED)
- Multi-channel notification service (Email, Slack, Discord, Telegram, PagerDuty)
- Backend: `backend/alerting-service/`
- Frontend: `frontend/src/pages/Alerts.tsx`
- Status: Ready to build/test

## Tomorrow's Priority

### Build threatpulse-agent

A lightweight connector script to integrate external systems with ThreatPulse.

**Purpose**: Enable any Linux/Windows system to send logs and telemetry to ThreatPulse for centralized monitoring.

**Design**:
```bash
# Installation
pip install threatpulse-agent
threatpulse-agent --api-url https://your-server/api/siem --token xxx --source hostname

# Features
- System log collection (auth.log, syslog, Windows Event Logs)
- Forward to SIEM via REST API
- Daemon mode with automatic retry
- TLS encryption
- Rate limiting
```

**Architecture**:
```
[External Server]           [ThreatPulse]
    │                            │
    ├─► threatpulse-agent ──────►│ /api/siem/api/v1/logs
    │   - Auth logs              │
    │   - System logs            │
    │   - Application logs       │
    │   - Security events        │
```

**File Location**: `agents/threatpulse-agent/`

**Deliverables**:
1. Base agent class with log collection
2. Linux collector (auth.log, syslog, cron)
3. Windows collector (Event Viewer)
4. HTTP client for API forwarding
5. Docker container option
6. Installation script
7. Documentation

**API Integration**:
- Endpoint: `POST /api/siem/api/v1/logs`
- Auth: Bearer token (existing auth-service)
- Format: Same as internal SIEM events

---

## Project Index

See: `/home/w01f/projects/PROJECT_INDEX.json`

## Related Projects

- `incident-response` - Evidence collection scripts
- `soc-automation` - Has IOC extraction, alert triage
- `complete_SIEM` - Has detection patterns to merge

---

*Last Updated: April 16, 2026*
