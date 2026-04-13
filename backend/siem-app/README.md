# SIEM & Log Management System

A production-ready Security Information and Event Management (SIEM) system for collecting, analyzing, and alerting on security events.

## Features

- Log ingestion from multiple sources (syslog, file, API)
- Real-time log parsing and normalization
- Threat detection with rules engine
- Alerting and notifications
- Log search and filtering
- Dashboard with security metrics
- Docker containerization

## Tech Stack

- **Framework**: FastAPI
- **Database**: PostgreSQL + TimescaleDB (for time-series)
- **Cache**: Redis
- **Log Processing**: Python logging handlers
- **Containerization**: Docker & Docker Compose

## Quick Start

```bash
cd siem-app
docker-compose up --build
```

- API: `http://localhost:8000`
- API Docs: `http://localhost:8000/docs`

## API Endpoints

### Logs
- `POST /api/v1/logs` - Ingest a log entry
- `GET /api/v1/logs` - Search/filter logs
- `GET /api/v1/logs/{log_id}` - Get specific log
- `GET /api/v1/logs/stats` - Get log statistics

### Alerts
- `GET /api/v1/alerts` - List alerts
- `GET /api/v1/alerts/{alert_id}` - Get alert details
- `PATCH /api/v1/alerts/{alert_id}/acknowledge` - Acknowledge alert
- `GET /api/v1/alerts/stats` - Alert statistics

### Rules
- `GET /api/v1/rules` - List detection rules
- `POST /api/v1/rules` - Create a rule
- `POST /api/v1/rules/{rule_id}/test` - Test a rule

### Dashboard
- `GET /api/v1/dashboard/summary` - Security summary
- `GET /api/v1/dashboard/timeline` - Event timeline

## Log Sources

Support for: syslog, JSON logs, Apache/nginx logs, application logs

## Environment Variables

```env
DATABASE_URL=postgresql://postgres:postgres@db:5432/siemdb
REDIS_URL=redis://redis:6379
ALERT_WEBHOOK_URL=
```