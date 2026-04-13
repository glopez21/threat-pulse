# Incident Response Platform

A production-ready incident response and automation platform for SOC teams with playbook automation, case management, and forensic evidence collection.

## Features

- Incident case management
- Playbook automation
- Evidence collection and chain of custody
- Timeline and activity tracking
- Automated response actions
- Role-based access control
- Integration with SIEM/EDR (simulated)
- Post-incident reporting

## Tech Stack

- **Framework**: FastAPI
- **Database**: PostgreSQL
- **Task Queue**: Celery + Redis
- **Containerization**: Docker & Docker Compose

## Quick Start

```bash
cd incident-response
docker-compose up --build
```

- API: `http://localhost:8000`
- API Docs: `http://localhost:8000/docs`

## API Endpoints

### Incidents
- `POST /api/v1/incidents` - Create incident
- `GET /api/v1/incidents` - List incidents
- `GET /api/v1/incidents/{id}` - Get incident details
- `PATCH /api/v1/incidents/{id}/status` - Update status
- `POST /api/v1/incidents/{id}/assign` - Assign to analyst

### Playbooks
- `GET /api/v1/playbooks` - List playbooks
- `POST /api/v1/playbooks` - Create playbook
- `POST /api/v1/incidents/{id}/playbooks/{playbook_id}/execute` - Execute playbook

### Evidence
- `POST /api/v1/incidents/{id}/evidence` - Add evidence
- `GET /api/v1/incidents/{id}/evidence` - List evidence

### Timeline
- `GET /api/v1/incidents/{id}/timeline` - Get incident timeline
- `POST /api/v1/incidents/{id}/timeline` - Add timeline entry

## Environment Variables

```env
DATABASE_URL=postgresql://postgres:postgres@db:5432/incidentdb
REDIS_URL=redis://redis:6379
CELERY_BROKER_URL=redis://redis:6379
```