# Vulnerability Scanner

A production-ready vulnerability assessment and scanning system with automated detection, reporting, and remediation tracking.

## Features

- Network vulnerability scanning
- Port scanning and service detection
- CVE lookup and matching
- Vulnerability severity scoring (CVSS)
- Scan scheduling and automation
- Report generation (JSON/HTML)
- Remediation tracking
- Asset management

## Tech Stack

- **Framework**: FastAPI
- **Scanner**: Custom Nmap wrapper, socket scanning
- **Database**: PostgreSQL
- **Containerization**: Docker & Docker Compose

## Quick Start

```bash
cd vuln-scanner
docker-compose up --build
```

- API: `http://localhost:8000`
- API Docs: `http://localhost:8000/docs`

## API Endpoints

### Scans
- `POST /api/v1/scans` - Start a new scan
- `GET /api/v1/scans` - List scans
- `GET /api/v1/scans/{scan_id}` - Get scan results
- `POST /api/v1/scans/{scan_id}/stop` - Stop scan

### Targets
- `POST /api/v1/targets` - Add target
- `GET /api/v1/targets` - List targets
- `POST /api/v1/targets/{target_id}/scan` - Scan specific target

### Vulnerabilities
- `GET /api/v1/vulnerabilities` - List vulnerabilities
- `GET /api/v1/vulnerabilities/{vuln_id}` - Get vulnerability details

### Reports
- `GET /api/v1/reports/{scan_id}` - Get scan report

## Environment Variables

```env
DATABASE_URL=postgresql://postgres:postgres@db:5432/vulndb
SCAN_TIMEOUT=300
MAX_CONCURRENT_SCANS=5
```