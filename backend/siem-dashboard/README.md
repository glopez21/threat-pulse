# SIEM Dashboard

A lightweight Security Information and Event Management (SIEM) system built with Python/Flask. Perfect for learning SIEM fundamentals and portfolio demonstration.

## Features

### Core Features
- **Log Ingestion**: Accept logs via REST API or batch upload
- **Threat Detection**: 20+ pattern matching for known attack signatures
- **Alert Generation**: Automatic alerts with severity levels
- **Dashboard**: Real-time visual overview with Chart.js
- **Search & Filter**: Query logs by source, level, timestamp
- **User Authentication**: Role-based access control

### Alerting
- **Email Alerts**: SMTP integration with HTML formatting
- **Slack Alerts**: Webhook integration with rich messages
- **Real-time**: WebSocket push to dashboard

### Docker Integration
- **Log Collector**: Collect logs from running Docker containers
- **Live Streaming**: Real-time container log monitoring

## Architecture

The codebase is modular for maintainability:

```
siem-dashboard/
├── main.py              # Entry point
├── config.py            # Configuration, threat patterns, users
├── database.py          # SQLite database operations
├── auth.py              # Authentication & authorization
├── threats.py           # Threat detection logic
├── alerts.py            # Alert creation & notifications
├── routes.py            # Flask API route handlers
├── docker_collector.py # Docker container log collector
└── templates/
    └── index.html       # Dashboard UI
```

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Run the application
python main.py
```

The dashboard will be available at `http://localhost:5000`

## Demo Credentials

| Username | Password | Role |
|----------|----------|------|
| admin | admin123 | Full access |
| analyst | analyst123 | View & acknowledge |
| readonly | readonly123 | View only |

## API Endpoints

### Authentication
| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/login` | User login |
| POST | `/api/logout` | User logout |
| GET | `/api/check-auth` | Check auth status |

### Logs
| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/logs` | Ingest single log |
| GET | `/api/logs` | Query logs |
| POST | `/api/logs/batch` | Batch ingest |
| GET | `/api/logs/<id>` | Get specific log |

### Alerts
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/alerts` | Get alerts |
| GET | `/api/alerts/<id>` | Get alert details |
| POST | `/api/alerts/<id>/acknowledge` | Acknowledge alert |

### Stats & Config
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/stats` | Dashboard statistics |
| GET | `/api/threats` | List threat patterns |
| GET/POST | `/api/config/email` | Email config |
| GET/POST | `/api/config/slack` | Slack config |

## Example Usage

### Ingest a log:
```bash
curl -X POST http://localhost:5000/api/logs \
  -H "Content-Type: application/json" \
  -d '{"source": "nginx", "level": "warning", "message": "Failed login attempt from 192.168.1.100", "source_ip": "192.168.1.100"}'
```

### Query logs:
```bash
curl "http://localhost:5000/api/logs?level=error&limit=10"
```

### Get stats:
```bash
curl http://localhost:5000/api/stats
```

## Threat Signatures

The system detects 20+ attack patterns including:

### Injection Attacks
- SQL Injection
- XSS (Cross-Site Scripting)
- Command Injection
- LDAP Injection
- XML Injection (XXE)
- NoSQL Injection

### Authentication Attacks
- Brute Force Attempts
- Failed Authentication
- Privilege Escalation
- Session Hijacking

### Network Attacks
- Port Scanning
- DDoS Indicators
- Suspicious Connections

### File System Threats
- Path Traversal
- Suspicious File Access
- File Upload Attempts
- Malware Indicators

### Data Security
- Data Exfiltration
- Sensitive Data Exposure
- CSRF Attempts
- SSRF Attempts

## Docker Collector

Run the Docker log collector to monitor containers:

```bash
python docker_collector.py
```

Configure which containers to monitor by editing `docker_collector.py`:

```python
# Only collect from these containers
INCLUDE_CONTAINERS = ['nginx', 'mysql']

# Skip these containers
EXCLUDE_CONTAINERS = ['siem-dashboard']
```

## Configuration

### Email Alerts
Configure in `config.py` or via API:

```python
EMAIL_CONFIG = {
    'enabled': True,
    'smtp_server': 'smtp.gmail.com',
    'smtp_port': 587,
    'smtp_user': 'your-email@gmail.com',
    'smtp_password': 'app-password',
    'recipients': ['security@example.com']
}
```

### Slack Alerts
```python
SLACK_CONFIG = {
    'enabled': True,
    'webhook_url': 'https://hooks.slack.com/...',
    'channel': '#security-alerts'
}
```

## Learning Topics

This project demonstrates:

- **Flask REST API** design and development
- **SQLite** database operations
- **User authentication** and session management
- **WebSocket** for real-time updates
- **Regex pattern matching** for threat detection
- **Threading** for background tasks
- **Email/SMTP** integration
- **REST API** for webhooks
- **Docker** container monitoring
- **Modular code architecture**

## Requirements

- Python 3.8+
- Flask
- Flask-SocketIO
- python-socketio
- eventlet
- requests
- docker (for collector)

See `requirements.txt` for full list.
