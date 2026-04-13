# Network Security Monitor

A production-ready network security monitoring system with packet capture analysis, flow monitoring, and intrusion detection.

## Features

- Packet capture and analysis (PCAP)
- NetFlow/sFlow collection
- Traffic statistics and metrics
- Intrusion detection (signature-based)
- Port scan detection
- Anomaly detection
- Real-time alerts
- Dashboard with network metrics

## Tech Stack

- **Framework**: FastAPI
- **Packet Processing**: scapy (simulated), pandas
- **Database**: PostgreSQL
- **Containerization**: Docker & Docker Compose

## Quick Start

```bash
cd network-monitor
docker-compose up --build
```

- API: `http://localhost:8000`
- API Docs: `http://localhost:8000/docs`

## API Endpoints

### Traffic
- `POST /api/v1/traffic/ingest` - Ingest network data
- `GET /api/v1/traffic/flows` - View network flows
- `GET /api/v1/traffic/stats` - Traffic statistics

### Packets
- `POST /api/v1/packets/analyze` - Analyze PCAP file
- `GET /api/v1/packets/{session_id}` - Get packet session

### Detection
- `GET /api/v1/detection/alerts` - View intrusion alerts
- `GET /api/v1/detection/signatures` - List detection signatures

### Dashboard
- `GET /api/v1/dashboard/summary` - Network security summary

## Environment Variables

```env
DATABASE_URL=postgresql://postgres:postgres@db:5432/networkdb
PCAP_STORAGE_PATH=/app/pcaps
ALERT_THRESHOLD_RATE=100
```