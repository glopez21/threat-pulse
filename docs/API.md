# ThreatPulse API Reference

> API documentation for all ThreatPulse microservices.

---

## Authentication

All protected endpoints require JWT authentication:

```http
Authorization: Bearer <token>
```

### Service Accounts

Service accounts provide machine-to-machine authentication for integration tools:

```http
POST /api/auth/api/v1/service/login
Content-Type: application/json

{
  "service_account_id": "svc-arclight",
  "api_key": "tp_sk_xxxxxxxxxxxxx"
}
```

Response:
```json
{
  "access_token": "eyJ...",
  "token_type": "bearer",
  "expires_in": 3600
}
```

Service accounts can be created via admin or managed through the service accounts endpoint.

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/auth/api/v1/service/login` | Service account login (NEW) |
| GET | `/api/auth/api/v1/service-accounts` | List service accounts |
| POST | `/api/auth/api/v1/service-accounts` | Create service account |
| DELETE | `/api/auth/api/v1/service-accounts/{id}` | Delete service account |

### Auth Service

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/auth/api/v1/login` | User login |
| POST | `/api/auth/api/v1/register` | User registration (admin only) |
| GET | `/api/auth/api/v1/me` | Current user info |
| POST | `/api/auth/api/v1/change-password` | Change password |
| GET | `/api/auth/api/v1/users` | List users (admin only) |
| PATCH | `/api/auth/api/v1/users/{id}` | Update user (admin only) |
| DELETE | `/api/auth/api/v1/users/{id}` | Delete user (admin only) |

### SIEM

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/siem/api/v1/logs` | Search logs |
| POST | `/api/siem/api/v1/logs` | Ingest log |
| GET | `/api/siem/api/v1/logs/batch` | Batch log ingestion (NEW) |
| GET | `/api/siem/api/v1/alerts` | List alerts |
| POST | `/api/siem/api/v1/alerts` | Create alert |
| GET | `/api/siem/api/v1/rules` | Detection rules |
| POST | `/api/siem/api/v1/rules` | Create rule |

### SIEM Webhooks (NEW)

Webhook receiver for inbound integration from external security tools:

```http
POST /api/siem/api/v1/webhooks
X-Webhook-Source: arclight
X-Webhook-Event: alert
X-Webhook-Signature: <HMAC-SHA256 signature>
Content-Type: application/json

{
  "timestamp": "2026-04-22T10:30:00Z",
  "level": "critical",
  "source": "arclight",
  "message": "Suspicious login detected",
  "source_ip": "192.168.1.100",
  "user": "admin"
}
```

Response:
```json
{
  "status": "accepted",
  "log_id": 12345,
  "source": "arclight",
  "event": "alert"
}
```

HMAC signature is optional if `WEBHOOK_SECRET` is not configured.

### Incident Response

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/incident/api/v1/incidents` | List incidents |
| POST | `/api/incident/api/v1/incidents` | Create incident |
| GET | `/api/incident/api/v1/incidents/{id}` | Get incident |
| PATCH | `/api/incident/api/v1/incidents/{id}` | Update incident |
| GET | `/api/incident/api/v1/playbooks` | List playbooks |
| POST | `/api/incident/api/v1/playbooks/{id}/execute` | Execute playbook |

### Network Monitor

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/network/api/v1/flows` | Network flows |
| GET | `/api/network/api/v1/stats` | Traffic stats |
| GET | `/api/network/api/v1/alerts` | IDS alerts |
| POST | `/api/network/api/v1/scanner/scan` | Port scan |
| POST | `/api/network/api/v1/vuln/scan` | Vulnerability scan |
| POST | `/api/network/api/v1/detect/analyze` | Threat analysis |
| POST | `/api/network/api/v1/wifi/scan` | WiFi scan |

### Threat Intelligence

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/threatintel/api/v1/entries` | List IOCs |
| GET | `/api/threatintel/api/v1/lookup/{ioc}` | Lookup IOC |
| GET | `/api/threatintel/api/v1/enrich/{ioc}` | Enrich IOC (multi-source) |
| GET | `/api/threatintel/api/v1/stats` | Statistics |
| GET | `/api/threatintel/api/v1/feeds/status` | Feed status |
| POST | `/api/threatintel/api/v1/webhooks` | Register webhook |

### Correlation Service

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/correlation/api/v1/alerts` | List correlation alerts |
| GET | `/api/correlation/api/v1/alerts/{id}` | Get alert details |
| GET | `/api/correlation/api/v1/rules` | Correlation rules |
| POST | `/api/correlation/api/v1/rules` | Create rule |
| GET | `/api/correlation/api/v1/stats` | Statistics |

### Enrichment Service

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/enrichment/api/v1/enrich/ip` | Enrich IP address |
| POST | `/api/enrichment/api/v1/enrich/domain` | Enrich domain |
| GET | `/api/enrichment/api/v1/geo/{ip}` | GeoIP lookup |

### GraphQL

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/graphql` | GraphQL endpoint |

---

## Coming Soon

Full OpenAPI documentation for all services is planned. See [ROADMAP.md](ROADMAP.md).

---

## Rate Limiting

Rate limits are enforced per IP:

- **Default**: 100 requests/minute
- **Burst**: 20 requests/second

---

*Last Updated: April 16, 2026*
