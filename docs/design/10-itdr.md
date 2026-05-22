# 10 — Identity Threat Detection (ITDR)

- **Impact:** ★★★
- **Effort:** 3/5
- **Risk:** 🟡 Medium (API rate limits, false positives on impossible travel, token lifecycle management)
- **New microservice:** `backend/itdr-service/`
- **Depends on:** identity-provider connectors (Azure AD / Okta), Redis (event streams), PostgreSQL

---

## 1. Overview

The **Identity Threat Detection (ITDR)** engine monitors identity provider telemetry in real time, detecting identity-based attacks: session hijacking, token theft, MFA fatigue, consent phishing, service principal abuse, and impossible travel. It computes real-time auth risk scores for every authentication request and surfaces actionable alerts.

### 1.1 Detection Capabilities

| # | Capability | Detection Method | Severity |
|---|------------|-----------------|----------|
| 1 | **Session Hijacking** | Token replay detection, geo-location mismatch, user-agent change in same session | High |
| 2 | **Token Theft** | Token issued from unrecognised device, token reuse from different IP, refresh token anomaly | Critical |
| 3 | **MFA Fatigue** | >10 MFA deny + 1 accept in short window, consecutive MFA push denials | Medium |
| 4 | **Consent Phishing** | OAuth consent grant to unknown app, high-risk API permission scope | High |
| 5 | **Service Principal Abuse** | SP credential usage from anomalous location, SP granting privileges to itself | Critical |
| 6 | **Impossible Travel** | Login from geographically impossible locations within time window | Medium |

### 1.2 Scope

| Scope | Description |
|---|---|
| **In scope** | IdP log ingestion, event normalization, 6 detection models, auth risk scoring, alert generation, block/disable actions with approval, API layer, frontend |
| **Out of scope** | User provisioning/deprovisioning, MFA management, password reset, IdP configuration changes |

### 1.3 Dependencies

| Dependency | Purpose |
|---|---|
| **Azure AD Graph API / Okta API** | Sign-in logs, audit logs, user/device inventory |
| **Redis** | Event stream buffer, session cache, rate limit counters |
| **PostgreSQL** | Alert records, auth risk scores, user profiles |
| **GeoIP DB** | IP-to-location lookups (MaxMind or similar) |
| **threat-intel service** | Known malicious IPs, TOR exit nodes, anonymizers |

---

## 2. Architecture

```
┌──────────────────────────────────────────────────────────────────────────────────────┐
│                              IDENTITY PROVIDER LAYER                                    │
│                                                                                        │
│  ┌──────────────────────┐  ┌──────────────────────┐                                   │
│  │  Azure AD            │  │  Okta                 │                                   │
│  │                      │  │                       │                                   │
│  │  ┌──────────────┐    │  │  ┌──────────────┐     │                                   │
│  │  │ Sign-in logs │    │  │  │ System Log   │     │                                   │
│  │  │ (REST API)   │    │  │  │ (REST API)   │     │                                   │
│  │  └──────┬───────┘    │  │  └──────┬───────┘     │                                   │
│  │  ┌──────────────┐    │  │  ┌──────────────┐     │                                   │
│  │  │ Audit logs   │    │  │  │ Events API   │     │                                   │
│  │  └──────┬───────┘    │  │  └──────┬───────┘     │                                   │
│  └─────────┼────────────┘  └─────────┼─────────────┘                                   │
└────────────┼─────────────────────────┼─────────────────────────────────────────────────┘
             │                         │
             ▼                         ▼
┌──────────────────────────────────────────────────────────────────────────────────────┐
│                              INGESTION LAYER                                            │
│                                                                                        │
│  ┌──────────────────────────────────────────────────────────────────────────────┐     │
│  │  Event Poller (goroutines, 60s interval)                                        │     │
│  │                                                                                │     │
│  │  Polls Azure AD Sign-in logs since last poll timestamp                         │     │
│  │  Polls Okta System Log since last cursor                                       │     │
│  │  Transforms to normalized ItdrEvent format                                     │     │
│  │  Writes to Redis stream itdr:events:raw                                         │     │
│  └──────────────────────────────────┬─────────────────────────────────────────────┘     │
│                                     │                                                   │
│                                     ▼                                                   │
│  ┌──────────────────────────────────────────────────────────────────────────────┐     │
│  │  Event Normalizer                                                              │     │
│  │                                                                                │     │
│  │  Normalized ItdrEvent:                                                         │     │
│  │  {                                                                            │     │
│  │    "event_id": "aad-001",                                                     │     │
│  │    "provider": "azure_ad",                                                    │     │
│  │    "event_type": "sign_in",        // sign_in, token_issuance, mfa_challenge,  │     │
│  │                                     //   consent_grant, app_role_change        │     │
│  │    "timestamp": "...",                                                        │     │
│  │    "user": {"id": "u_abc", "upn": "jdoe@corp.com"},                          │     │
│  │    "device": {"id": "d_xyz", "os": "Windows", "is_compliant": true},          │     │
│  │    "location": {"ip": "203.0.113.5", "city": "Moscow", "country": "RU"},      │     │
│  │    "auth_method": "mfa_push",                                                 │     │
│  │    "app": {"id": "app_001", "name": "Salesforce"},                            │     │
│  │    "risk_level": "medium",          // from IdP risk assessment                │     │
│  │    "session_id": "sess_abc123"                                                │     │
│  │  }                                                                            │     │
│  └──────────────────────────────────┬─────────────────────────────────────────────┘     │
└─────────────────────────────────────┼───────────────────────────────────────────────────┘
                                      │
                                      ▼
┌──────────────────────────────────────────────────────────────────────────────────────┐
│                              DETECTION LAYER                                            │
│                                                                                        │
│  Detection models run in parallel goroutines, each consuming normalized events:        │
│                                                                                        │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐              │
│  │ Session      │  │ Token Theft  │  │ MFA Fatigue  │  │ Consent      │              │
│  │ Hijacking    │  │ Detector     │  │ Detector     │  │ Phishing     │              │
│  │              │  │              │  │              │  │ Detector     │              │
│  │ checks geo/  │  │ checks token│  │ tracks MFA   │  │ checks      │              │
│  │ UA change    │  │ replay,     │  │ deny count   │  │ OAuth grant  │              │
│  │ per session  │  │ refresh tok │  │ per user/min │  │ to unknown   │              │
│  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘              │
│         │                │                │                │                        │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐                               │
│  │ Service      │  │ Impossible   │  │ Cross-Detector│                               │
│  │ Principal    │  │ Travel       │  │ Correlator    │                               │
│  │ Abuse        │  │ Detector     │  │               │                               │
│  │              │  │              │  │ fuses signals  │                               │
│  │ checks SP    │  │ haversine    │  │ from multiple  │                               │
│  │ cred geos,   │  │ velocity     │  │ detectors     │                               │
│  │ role grants  │  │ > 800 km/h   │  │               │                               │
│  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘                               │
│         │                │                │                                         │
│         ▼                ▼                ▼                                         │
│  ┌──────────────────────────────────────────────────────────────────────────────┐   │
│  │  Alert Generator                                                               │   │
│  │                                                                                │   │
│  │  For each detection match:                                                     │   │
│  │    - Compute auth_risk_score (see formula)                                     │   │
│  │    - Gather evidence from event history                                        │   │
│  │    - Write to itdr_alerts (PG)                                                 │   │
│  │    - Publish to Redis itdr:alerts                                               │   │
│  │    - If risk > threshold: trigger block action                                 │   │
│  └──────────────────────────────────────────────────────────────────────────────┘   │
└──────────────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌──────────────────────────────────────────────────────────────────────────────────────┐
│                              AUTH RISK SCORING                                          │
│                                                                                        │
│  For every sign-in event, compute real-time risk score [0, 1]:                         │
│                                                                                        │
│  risk_score = 0                                                                        │
│    + session_hijack_signal     (0.0 or 0.4)                                             │
│    + token_theft_signal        (0.0 or 0.5)                                             │
│    + mfa_fatigue_signal        (0.0 or 0.3)                                             │
│    + consent_phish_signal      (0.0 or 0.35)                                            │
│    + sp_abuse_signal           (0.0 or 0.45)                                            │
│    + impossible_travel_signal  (0.0 or 0.25)                                            │
│    + threat_intel_signal       (0.0 or 0.2)  // IP in known bad feed                    │
│    + device_anomaly_signal     (0.0 or 0.15) // unknown device, non-compliant           │
│    + location_anomaly_signal   (0.0 or 0.15) // never-before-seen country               │
│    - user_reputation_offset    (0.0 to -0.2)  // long-term good behavior bonus          │
│                                                                                        │
│  risk_score = clamp(risk_score, 0.0, 1.0)                                              │
│  risk_level = {>= 0.7: high, >= 0.4: medium, else: low}                                │
│                                                                                        │
│  If risk_level == "high": publish to itdr:high_risk_events for immediate action         │
└────────────────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
                    ┌─────────────────────────────────────┐
                    │  GET /api/itdr/alerts                │
                    │  GET /api/itdr/alerts/{id}           │
                    │  GET /api/itdr/users/{id}/risk       │
                    │  POST /api/itdr/users/{id}/block     │
                    │  GET /api/itdr/summary               │
                    │  GET /api/itdr/sessions/{id}         │
                    └─────────────────────────────────────┘
```

## 3. Detection Logic

### 3.1 Session Hijacking

- **Input:** Sign-in events with `session_id`
- **Detection:**
  - Track (session_id → {user, device, geo, user_agent}) mapping in Redis with 24h TTL
  - On new event with same `session_id`:
    - If `geo` changes by > 500 km AND user_agent changes → hijacking
    - If device_id changes AND `geo` changes → hijacking
    - If `ip` is an anonymizer/TOR node → increase suspicion
- **Scoring:** `session_hijack_signal = 0.4 if hijacking detected else 0.0`

### 3.2 Token Theft

- **Input:** Token issuance events, sign-in events with token artifacts
- **Detection:**
  - Maintain token → {issued_ip, issued_device, issued_geo} mapping in Redis (TTL = token lifetime)
  - On token usage:
    - If source IP != issued_ip AND geo distance > 100 km → token theft
    - If device fingerprint hash != issued_device → token theft
    - Same token used from > 3 distinct IPs in 5 minutes → token replay
- **Scoring:** `token_theft_signal = 0.5 if token theft detected else 0.0`

### 3.3 MFA Fatigue

- **Input:** MFA challenge events (deny/approve)
- **Detection:**
  - Track per-user MFA deny counts in sliding 10-minute window (Redis sorted set)
  - If `deny_count >= 10` AND 1 approve in window → MFA fatigue attack
  - If `deny_rate > 0.8` (denies / total MFA) over 5 min → fatigue likely
- **Scoring:** `mfa_fatigue_signal = 0.3 if fatigue detected else 0.0`

### 3.4 Consent Phishing

- **Input:** OAuth consent grant events
- **Detection:**
  - Maintain approved application allowlist in PostgreSQL
  - For new consent grant to unknown app:
    - Check app reputation (if available via threat intel)
    - Check requested permission scope (e.g., `Mail.Read`, `Files.ReadWrite.All`, `User.ReadBasic.All`)
    - If scope includes high-risk permissions AND app is unknown → consent phishing
  - Rate limit: > 3 consent grants per user in 1 hour → suspicious
- **Scoring:** `consent_phish_signal = 0.35 if phishing detected else 0.0`

### 3.5 Service Principal Abuse

- **Input:** App role assignment changes, SP credential usage logs
- **Detection:**
  - Track SP credential usage geo baselines (7-day window)
  - If SP credential used from a country never seen in baseline → abuse
  - If SP grants itself a new role (self-elevation) → immediate alert
  - If SP credential is used from an IP with known bad reputation → abuse
  - If SP key is rotated and old key continues to be used → key theft
- **Scoring:** `sp_abuse_signal = 0.45 if abuse detected else 0.0`

### 3.6 Impossible Travel

- **Input:** Consecutive sign-in events for same user
- **Detection:**
  - For consecutive sign-ins within `delta_t` hours:
    - `distance = haversine(geo1, geo2)` in km
    - `velocity = distance / delta_t` in km/h
    - If `velocity > 800 km/h` → impossible travel
  - Consider VPN/proxy detection: if source IP is known VPN, use org HQ geo instead
- **Scoring:** `impossible_travel_signal = 0.25 if travel detected else 0.0`

---

## 4. API Contracts

### 4.1 GET /api/itdr/alerts

Returns identity threat alerts.

**Query Parameters:**

| Param | Type | Default | Description |
|---|---|---|---|
| `limit` | integer | 50 | Results per page |
| `offset` | integer | 0 | Pagination |
| `detector` | string | — | `session_hijack`, `token_theft`, `mfa_fatigue`, `consent_phish`, `sp_abuse`, `impossible_travel` |
| `severity` | string | — | `critical`, `high`, `medium`, `low` |
| `status` | string | `open` | `open`, `resolved`, `suppressed` |
| `user_id` | string | — | Filter by user |

**Response (200):**

```json
{
  "total": 87,
  "limit": 50,
  "offset": 0,
  "results": [
    {
      "alert_id": "itdr-tok-001",
      "detector": "token_theft",
      "severity": "critical",
      "auth_risk_score": 0.92,
      "user": {
        "id": "u_abc123",
        "upn": "jdoe@corp.com",
        "display_name": "John Doe"
      },
      "events": [
        {
          "event_id": "aad-signin-001",
          "timestamp": "2026-05-22T08:00:00Z",
          "type": "token_issuance",
          "location": {"ip": "10.0.1.10", "city": "New York", "country": "US"},
          "device_id": "d_corp_laptop"
        },
        {
          "event_id": "aad-signin-002",
          "timestamp": "2026-05-22T08:05:00Z",
          "type": "sign_in",
          "location": {"ip": "45.33.32.156", "city": "Moscow", "country": "RU"},
          "device_id": "d_unknown"
        }
      ],
      "details": {
        "matched_rules": ["token_replay", "geo_mismatch"],
        "token_id": "tok_xyz789",
        "issued_ip": "10.0.1.10",
        "used_ip": "45.33.32.156",
        "distance_km": 7512
      },
      "recommended_action": "Revoke refresh tokens for user, force re-authentication",
      "auto_blockable": true,
      "status": "open",
      "created_at": "2026-05-22T08:05:01Z"
    }
  ]
}
```

### 4.2 GET /api/itdr/users/{id}/risk

Returns current auth risk profile for a user.

**Response (200):**

```json
{
  "user_id": "u_abc123",
  "upn": "jdoe@corp.com",
  "current_risk_score": 0.92,
  "current_risk_level": "high",
  "risk_history": [
    {"timestamp": "2026-05-22T08:00:00Z", "score": 0.12, "event": "baseline"},
    {"timestamp": "2026-05-22T08:05:00Z", "score": 0.92, "event": "token_theft_detected"}
  ],
  "signal_breakdown": {
    "session_hijack": 0.0,
    "token_theft": 0.5,
    "mfa_fatigue": 0.0,
    "consent_phish": 0.0,
    "sp_abuse": 0.0,
    "impossible_travel": 0.25,
    "threat_intel": 0.12,
    "device_anomaly": 0.1,
    "location_anomaly": 0.0,
    "reputation_offset": -0.05
  },
  "recent_alerts": 3,
  "last_seen": "2026-05-22T08:05:00Z"
}
```

### 4.3 POST /api/itdr/users/{id}/block

Blocks a user's access (requires elevated role or dual approval for auto-block).

**Request:**

```json
{
  "reason": "Confirmed token theft — revoking all sessions",
  "duration": "24h",
  "force": false
}
```

**Response (200):**

```json
{
  "user_id": "u_abc123",
  "action": "block",
  "status": "executed",
  "details": {
    "azure_ad_conditional_access_policy_triggered": true,
    "okta_session_revoked": true,
    "token_invalidated": true,
    "block_expires": "2026-05-23T08:05:00Z"
  },
  "executed_at": "2026-05-22T08:10:00Z"
}
```

### 4.4 GET /api/itdr/summary

**Response (200):**

```json
{
  "total_alerts": 87,
  "by_detector": {
    "session_hijack": 12,
    "token_theft": 8,
    "mfa_fatigue": 34,
    "consent_phish": 5,
    "sp_abuse": 3,
    "impossible_travel": 25
  },
  "by_severity": {"critical": 8, "high": 23, "medium": 41, "low": 15},
  "by_status": {"open": 72, "resolved": 12, "suppressed": 3},
  "users_at_risk": 18,
  "mean_auth_risk": 0.34,
  "auto_blocks_today": 3,
  "events_ingested_24h": 125000
}
```

---

## 5. Database Schema

### 5.1 itdr_alerts

```sql
CREATE TABLE itdr_alerts (
    id                BIGSERIAL       PRIMARY KEY,
    alert_id          VARCHAR(128)    UNIQUE NOT NULL,
    tenant_id         VARCHAR(64)     NOT NULL,

    -- Detection
    detector          VARCHAR(32)     NOT NULL,
    severity          VARCHAR(16)     NOT NULL,
    auth_risk_score   REAL            NOT NULL,

    -- User
    user_id           VARCHAR(128)    NOT NULL,
    user_upn          VARCHAR(256)    NOT NULL,
    user_display_name VARCHAR(256),

    -- Events
    events            JSONB           NOT NULL,
    details           JSONB           NOT NULL,

    -- Actions
    recommended_action TEXT,
    auto_blockable    BOOLEAN         NOT NULL DEFAULT false,
    auto_blocked      BOOLEAN         NOT NULL DEFAULT false,

    -- Status
    status            VARCHAR(16)     NOT NULL DEFAULT 'open',
        -- ENUM: 'open', 'resolved', 'suppressed'

    -- Timing
    first_seen        TIMESTAMPTZ     NOT NULL DEFAULT NOW(),
    created_at        TIMESTAMPTZ     NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ     NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_itdr_alerts_tenant ON itdr_alerts (tenant_id, created_at DESC);
CREATE INDEX idx_itdr_alerts_user ON itdr_alerts (user_id, created_at DESC);
CREATE INDEX idx_itdr_alerts_detector ON itdr_alerts (detector, severity DESC);
CREATE INDEX idx_itdr_alerts_status ON itdr_alerts (status, auth_risk_score DESC);
```

### 5.2 itdr_user_risk

```sql
CREATE TABLE itdr_user_risk (
    id                BIGSERIAL       PRIMARY KEY,
    tenant_id         VARCHAR(64)     NOT NULL,
    user_id           VARCHAR(128)    NOT NULL,
    user_upn          VARCHAR(256)    NOT NULL,

    -- Risk
    current_risk      REAL            NOT NULL DEFAULT 0.0,
    current_level     VARCHAR(16)     NOT NULL DEFAULT 'low',
    peak_risk_24h     REAL            NOT NULL DEFAULT 0.0,

    -- Signals
    signals           JSONB           NOT NULL DEFAULT '{}',
    signal_history    JSONB           NOT NULL DEFAULT '[]',

    -- Counters
    total_alerts      INTEGER         NOT NULL DEFAULT 0,
    open_alerts       INTEGER         NOT NULL DEFAULT 0,
    auto_blocks       INTEGER         NOT NULL DEFAULT 0,

    -- Timing
    last_event_at     TIMESTAMPTZ,
    created_at        TIMESTAMPTZ     NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ     NOT NULL DEFAULT NOW(),

    UNIQUE (tenant_id, user_id)
);

CREATE INDEX idx_itdr_user_risk_level ON itdr_user_risk (tenant_id, current_risk DESC);
```

### 5.3 itdr_session_cache

```sql
CREATE TABLE itdr_session_cache (
    session_id        VARCHAR(128)    PRIMARY KEY,
    tenant_id         VARCHAR(64)     NOT NULL,
    user_id           VARCHAR(128)    NOT NULL,

    -- Session metadata
    initial_ip        INET            NOT NULL,
    initial_geo       JSONB           NOT NULL,
    initial_device_id VARCHAR(128),
    initial_user_agent TEXT,
    events            JSONB           NOT NULL DEFAULT '[]',

    -- Risk
    hijack_detected   BOOLEAN         NOT NULL DEFAULT false,

    -- Timing
    first_seen        TIMESTAMPTZ     NOT NULL DEFAULT NOW(),
    last_seen         TIMESTAMPTZ     NOT NULL DEFAULT NOW(),
    expires_at        TIMESTAMPTZ     NOT NULL
);

CREATE INDEX idx_itdr_session_user ON itdr_session_cache (user_id, last_seen DESC);
```

---

## 6. Frontend Design

### 6.1 ITDR Alerts Page (/itdr)

```
┌────────────────────────────────────────────────────────────────────────────────┐
│  threatPulse  │  Incidents  │  Identity  │  Users       [user]                 │
├────────────────────────────────────────────────────────────────────────────────┤
│                                                                                │
│  ┌─────────────────────────────────────────────────────────────────────────┐   │
│  │  Identity Threat Detection — Alerts                                      │   │
│  │                                                                           │   │
│  │  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────────┐   │   │
│  │  │  87      │ │  8       │ │  18      │ │  0.34    │ │  125K        │   │   │
│  │  │ Total    │ │ Critical │ │ Users    │ │ Mean     │ │ Events / 24h │   │   │
│  │  │ Alerts   │ │ Alerts   │ │ at Risk  │ │ Risk     │ │              │   │   │
│  │  └──────────┘ └──────────┘ └──────────┘ └──────────┘ └──────────────┘   │   │
│  │                                                                           │   │
│  │  ┌──────────────────────────────────────────────────────────────────┐   │   │
│  │  │  Detector: [All ▼]  Severity: [All ▼]  Status: [Open ▼]         │   │   │
│  │  │  Search: [..............................]  [Date Range: Last 24h]│   │   │
│  │  └──────────────────────────────────────────────────────────────────┘   │   │
│  │                                                                           │   │
│  │  ┌──────────────────────────────────────────────────────────────────┐   │   │
│  │  │  Sev │ Detector       │ User         │ Event                 │   │   │   │
│  │  │──────┼───────────────┼─────────────┼────────────────────────│   │   │   │
│  │  │ 🔴 C │ Token Theft  │ jdoe        │ Token replayed from RU │   │   │   │
│  │  │ 🔴 C │ SP Abuse     │ svc-deploy  │ SP self-elevation      │   │   │   │
│  │  │ 🟠 H │ Session Hijk │ asmith      │ Geo/UA change in sess  │   │   │   │
│  │  │ 🟠 H │ Consent Phish│ bjones      │ OAuth grant to unknown │   │   │   │
│  │  │ 🟡 M │ Impossible T │ cwilson     │ NYC → London in 10 min │   │   │   │
│  │  │ 🟡 M │ MFA Fatigue  │ dlee        │ 15 denies, 1 approve   │   │   │   │
│  │  └──────────────────────────────────────────────────────────────────┘   │   │
│  │                                                                           │   │
│  │  [< Prev]  Page 1 of 4  [Next >]                                         │   │
│  │                                                                           │   │
│  │  ┌──────────────────────────────────────────────────────────────────┐   │   │
│  │  │  Alert Detail: Token Theft — jdoe                                 │   │   │
│  │  │                                                                     │   │   │
│  │  │  Risk Score: 0.92 (High)                                           │   │   │
│  │  │  Detector: Token Theft | Token: tok_xyz789                         │   │   │
│  │  │                                                                     │   │   │
│  │  │  ┌────────────────────────────────────────────┐                    │   │   │
│  │  │  │ Timeline:                                   │                    │   │   │
│  │  │  │ 08:00 — Token issued: NY, US (corp device)  │                    │   │   │
│  │  │  │ 08:05 — Token used: Moscow, RU (unknown dev)│                    │   │   │
│  │  │  │         ├─ Geo distance: 7,512 km          │                    │   │   │
│  │  │  │         ├─ Device mismatch: ✓              │                    │   │   │
│  │  │  │         └─ Threat intel: IP in known C2 net │                    │   │   │
│  │  │  └────────────────────────────────────────────┘                    │   │   │
│  │  │                                                                     │   │   │
│  │  │  Recommended Action: Revoke refresh tokens, force re-auth           │   │   │
│  │  │  [Block User]  [Suppress]  [Resolve]  [Create Incident]             │   │   │
│  │  └──────────────────────────────────────────────────────────────────┘   │   │
│  └─────────────────────────────────────────────────────────────────────────┘   │
└────────────────────────────────────────────────────────────────────────────────┘
```

**Behavior:**
- Stats cards show totals, critical count, users at risk, mean risk score, event volume
- Table color-coded by severity: 🔴 Critical, 🟠 High, 🟡 Medium, 🟢 Low
- Clicking row opens alert detail panel with timeline visualization
- "Block User" button triggers `POST /api/itdr/users/{id}/block` with confirmation dialog
- Timeline shows each event in the detection chain with visual indicators

---

## 7. File Manifest

```
backend/itdr-service/
├── cmd/
│   └── server/
│       └── main.go
├── internal/
│   ├── config/
│   │   └── config.go
│   ├── connector/
│   │   ├── connector.go                     # Base connector interface
│   │   ├── azure_ad.go                      # Azure AD Graph API polling
│   │   ├── okta.go                          # Okta System Log polling
│   │   └── connector_test.go
│   ├── normalizer/
│   │   └── normalizer.go                    # Event normalization
│   ├── detector/
│   │   ├── base.go                          # Detector interface
│   │   ├── registry.go                      # Detector registration
│   │   ├── session_hijack.go                # Session hijacking detection
│   │   ├── token_theft.go                   # Token theft detection
│   │   ├── mfa_fatigue.go                   # MFA fatigue detection
│   │   ├── consent_phish.go                 # Consent phishing detection
│   │   ├── sp_abuse.go                      # Service principal abuse
│   │   ├── impossible_travel.go             # Impossible travel detection
│   │   └── detectors_test.go
│   ├── scoring/
│   │   ├── scorer.go                        # Auth risk scoring engine
│   │   └── scorer_test.go
│   ├── remediation/
│   │   ├── blocker.go                       # User block action
│   │   └── token_revoker.go                 # Token revocation
│   ├── api/
│   │   ├── handler.go
│   │   ├── alerts.go                        # GET alerts, GET alerts/{id}
│   │   ├── users.go                         # GET users/{id}/risk, POST block
│   │   └── summary.go                       # GET summary
│   ├── db/
│   │   ├── postgres.go
│   │   ├── alerts.go
│   │   ├── user_risk.go
│   │   ├── session_cache.go
│   │   └── migrations/
│   │       └── 001_initial.sql
│   └── cache/
│       └── redis.go                         # Session cache, token cache, rate counters
├── Dockerfile
└── deploy/
    └── kustomization.yaml

frontend/
├── src/
│   ├── pages/
│   │   └── ItdrAlerts.vue                   # ITDR alerts page
│   ├── components/
│   │   ├── AlertTable.vue                    # Alert listing table
│   │   ├── AlertDetailPanel.vue              # Alert detail with timeline
│   │   ├── TimelineEvents.vue                # Event timeline visualization
│   │   ├── UserRiskBadge.vue                 # User risk score badge
│   │   └── BlockUserDialog.vue               # Block user confirmation
│   ├── api/
│   │   └── itdr.ts                           # API client
│   └── stores/
│       └── itdr.ts                           # Pinia store
```

---

## 8. Implementation Phases

### Phase 1 — IdP Connectors + Normalization (Week 1)
- Azure AD connector: poll sign-in logs, audit logs
- Okta connector: poll system log events
- Event normalization to common ItdrEvent format
- Redis stream ingestion pipeline
- **Deliverable:** Events flowing from both IdPs into Redis

### Phase 2 — Detection Models (Week 2–3)
- Session hijacking detector
- Token theft detector
- MFA fatigue detector
- Consent phishing detector
- Service principal abuse detector
- Impossible travel detector
- Unit tests for each detector
- **Deliverable:** 6 detection models producing alerts

### Phase 3 — Risk Scoring + Remediation (Week 3)
- Auth risk scoring formula
- Real-time per-event scoring
- User block action (Azure AD conditional access + Okta session revoke)
- **Deliverable:** Risk scores assigned, auto-block operational

### Phase 4 — Frontend (Week 4)
- Alerts table with filtering/sorting
- Alert detail with event timeline
- User risk profile view
- Block user dialog
- **Deliverable:** Full ITDR frontend

---

## 9. Testing Strategy

| Layer | Type | Scope |
|---|---|---|
| **Unit** | Go test | Detector logic (mocked IdP events), risk scoring formula, event normalization |
| **Integration** | Go test with test DB | End-to-end: polling → normalization → detection → alert persistence |
| **IdP Mock** | WireMock | Azure AD / Okta API mock responses for deterministic testing |
| **E2E** | Playwright | Frontend alert listing, detail panel, block user workflow |
| **Performance** | k6 | Alert query endpoint with 500 concurrent users, P95 < 300 ms |
