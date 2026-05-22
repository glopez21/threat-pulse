# 07 — Predictive Threat Modeling

- **Impact:** ★★
- **Effort:** 3/5
- **Risk:** 🟡 Medium (model accuracy, data freshness, false positive rate)
- **New microservice:** `backend/predictive-service/`
- **Depends on:** PostgreSQL, Redis, vuln-scanner, asset-inventory, threat-intel service

---

## 1. Overview

The **Predictive Threat Modeling engine** computes a per-(CVE, Asset) risk score by fusing data from CISA KEV, MITRE ATT&CK, Exploit-DB, live threat intel feeds, vulnerability scan results, and the asset inventory. It surfaces the most likely-to-be-exploited vulnerabilities before they are weaponized, enabling proactive patching.

### 1.1 Key Design Goals

- **Risk scoring formula** with configurable weights, threat factor, and time decay
- **Time-to-exploit prediction** using historical CVE lifecycle data
- **Real-time scoreboard API** for the highest-risk combinations
- **Asset-aware** — risk is contextualized by asset criticality, exposure, and compensating controls

### 1.2 Scope

| Scope | Description |
|---|---|
| **In scope** | Multi-source data ingestion, feature computation, risk scoring engine, time-to-exploit model, scoreboard API, predictions dashboard widget, configurable weight profiles |
| **Out of scope** | Patch orchestration, CVE attribution/curation, external feed crawling (feeds are consumed from existing threat-intel service) |

### 1.3 Dependencies

| Dependency | Purpose |
|---|---|
| **vuln-scanner** | CVE scan results for each asset (CVSS scores, affected software) |
| **asset-inventory** | Asset metadata (criticality tier, exposure zone, OS, compensating controls) |
| **threat-intel service** | CISA KEV data, Exploit-DB references, ACTIVE exploitation signals, MITRE ATT&CK mappings |
| **PostgreSQL** | Risk score records, model state, feature store |
| **Redis** | Scoreboard cache (TTL 60 s), pub/sub for score updates |

---

## 2. Architecture

```
┌─────────────────────────────────────────────────────────────────────────────────────┐
│                                DATA SOURCE LAYER                                      │
│                                                                                       │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐             │
│  │  CISA KEV    │  │  Exploit-DB  │  │  MITRE       │  │  Threat Intel│             │
│  │  (known      │  │  (exploit    │  │  ATT&CK      │  │  (active     │             │
│  │  exploited)  │  │  availability) │  │  mappings   │  │  exploitation)│             │
│  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘             │
│         │                 │                 │                 │                       │
│         ▼                 ▼                 ▼                 ▼                       │
│  ┌──────────────────────────────────────────────────────────────────────────────┐   │
│  │                            Ingestion Pipeline                                   │   │
│  │                                                                                │   │
│  │  poll_cisa_kev() ──▶ parse ──▶ upsert_cve_metadata()                            │   │
│  │  poll_exploit_db()─▶ parse ──▶ upsert_exploit_refs()                            │   │
│  │  poll_attck()     ──▶ parse ──▶ upsert_technique_mappings()                     │   │
│  │  poll_threat_intel()──▶ parse ──▶ upsert_active_threat_signal()                 │   │
│  │  poll_vuln_scanner()─▶ parse ──▶ upsert_scan_results()                          │   │
│  │  poll_asset_db()  ──▶ parse ──▶ upsert_asset_metadata()                         │   │
│  └──────────────────────────────────┬───────────────────────────────────────────┘   │
└─────────────────────────────────────┼───────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────────────┐
│                            FEATURE COMPUTATION LAYER                                  │
│                                                                                       │
│  ┌──────────────────────────────────────────────────────────────────────────────┐   │
│  │  For each (CVE, Asset) pair, compute feature vector:                          │   │
│  │                                                                                │   │
│  │  features = {                                                                 │   │
│  │    "cvss_score": 9.1,                                                         │   │
│  │    "in_cisa_kev": True,                                                       │   │
│  │    "has_public_exploit": True,                                                │   │
│  │    "exploit_db_count": 3,                                                     │   │
│  │    "days_since_disclosure": 45,                                               │   │
│  │    "attack_techniques": ["T1190", "T0866"],                                   │   │
│  │    "asset_criticality": "high",                                               │   │
│  │    "asset_exposure": "public",                                                │   │
│  │    "scan_confidence": "confirmed",                                            │   │
│  │    "active_threat_signals": [{"source": "vt", "score": 85}],                  │   │
│  │    "has_compensating_control": False,                                         │   │
│  │    "epss_score": 0.8742                                                       │   │
│  │  }                                                                            │   │
│  └──────────────────────────────────┬───────────────────────────────────────────┘   │
└─────────────────────────────────────┼───────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────────────┐
│                            RISK SCORING ENGINE                                        │
│                                                                                       │
│  ┌──────────────────────────────────────────────────────────────────────────────┐   │
│  │  Risk Formula:                                                                 │   │
│  │                                                                                │   │
│  │  risk_score(cve, asset) = base_score × threat_factor × time_decay ×           │   │
│  │                           asset_factor × control_factor                        │   │
│  │                                                                                │   │
│  │  Where:                                                                        │   │
│  │    base_score     = CVSS_3 × 0.4 + EPSS × 0.3 + CISA_KEV_weight × 0.3         │   │
│  │    threat_factor  = 1.0 + 0.2 × has_public_exploit + 0.3 × has_active_threat  │   │
│  │    time_decay     = e^(-0.01 × days_since_disclosure)                          │   │
│  │    asset_factor   = {critical: 1.5, high: 1.2, medium: 1.0, low: 0.7}         │   │
│  │    control_factor = 0.5 if compensating_control else 1.0                       │   │
│  │                                                                                │   │
│  │  Output: risk_score ∈ [0, 10]                                                  │   │
│  └──────────────────────────────────┬───────────────────────────────────────────┘   │
│                                     │                                                │
│                                     ▼                                                │
│  ┌──────────────────────────────────────────────────────────────────────────────┐   │
│  │  Time-To-Exploit Model                                                         │   │
│  │                                                                                │   │
│  │  tte_days = predict_tte(features)                                              │   │
│  │    Uses gradient-boosted regression trained on historical CVE lifecycle:       │   │
│  │    disclosure_date → first_exploit_date → first_active_threat_date             │   │
│  │                                                                                │   │
│  │  Features for TTE model:                                                       │   │
│  │    - CVSS score, CISA KEV membership, exploit type (PoC, weaponized,           │   │
│  │      Metasploit module), ATT&CK technique count, EPSS percentile,              │   │
│  │    - CVE description vector embedding (sentence-transformers)                   │   │
│  └──────────────────────────────────┬───────────────────────────────────────────┘   │
└─────────────────────────────────────┼───────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────────────┐
│                            OUTPUT LAYER                                               │
│                                                                                       │
│  ┌──────────────────────────────────────────────────────────────────────────────┐   │
│  │  Scoreboard Cache (Redis, TTL 60s)                                             │   │
│  │  ┌────────────────────────────────────────────────────────────────────────┐   │   │
│  │  │  predictive:scoreboard:{tenant_id} → sorted set                        │   │   │
│  │  │  member: "{cve_id}:{asset_id}", score: risk_score                      │   │   │
│  │  └────────────────────────────────────────────────────────────────────────┘   │   │
│  │                                                                                │   │
│  │  ┌────────────────────────────────────────────────────────────────────────┐   │   │
│  │  │  PostgreSQL: risk_scores table                                          │   │   │
│  │  │  - One row per (CVE, Asset, tenant) per scoring run                     │   │   │
│  │  │  - Indexed by (tenant_id, risk_score DESC, updated_at)                  │   │   │
│  │  └────────────────────────────────────────────────────────────────────────┘   │   │
│  │                                                                                │   │
│  │  Redis Pub/Sub: predictive:scores:updated                                     │   │   │
│  └──────────────────────────────────┬───────────────────────────────────────────┘   │
│                                     │                                                │
│                                     ▼                                                │
│                    ┌─────────────────────────────────────┐                          │
│                    │  GET /api/predictive/risk-scoreboard │                          │
│                    │  GET /api/predictive/cve/{cve_id}    │                          │
│                    │  GET /api/predictive/asset/{id}      │                          │
│                    └─────────────────────────────────────┘                          │
└─────────────────────────────────────────────────────────────────────────────────────┘
```

## 3. Data Flow

```
Step 1: Data ingesters run on cron (every 5 min)
───────────────────────────────────────────────
  poll_vuln_scanner() → fetches latest scan results
  poll_asset_inventory() → fetches latest asset metadata
  poll_ti_feeds() → fetches CISA KEV updates, exploit-db additions, active threat signals

Step 2: Feature computation triggered by any data change
────────────────────────────────────────────────────────
  For every (CVE, Asset) pair in the latest scan:
    features = extract_features(cve_id, asset_id)

Step 3: Risk scoring engine runs
─────────────────────────────────
  risk_score = compute_risk(features)
  tte_days = predict_tte(features)
  INSERT INTO risk_scores (...) VALUES (...)

Step 4: Scoreboard updated
─────────────────────────
  ZADD predictive:scoreboard:{tenant_id} risk_score "{cve_id}:{asset_id}"
  PUBLISH predictive:scores:updated

Step 5: Frontend widget refreshes
─────────────────────────────────
  Polls GET /api/predictive/risk-scoreboard every 30 seconds
  Displays top-20 highest-risk (CVE, Asset) pairs
```

## 4. API Contracts

### 4.1 GET /api/predictive/risk-scoreboard

Returns the top-N highest risk (CVE, Asset) pairs.

**Query Parameters:**

| Param | Type | Default | Description |
|---|---|---|---|
| `limit` | integer | 20 | Number of results (1–100) |
| `offset` | integer | 0 | Pagination offset |
| `min_score` | float | 0.0 | Minimum risk score filter |
| `asset_id` | string | — | Filter to a specific asset |
| `tier` | string | — | Filter by asset criticality tier (`critical`, `high`, `medium`, `low`) |
| `sort_by` | string | `risk_score` | `risk_score`, `tte_days`, `cvss_score` |

**Response (200):**

```json
{
  "total": 142,
  "limit": 20,
  "offset": 0,
  "results": [
    {
      "cve_id": "CVE-2026-1234",
      "asset_id": "srv-db-01",
      "asset_name": "Primary Database Server",
      "asset_tier": "critical",
      "risk_score": 9.4,
      "risk_level": "critical",
      "tte_days": 14,
      "cvss_score": 9.8,
      "epss_score": 0.9214,
      "in_cisa_kev": true,
      "has_public_exploit": true,
      "has_active_threat": true,
      "affected_software": "PostgreSQL 15.4",
      "remediation": "Upgrade to PostgreSQL 15.5+",
      "last_scanned": "2026-05-22T06:00:00Z",
      "score_updated": "2026-05-22T10:30:00Z"
    },
    {
      "cve_id": "CVE-2026-5678",
      "asset_id": "srv-web-01",
      "asset_name": "Web Server 01",
      "asset_tier": "high",
      "risk_score": 8.7,
      "risk_level": "high",
      "tte_days": 30,
      "cvss_score": 9.1,
      "epss_score": 0.7532,
      "in_cisa_kev": false,
      "has_public_exploit": true,
      "has_active_threat": false,
      "affected_software": "Apache httpd 2.4.51",
      "remediation": "Upgrade to Apache httpd 2.4.52+",
      "last_scanned": "2026-05-22T06:00:00Z",
      "score_updated": "2026-05-22T10:30:00Z"
    }
  ]
}
```

### 4.2 GET /api/predictive/cve/{cve_id}

Returns full predictive profile for a single CVE across all affected assets.

**Response (200):**

```json
{
  "cve_id": "CVE-2026-1234",
  "description": "PostgreSQL vulnerability in ...",
  "cvss_score": 9.8,
  "epss_score": 0.9214,
  "in_cisa_kev": true,
  "cisa_kev_added": "2026-03-15",
  "has_public_exploit": true,
  "exploit_db_ids": ["EDB-52345", "EDB-52346"],
  "exploit_types": ["remote", "webapp"],
  "metasploit_module": true,
  "attack_techniques": ["T1190", "T0866"],
  "active_threat_signals": [
    {"source": "virustotal", "score": 85, "first_seen": "2026-04-01"},
    {"source": "alienvault", "score": 72, "first_seen": "2026-03-20"}
  ],
  "days_since_disclosure": 45,
  "disclosure_date": "2026-04-07",
  "time_to_exploit_days": 21,
  "affected_assets": [
    {
      "asset_id": "srv-db-01",
      "asset_name": "Primary Database Server",
      "asset_tier": "critical",
      "risk_score": 9.4,
      "risk_level": "critical",
      "tte_days_remaining": 14,
      "scan_status": "confirmed",
      "remediation": "Upgrade to PostgreSQL 15.5+",
      "patch_available": true
    }
  ],
  "history": [
    {"date": "2026-04-07", "risk_score": 4.2, "event": "cve_disclosed"},
    {"date": "2026-04-10", "risk_score": 6.8, "event": "exploit_published"},
    {"date": "2026-04-15", "risk_score": 8.1, "event": "added_to_cisa_kev"},
    {"date": "2026-04-20", "risk_score": 9.4, "event": "active_threat_detected"}
  ]
}
```

### 4.3 GET /api/predictive/asset/{asset_id}

Returns all CVEs affecting an asset sorted by risk score.

**Response (200):**

```json
{
  "asset_id": "srv-db-01",
  "asset_name": "Primary Database Server",
  "asset_tier": "critical",
  "overall_risk_score": 8.2,
  "cve_count": 14,
  "critical_count": 2,
  "high_count": 5,
  "patch_compliance": 0.78,
  "cves": [
    {
      "cve_id": "CVE-2026-1234",
      "risk_score": 9.4,
      "risk_level": "critical",
      "cvss_score": 9.8,
      "tte_days": 14,
      "patch_available": true,
      "scan_status": "confirmed"
    }
  ]
}
```

### 4.4 GET /api/predictive/summary

Aggregate statistics for the dashboard widget.

**Response (200):**

```json
{
  "total_cves_tracked": 1240,
  "total_assets_scanned": 342,
  "critical_risk_pairs": 18,
  "high_risk_pairs": 47,
  "mean_risk_score": 4.2,
  "mean_tte_days": 45,
  "top_trending_cves": [
    {"cve_id": "CVE-2026-9012", "risk_score": 8.9, "trend": "+2.1"}
  ],
  "remediation_rate": 0.72,
  "score_distribution": {
    "critical": 18,
    "high": 47,
    "medium": 124,
    "low": 341
  }
}
```

---

## 5. Database Schema

### 5.1 risk_scores

```sql
CREATE TABLE risk_scores (
    id                BIGSERIAL       PRIMARY KEY,
    tenant_id         VARCHAR(64)     NOT NULL,
    cve_id            VARCHAR(32)     NOT NULL,
    asset_id          VARCHAR(128)    NOT NULL,

    -- Score components
    risk_score        REAL            NOT NULL,
    risk_level        VARCHAR(16)     NOT NULL,
    base_score        REAL            NOT NULL,
    threat_factor     REAL            NOT NULL,
    time_decay        REAL            NOT NULL,
    asset_factor      REAL            NOT NULL,
    control_factor    REAL            NOT NULL,
    tte_days          INTEGER,

    -- Feature snapshot
    features          JSONB           NOT NULL,

    -- Metadata
    scoring_run_id    UUID            NOT NULL,
    created_at        TIMESTAMPTZ     NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ     NOT NULL DEFAULT NOW(),

    UNIQUE (tenant_id, cve_id, asset_id, scoring_run_id)
);

CREATE INDEX idx_risk_scores_lookup ON risk_scores (tenant_id, risk_score DESC);
CREATE INDEX idx_risk_scores_asset ON risk_scores (tenant_id, asset_id, risk_score DESC);
CREATE INDEX idx_risk_scores_cve ON risk_scores (tenant_id, cve_id, risk_score DESC);
```

### 5.2 scoring_runs

```sql
CREATE TABLE scoring_runs (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id         VARCHAR(64)     NOT NULL,
    trigger_type      VARCHAR(32)     NOT NULL,
        -- ENUM: 'scheduled', 'data_change', 'manual'
    cves_scored       INTEGER         NOT NULL,
    assets_scored     INTEGER         NOT NULL,
    pairs_scored      INTEGER         NOT NULL,
    duration_ms       INTEGER         NOT NULL,
    created_at        TIMESTAMPTZ     NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_scoring_runs_tenant ON scoring_runs (tenant_id, created_at DESC);
```

### 5.3 tte_model_metrics

```sql
CREATE TABLE tte_model_metrics (
    id                BIGSERIAL       PRIMARY KEY,
    model_version     VARCHAR(32)     NOT NULL,
    train_date        DATE            NOT NULL,
    mae               REAL            NOT NULL,
    rmse              REAL            NOT NULL,
    r2                REAL            NOT NULL,
    feature_count     INTEGER         NOT NULL,
    train_samples     INTEGER         NOT NULL,
    test_samples      INTEGER         NOT NULL,
    hyperparams       JSONB           NOT NULL
);
```

---

## 6. Frontend Design

### 6.1 Predictions Dashboard Widget (on /dashboard)

```
┌───────────────────────────────────────────────────────────────────────────────┐
│  threatPulse  │  Incidents  │  Asset Mgmt  │  Predictions       [user]       │
├───────────────────────────────────────────────────────────────────────────────┤
│                                                                               │
│  ┌────────────────────────────────────────────────────────────────────────┐   │
│  │  Predictive Threat Modeling — Risk Scoreboard                           │   │
│  │                                                                          │   │
│  │  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────────┐  │   │
│  │  │  18      │ │  47      │ │  124     │ │  4.2     │ │  45 days     │  │   │
│  │  │ Critical │ │ High     │ │ Medium   │ │ Mean     │ │ Mean TTE     │  │   │
│  │  │ Pairs    │ │ Pairs    │ │ Pairs    │ │ Risk     │ │              │  │   │
│  │  └──────────┘ └──────────┘ └──────────┘ └──────────┘ └──────────────┘  │   │
│  │                                                                          │   │
│  │  ┌──────────────────────────────────────────────────────────────────┐   │   │
│  │  │  Filters:  [Asset ▼]  [Tier ▼]  [Min Score]  [Sort By ▼]       │   │   │
│  │  │  Search CVE/Asset: [......................................]      │   │   │
│  │  └──────────────────────────────────────────────────────────────────┘   │   │
│  │                                                                          │   │
│  │  ┌──────────────────────────────────────────────────────────────────┐   │   │
│  │  │  Risk  │ CVE ID        │ Asset      │ Tier     │ TTE  │ Patch   │   │   │
│  │  │───────┼───────────────┼───────────┼─────────┼──────┼───────── │   │   │
│  │  │ 🔴 9.4│ CVE-2026-1234 │ srv-db-01 │ Critical │ 14d  │ ✅ Avail│   │   │
│  │  │ 🟠 8.7│ CVE-2026-5678 │ srv-web-01│ High     │ 30d  │ ✅ Avail│   │   │
│  │  │ 🟠 8.1│ CVE-2026-9012 │ srv-app-02│ High     │ 22d  │ ❌ None │   │   │
│  │  │ 🟡 7.5│ CVE-2026-3456 │ gw-01     │ Critical │ 45d  │ ✅ Avail│   │   │
│  │  │ 🟡 6.9│ CVE-2026-7890 │ srv-db-02 │ Medium   │ 60d  │ ✅ Avail│   │   │
│  │  └──────────────────────────────────────────────────────────────────┘   │   │
│  │                                                                          │   │
│  │  [< Prev]  Page 1 of 12  [Next >]                                       │   │
│  │                                                                          │   │
│  │  ┌──────────────────────────────────────────────────────────────────┐   │   │
│  │  │  Risk Trend: CVE-2026-1234 (Last 30 days)                         │   │   │
│  │  │                                                                     │   │   │
│  │  │  10 █                                                            │   │   │
│  │  │     █ █                                                          │   │   │
│  │  │   8 █ █ █                                                        │   │   │
│  │  │     █ █ █ █                                                      │   │   │
│  │  │   6 █ █ █ █ █                                                    │   │   │
│  │  │     █ █ █ █ █ █                                                  │   │   │
│  │  │   4 ██████████ █                                                  │   │   │
│  │  │     ──────────────────────                                        │   │   │
│  │  │    Apr 22    Apr 29     May 06     May 13     May 20              │   │   │
│  │  │                                                                     │   │   │
│  │  │  Events: [4/7 CVE disc] [4/10 Exploit pub] [4/15 CISA KEV]       │   │   │
│  │  │          [4/20 Active threat]                                     │   │   │
│  │  └──────────────────────────────────────────────────────────────────┘   │   │
│  └────────────────────────────────────────────────────────────────────────┘   │
└───────────────────────────────────────────────────────────────────────────────┘
```

**Behavior:**
- Stats cards auto-refresh every 30 s via `GET /api/predictive/summary`
- Table is sorted by risk score descending by default
- Clicking a row navigates to `/predictions/cve/{cve_id}` detailed view
- Risk bar shows color gradient: 🔴 critical (≥8), 🟠 high (6–8), 🟡 medium (4–6), 🟢 low (<4)
- Trend chart is lazy-loaded on scroll, plots risk score history from the `history` field
- "Patch Available" column links to the patch/remediation doc if available

---

## 7. File Manifest

```
backend/predictive-service/
├── cmd/
│   └── server/
│       └── main.go                          # HTTP server entrypoint
├── internal/
│   ├── config/
│   │   └── config.go                        # Service configuration
│   ├── ingester/
│   │   ├── ingester.go                      # Base ingester interface + scheduler
│   │   ├── cisa_kev.go                      # CISA KEV poller
│   │   ├── exploit_db.go                    # Exploit-DB poller
│   │   ├── threat_intel.go                  # Threat intel poller
│   │   ├── vuln_scanner.go                  # Vuln scanner poller
│   │   └── asset_inventory.go              # Asset inventory poller
│   ├── features/
│   │   ├── extractor.go                     # Feature extraction for (CVE, Asset)
│   │   └── features_test.go
│   ├── scoring/
│   │   ├── engine.go                        # Risk scoring formula implementation
│   │   ├── formula.go                       # Core risk computation
│   │   ├── time_decay.go                    # Time decay function
│   │   └── engine_test.go
│   ├── ml/
│   │   ├── tte_model.go                     # Time-to-exploit prediction
│   │   ├── trainer.go                       # Model training pipeline
│   │   ├── features.go                      # TTE feature engineering
│   │   └── ml_test.go
│   ├── api/
│   │   ├── handler.go                       # HTTP handler registration
│   │   ├── scoreboard.go                    # GET /risk-scoreboard
│   │   ├── cve_detail.go                    # GET /cve/{cve_id}
│   │   ├── asset_detail.go                  # GET /asset/{asset_id}
│   │   └── summary.go                       # GET /summary
│   ├── db/
│   │   ├── postgres.go                      # PostgreSQL connection
│   │   ├── risk_scores.go                   # CRUD for risk_scores
│   │   ├── scoring_runs.go                  # CRUD for scoring_runs
│   │   └── migrations/
│   │       └── 001_initial.sql              # Schema migration
│   └── cache/
│       └── redis.go                         # Redis scoreboard cache
├── Dockerfile
└── deploy/
    └── kustomization.yaml

frontend/
├── src/
│   ├── pages/
│   │   └── PredictionsDashboard.vue        # Main predictions page
│   ├── components/
│   │   ├── RiskScoreboardTable.vue          # Sortable/filterable table
│   │   ├── RiskTrendChart.vue               # Historical risk chart
│   │   ├── SummaryStatsCards.vue             # Stats cards row
│   │   └── CveDetailPanel.vue               # Drill-down panel for a CVE
│   ├── api/
│   │   └── predictive.ts                    # API client
│   └── stores/
│       └── predictive.ts                    # Pinia store

docs/design/
└── 07-predictive.md                         # This document
```

---

## 8. Implementation Phases

### Phase 1 — Core Scoring (Week 1)
- Ingesters: CISA KEV, vuln scanner, asset inventory
- Feature extractor for (CVE, Asset) pairs
- Risk scoring formula implementation
- `POSTGRES risk_scores` table + migrations
- `GET /api/predictive/risk-scoreboard` endpoint
- **Deliverable:** Scoreboard returns static scores from ingested data

### Phase 2 — Full Feed Integration (Week 2)
- Ingesters: Exploit-DB, threat intel, MITRE ATT&CK mappings
- EPSS score integration
- Time decay implementation
- `GET /api/predictive/cve/{cve_id}` and `GET /api/predictive/asset/{asset_id}`
- **Deliverable:** All data sources wired, scoreboard is dynamic

### Phase 3 — TTE Model (Week 3)
- Historical CVE lifecycle data collection
- Feature engineering for TTE model
- Gradient-boosted regression training pipeline
- Model evaluation + hyperparameter tuning
- TTE inference integrated into scoring engine
- **Deliverable:** `tte_days` in all API responses

### Phase 4 — Frontend (Week 4)
- Summary stats cards widget
- Risk scoreboard table with filtering/sorting/pagination
- Risk trend chart
- CVE and asset detail views
- **Deliverable:** Full frontend integration

---

## 9. Testing Strategy

| Layer | Type | Scope |
|---|---|---|
| **Unit** | Go test | Feature extraction, scoring formula, time decay function, TTE model inference |
| **Integration** | Go test with test DB | Ingester polling + data upsert, API handler responses, scoreboard cache |
| **Model** | Python pytest | TTE model training script, feature engineering, MAE/RMSE thresholds |
| **E2E** | Playwright | Frontend widget rendering, filtering, pagination, chart rendering |
| **Performance** | k6 | Scoreboard endpoint with 100/500/1000 concurrent requests, P95 < 500 ms |
