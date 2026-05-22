# 08 — Custom ML on PCAPs

- **Impact:** ★★★
- **Effort:** 4/5
- **Risk:** 🟡 Medium (model accuracy, feature engineering complexity, inference latency at line rate)
- **New microservice:** `backend/pcap-ml-service/`
- **Depends on:** network-monitor (PCAP source), Redis (alerts), PostgreSQL (model registry + alerts)

---

## 1. Overview

The **Custom ML on PCAPs** engine runs four trained detection models against network traffic captured by the `network-monitor` service. Unlike signature-based IDS (Snort/Suricata), these models detect behavioral patterns: C2 beaconing, DNS tunneling, anomalous TLS fingerprints, and protocol violations.

### 1.1 Detection Models

| # | Model | Algorithm | Target |
|---|-------|-----------|--------|
| 1 | **C2 Beacon** | Random Forest | Periodic outbound connections to low-reputation destinations |
| 2 | **DNS Tunneling** | Isolation Forest | High-entropy subdomains, abnormal query volumes, TXT record abuse |
| 3 | **TLS Fingerprinting** | kNN (JA3/JA3S) | Mismatched client/server fingerprints vs known-good baselines |
| 4 | **Protocol Anomaly** | Rule + Statistical | Non-compliant protocol fields, malformed packets, protocol mismatch on port |

### 1.2 Scope

| Scope | Description |
|---|---|
| **In scope** | PCAP ingestion via network-monitor gRPC stream, packet parsing (gopacket), feature extraction per model, model inference, alert generation, model registry (versioned + A/B testing), periodic retraining pipeline |
| **Out of scope** | PCAP capture/delivery (handled by network-monitor), full packet storage (only features + metadata retained), SIEM integration (consumes alerts) |

### 1.3 Dependencies

| Dependency | Purpose |
|---|---|
| **network-monitor** | gRPC stream of PCAP frames or PCAP file references |
| **gopacket** (Go) / **scapy** (Python) | Packet parsing and field extraction |
| **scikit-learn** | Model training (RF, IF, kNN) + serialization |
| **ONNX Runtime** | Cross-language model inference in Go |
| **PostgreSQL** | Model registry, alert records, feature cache |
| **Redis** | Alert publication channel |

---

## 2. Architecture

```
┌─────────────────────────────────────────────────────────────────────────────────────┐
│                              DATA SOURCE LAYER                                        │
│                                                                                       │
│  ┌──────────────────────────────────────────────────────────────────────────────┐   │
│  │  network-monitor service                                                        │   │
│  │                                                                                │   │
│  │  Captures packets via AF_PACKET / libpcap, assembles flows, streams PCAPs      │   │
│  │  via gRPC bidirectional stream or writes PCAP files to shared volume.          │   │
│  │                                                                                │   │
│  │  ┌──────────────────────┐   ┌──────────────────────┐                           │   │
│  │  │  gRPC stream:        │   │  PCAP file watcher:   │                           │   │
│  │  │  FlowChunks (live)   │   │  /data/pcaps/*.pcap   │                           │   │
│  │  └──────────┬───────────┘   └──────────┬───────────┘                           │   │
│  └─────────────┼──────────────────────────┼────────────────────────────────────────┘  │
└────────────────┼──────────────────────────┼────────────────────────────────────────────┘
                 │                          │
                 ▼                          ▼
┌─────────────────────────────────────────────────────────────────────────────────────┐
│                              PCAP ML SERVICE                                          │
│                                                                                       │
│  ┌──────────────────────────────────────────────────────────────────────────────┐   │
│  │  Packet Consumer (goroutines)                                                   │   │
│  │                                                                                │   │
│  │  ┌──────────────┐ ┌──────────────┐ ┌──────────────┐ ┌──────────────┐         │   │
│  │  │ Flow          │ │ Flow         │ │ Flow         │ │ Flow         │         │   │
│  │  │ Assembler     │ │ Assembler    │ │ Assembler    │ │ Assembler    │         │   │
│  │  │ (worker 1)    │ │ (worker 2)   │ │ (worker 3)   │ │ (worker N)   │         │   │
│  │  └──────┬───────┘ └──────┬───────┘ └──────┬───────┘ └──────┬───────┘         │   │
│  │         │                │                │                │                   │   │
│  │         ▼                ▼                ▼                ▼                   │   │
│  │  ┌──────────────────────────────────────────────────────────────────────────┐   │   │
│  │  │                        Feature Extractors                                  │   │   │
│  │  │                                                                           │   │   │
│  │  │  ┌────────────────────┐ ┌────────────────────┐ ┌──────────────────────┐  │   │   │
│  │  │  │ C2 Beacon Features │ │ DNS Tunnel Features│ │ TLS Fingerprint     │  │   │   │
│  │  │  │                    │ │                    │ │ Features             │  │   │   │
│  │  │  │ • conn_timestamps  │ │ • query_lengths    │ │ • ja3_hash           │  │   │   │
│  │  │  │ • dst_ips          │ │ • subdomain_entropy│ │ • ja3s_hash          │  │   │   │
│  │  │  │ • dst_ports        │ │ • record_types     │ │ • tls_version        │  │   │   │
│  │  │  │ • packet_sizes     │ │ • query_volumes    │ │ • cipher_suites      │  │   │   │
│  │  │  │ • inter_arrival_ms │ │ • response_sizes   │ │ • sni_length         │  │   │   │
│  │  │  │ • dst_geo          │ │ • ttl_values       │ │ • extensions         │  │   │   │
│  │  │  └────────┬───────────┘ └────────┬───────────┘ └──────────┬───────────┘  │   │   │
│  │  └───────────┼──────────────────────┼────────────────────────┼───────────────┘   │   │
│  └──────────────┼──────────────────────┼────────────────────────┼────────────────────┘  │
│                 │                      │                        │                        │
│                 ▼                      ▼                        ▼                        │
│  ┌──────────────────────────────────────────────────────────────────────────────┐   │
│  │  ┌──────────────┐ ┌──────────────┐ ┌──────────────┐ ┌──────────────┐         │   │
│  │  │ C2 Beacon    │ │ DNS Tunneling│ │ TLS          │ │ Protocol     │         │   │
│  │  │ Random Forest│ │ Isolation    │ │ Fingerprint  │ │ Anomaly      │         │   │
│  │  │              │ │ Forest       │ │ kNN          │ │ Rule+Stats   │         │   │
│  │  │ model_v3.onnx│ │ model_v2.onnx│ │ model_v4.onnx│ │ model_v1.onnx│         │   │
│  │  └──────┬───────┘ └──────┬───────┘ └──────┬───────┘ └──────┬───────┘         │   │
│  │         │                │                │                │                   │   │
│  │         ▼                ▼                ▼                ▼                   │   │
│  │  ┌──────────────────────────────────────────────────────────────────────────┐   │   │
│  │  │  Alert Generator                                                           │   │   │
│  │  │                                                                           │   │   │
│  │  │  If model_score > threshold → create alert with:                          │   │   │
│  │  │    - model_name, model_version, score, features                            │   │   │
│  │  │    - flow_id, src_ip, dst_ip, protocol, timestamps                        │   │   │
│  │  │    - top contributing features (SHAP values)                              │   │   │
│  │  │                                                                           │   │   │
│  │  │  Writes to pcap_ml_alerts (PG), publishes to Redis pcap:alerts            │   │   │
│  │  └──────────────────────────────────────────────────────────────────────────┘   │   │
│  └──────────────────────────────────────────────────────────────────────────────┘   │
│                                                                                       │
│  ┌──────────────────────────────────────────────────────────────────────────────┐   │
│  │  Training Pipeline (Python, scheduled weekly)                                  │   │
│  │                                                                                │   │
│  │  1. Pull labeled PCAPs from /data/training/                                    │   │
│  │  2. Extract features using same feature extractors                              │   │
│  │  3. Train RF / IF / kNN models                                                  │   │
│  │  4. Export to ONNX format                                                       │   │
│  │  5. Write model metadata to model_registry table                                │   │
│  │  6. Deploy new model version (warm swap)                                        │   │
│  └──────────────────────────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────────────────────┘
                 │
                 ▼
┌─────────────────────────────────────────────────────────────────────────────────────┐
│                              OUTPUT LAYER                                             │
│                                                                                       │
│  ┌──────────────────┐    ┌──────────────────┐    ┌─────────────────────┐            │
│  │  PostgreSQL       │    │  Redis           │    │  Web UI             │            │
│  │  pcap_ml_alerts   │    │  pcap:alerts     │───▶│  /pcap-ml/alerts   │            │
│  │  model_registry   │    │  (pub/sub)       │    │  /pcap-ml/models   │            │
│  └──────────────────┘    └──────────────────┘    └─────────────────────┘            │
└─────────────────────────────────────────────────────────────────────────────────────┘
```

## 3. Feature Engineering

### 3.1 C2 Beacon Features (Random Forest)

Captured per 5-tuple flow {src_ip, dst_ip, src_port, dst_port, protocol}.

```
c2_features = [
  inter_arrival_mean,         // mean time between packets in flow
  inter_arrival_std,          // std-dev of inter-arrival times
  inter_arrival_entropy,      // Shannon entropy of inter-arrival distribution
  packet_size_mean,           // mean payload bytes per packet
  packet_size_std,            // std-dev of payload size
  packet_size_entropy,        // entropy of payload size distribution
  dst_ip_count,               // unique destination IPs in session
  dst_port_count,             // unique destination ports
  byte_ratio,                 // bytes_sent / (bytes_received + 1)
  duration_sec,               // flow duration in seconds
  packet_rate,                // total_packets / duration
  byte_rate,                  // total_bytes / duration
  syn_ack_ratio,              // SYN-ACK / SYN count
  fin_rst_ratio,              // FIN / RST count
  dst_geo_count,              // distinct geo-countries for dst IPs
  dst_asn_count,              // distinct ASNs for dst IPs
  beacon_periodicity,         // FFT-based periodicity score [0, 1]
  is_suspicious_port,         // boolean: uncommon port (non-80/443/22)
  ttl_mean,                   // mean IP TTL
  ttl_std,                    // std-dev of TTL
  window_size,                // TCP window size mean
  window_size_std,            // TCP window size std-dev
]
```

### 3.2 DNS Tunneling Features (Isolation Forest)

```
dns_features = [
  query_length_mean,          // mean length of DNS query names
  query_length_std,           // std-dev of query lengths
  query_length_max,           // max query length
  subdomain_count,            // number of subdomain labels (mean)
  subdomain_label_entropy,    // entropy of label lengths
  subdomain_char_entropy,     // entropy of characters in subdomain
  char_distinct_ratio,        // unique_chars / total_chars in query
  digit_ratio,                // digit characters / total characters
  hex_char_ratio,             // hex characters / total characters
  vowel_ratio,                // vowel characters / total characters
  qtype_entropy,              // entropy of query type distribution
  txt_record_ratio,           // TXT queries / total queries
  mx_record_ratio,            // MX queries / total queries
  null_record_ratio,          // NULL type queries / total
  query_rate,                 // queries_per_second (burstiness)
  response_size_mean,         // mean DNS response size
  response_size_max,          // max DNS response size
  response_size_std,          // std-dev of response sizes
  nxdomain_ratio,             // NXDOMAIN responses / total
  servfail_ratio,             // SERVFAIL responses / total
  ttl_mean_dns,               // mean TTL of DNS responses
  ttl_diversity,              // distinct TTL values
  domain_age_days,            // age of queried domain (if known)
  query_volume_zscore,        // z-score of query count vs baseline
]
```

### 3.3 TLS Fingerprint Features (kNN on JA3/JA3S)

```
tls_features = [
  ja3_hash,                   // string: MD5 of TLS Client Hello fields
  ja3s_hash,                  // string: MD5 of TLS Server Hello fields
  tls_version,                // integer: TLS version (0x0303, 0x0304)
  cipher_suites,              // []int: list of offered cipher suite values
  cipher_count,               // number of cipher suites offered
  cipher_entropy,             // entropy of cipher suite distribution
  extensions,                 // []int: list of TLS extension type values
  ext_count,                  // number of extensions
  ext_entropy,                // entropy of extension distribution
  supported_groups,           // []int: supported elliptic curves
  ec_point_formats,           // []int: EC point formats
  sni_present,                // boolean: SNI extension present
  sni_length,                 // length of SNI value
  sni_entropy,                // entropy of SNI characters
  sni_subdomain_count,        // number of labels in SNI
  alpn_protocols,             // []string: ALPN protocol list
  alpn_count,                 // number of ALPN protocols
  alpn_unusual,               // boolean: non-standard ALPN values
  session_ticket_present,     // boolean: session ticket extension present
  ocsp_stapling,              // boolean: status_request extension
  signature_algorithms,       // []int: signature algorithm codes
  key_share_groups,           // []int: TLS 1.3 key share groups
  jARM_hash,                  // string: JA3-derived JARM hash
]
```

### 3.4 Protocol Anomaly Features (Rule + Statistical)

```
anomaly_features = [
  protocol_port_mismatch,      // boolean: e.g., HTTP on port 443, TLS on 80
  malformed_packet_ratio,      // malformed / total packets
  header_field_anomaly,        // boolean: illegal field value
  checksum_error_ratio,        // failed checksums / total packets
  frame_length_outlier,        // z-score > 3 for frame length
  tcp_flags_anomaly,           // boolean: illegal flag combination
  tcp_seq_jump,                // boolean: sequence number gap > 2^20
  tcp_retransmission_ratio,    // retransmitted segments / total
  tcp_zero_window_ratio,       // zero window advertisements / total
  icmp_unreach_ratio,          // ICMP unreachable / total ICMP
  fragmented_ratio,            // fragmented IP packets / total
  overlapping_fragment,        // boolean: overlapping IP fragments
]
```

---

## 4. Pipeline: PCAP → Alert

```
Step 1: PCAP Acquisition
─────────────────────────
  network-monitor captures packets and streams them via gRPC:
    message FlowChunk {
      string flow_id = 1;
      string src_ip = 2;
      string dst_ip = 3;
      uint32 src_port = 4;
      uint32 dst_port = 5;
      string protocol = 6;
      repeated Packet packets = 7;  // 100-packet batches
    }

Step 2: Flow Assembly
─────────────────────
  PCAP ML Service reassembles packets into bidirectional flows
  (5-tuple key). Each flow is processed by 1 of N worker goroutines
  (consistent hashing on flow_id).

Step 3: Feature Extraction
──────────────────────────
  For each complete flow (or at 60-second timeout for long-lived flows):
    - Route to appropriate feature extractors based on protocol/port
    - Compute feature vectors for each applicable model

Step 4: Model Inference
───────────────────────
  For each applicable model:
    - Load ONNX model from in-memory registry
    - Run inference (batch enabled for efficiency)
    - Get anomaly score [0, 1]

Step 5: Threshold Check
───────────────────────
  If score > model_threshold:
    - Compute SHAP values for top-3 contributing features
    - Build alert payload
    - Write to pcap_ml_alerts (PG)
    - Publish {alert_id, flow_id, model, score} to Redis pcap:alerts

Step 6: Downstream Consumption
──────────────────────────────
  - siem-app consumes Redis alert → incident creation
  - Frontend polls GET /api/pcap-ml/alerts for real-time view
```

---

## 5. API Contracts

### 5.1 GET /api/pcap-ml/alerts

Returns recent PCAP ML detection alerts.

**Query Parameters:**

| Param | Type | Default | Description |
|---|---|---|---|
| `limit` | integer | 50 | Results per page |
| `offset` | integer | 0 | Pagination offset |
| `model` | string | — | Filter: `c2`, `dns`, `tls`, `anomaly` |
| `min_score` | float | 0.0 | Minimum anomaly score filter |
| `since` | ISO8601 | 24h ago | Start time for alert range |
| `until` | ISO8601 | now | End time |

**Response (200):**

```json
{
  "total": 234,
  "limit": 50,
  "offset": 0,
  "results": [
    {
      "alert_id": "pcap-c2-20260522-001",
      "model": "c2_beacon",
      "model_version": "v3",
      "score": 0.94,
      "threshold": 0.7,
      "flow_id": "fl_a1b2c3d4",
      "src_ip": "10.0.1.50",
      "dst_ip": "198.51.100.22",
      "dst_port": 8443,
      "protocol": "TCP",
      "started_at": "2026-05-22T11:00:00Z",
      "duration_sec": 342,
      "packet_count": 187,
      "top_features": [
        {"feature": "beacon_periodicity", "value": 0.94, "shap": 0.42},
        {"feature": "inter_arrival_std", "value": 0.08, "shap": 0.31},
        {"feature": "dst_geo_count", "value": 1, "shap": -0.18}
      ],
      "status": "new"
    }
  ]
}
```

### 5.2 GET /api/pcap-ml/models

Returns registered model versions and their status.

**Response (200):**

```json
{
  "models": [
    {
      "name": "c2_beacon",
      "algorithm": "random_forest",
      "active_version": "v3",
      "versions": [
        {"version": "v3", "status": "active", "trained_at": "2026-05-15T00:00:00Z", "accuracy": 0.97, "f1": 0.96, "threshold": 0.7},
        {"version": "v2", "status": "shadow", "trained_at": "2026-05-08T00:00:00Z", "accuracy": 0.94, "f1": 0.93, "threshold": 0.7},
        {"version": "v1", "status": "archived", "trained_at": "2026-05-01T00:00:00Z", "accuracy": 0.91, "f1": 0.90, "threshold": 0.7}
      ]
    }
  ]
}
```

### 5.3 POST /api/pcap-ml/models/{name}/deploy

Deploys a specific model version as active or shadow.

**Request:**

```json
{
  "version": "v4",
  "mode": "active"
}
```

**Response (200):**

```json
{
  "model": "c2_beacon",
  "version": "v4",
  "mode": "active",
  "deployed_at": "2026-05-22T12:00:00Z"
}
```

---

## 6. Database Schema

### 6.1 pcap_ml_alerts

```sql
CREATE TABLE pcap_ml_alerts (
    id              BIGSERIAL       PRIMARY KEY,
    alert_id        VARCHAR(128)    UNIQUE NOT NULL,
    tenant_id       VARCHAR(64)     NOT NULL,

    -- Model info
    model_name      VARCHAR(32)     NOT NULL,
    model_version   VARCHAR(16)     NOT NULL,

    -- Score
    score           REAL            NOT NULL,
    threshold       REAL            NOT NULL,

    -- Flow metadata
    flow_id         VARCHAR(128)    NOT NULL,
    src_ip          INET            NOT NULL,
    dst_ip          INET            NOT NULL,
    src_port        INTEGER         NOT NULL,
    dst_port        INTEGER         NOT NULL,
    protocol        VARCHAR(8)      NOT NULL,

    -- Timing
    started_at      TIMESTAMPTZ     NOT NULL,
    ended_at        TIMESTAMPTZ,
    duration_sec    INTEGER,
    packet_count    INTEGER,

    -- Features snapshot
    features        JSONB           NOT NULL,
    top_features    JSONB           NOT NULL,

    -- Status
    status          VARCHAR(16)     NOT NULL DEFAULT 'new',
        -- ENUM: 'new', 'reviewed', 'suppressed'

    -- Metadata
    created_at      TIMESTAMPTZ     NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ     NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_pcap_ml_alerts_ts ON pcap_ml_alerts (tenant_id, created_at DESC);
CREATE INDEX idx_pcap_ml_alerts_model ON pcap_ml_alerts (model_name, score DESC);
CREATE INDEX idx_pcap_ml_alerts_flow ON pcap_ml_alerts (flow_id);
```

### 6.2 model_registry

```sql
CREATE TABLE model_registry (
    id              BIGSERIAL       PRIMARY KEY,
    model_name      VARCHAR(32)     NOT NULL,
    version         VARCHAR(16)     NOT NULL,
    algorithm       VARCHAR(32)     NOT NULL,
    status          VARCHAR(16)     NOT NULL DEFAULT 'staging',
        -- ENUM: 'staging', 'shadow', 'active', 'archived'
    file_path       VARCHAR(256)    NOT NULL,
    file_hash       VARCHAR(64)     NOT NULL,
    onnx_opset      INTEGER,
    threshold       REAL            NOT NULL DEFAULT 0.7,
    metrics         JSONB,
    trained_at      TIMESTAMPTZ     NOT NULL,
    deployed_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ     NOT NULL DEFAULT NOW(),

    UNIQUE (model_name, version)
);

CREATE INDEX idx_model_registry_active ON model_registry (model_name) WHERE status = 'active';
```

---

## 7. Frontend Design

### 7.1 PCAP ML Alerts Page (/pcap-ml/alerts)

```
┌────────────────────────────────────────────────────────────────────────────────┐
│  threatPulse  │  Incidents  │  Network  │  PCAP ML  │  Models     [user]       │
├────────────────────────────────────────────────────────────────────────────────┤
│                                                                                │
│  ┌─────────────────────────────────────────────────────────────────────────┐   │
│  │  Custom ML on PCAPs — Detection Alerts                                   │   │
│  │                                                                           │   │
│  │  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────────┐   │   │
│  │  │  234     │ │  89      │ │  67      │ │  42      │ │  36          │   │   │
│  │  │ Total    │ │ C2 Beacon│ │ DNS Tun  │ │ TLS FP   │ │ Protocol Anom│   │   │
│  │  │ Alerts   │ │ Alerts   │ │ Alerts   │ │ Alerts   │ │ Alerts       │   │   │
│  │  └──────────┘ └──────────┘ └──────────┘ └──────────┘ └──────────────┘   │   │
│  │                                                                           │   │
│  │  ┌──────────────────────────────────────────────────────────────────┐   │   │
│  │  │  Filters:  [Model ▼]  [Min Score]  [▼ Since: Last 24h]  [Refresh]│   │   │
│  │  └──────────────────────────────────────────────────────────────────┘   │   │
│  │                                                                           │   │
│  │  ┌──────────────────────────────────────────────────────────────────┐   │   │
│  │  │  Score │ Model     │ Source → Dest        │ Port │ Duration │    │   │   │
│  │  │────────┼───────────┼──────────────────────┼──────┼─────────┤    │   │   │
│  │  │ 🔴 0.94│ C2 Beacon │ 10.0.1.50 → 198...  │ 8443 │ 342s    │    │   │   │
│  │  │ 🔴 0.91│ DNS Tunnel│ 10.0.1.50 → 8.8...   │ 53   │ 1800s   │    │   │   │
│  │  │ 🟠 0.82│ TLS FP    │ 10.0.2.10 → 203...  │ 443  │ 12s     │    │   │   │
│  │  │ 🟠 0.78│ Protocol  │ 10.0.1.50 → 192...  │ 22   │ 5s      │    │   │   │
│  │  │ 🟡 0.72│ DNS Tunnel│ 10.0.3.20 → 1.1...   │ 53   │ 3600s   │   │   │   │
│  │  └──────────────────────────────────────────────────────────────────┘   │   │
│  │                                                                           │   │
│  │  [< Prev]  Page 1 of 5  [Next >]                                         │   │
│  │                                                                           │   │
│  │  ┌──────────────────────────────────────────────────────────────────┐   │   │
│  │  │  Alert Detail: C2 Beacon — fl_a1b2c3d4                            │   │   │
│  │  │                                                                     │   │   │
│  │  │  Model: C2 Beacon v3  |  Score: 0.94  |  Threshold: 0.7            │   │   │
│  │  │  Flow: 10.0.1.50:49152 → 198.51.100.22:8443 (TCP)                  │   │   │
│  │  │  Duration: 342s  |  Packets: 187                                    │   │   │
│  │  │                                                                     │   │   │
│  │  │  Top Contributing Features:                                         │   │   │
│  │  │  ┌──────────────────────────────────────────────────────┐         │   │   │
│  │  │  │ beacon_periodicity  ━━━━━━━━━━━━━━━━━━━━━━━━ 0.94    │ +0.42   │   │   │
│  │  │  │ inter_arrival_std   ━━━━━━━━━━━━ 0.08                │ +0.31   │   │   │
│  │  │  │ dst_geo_count       ━━━━━ 1                          │ -0.18   │   │   │
│  │  │  └──────────────────────────────────────────────────────┘         │   │   │
│  │  │                                                                     │   │   │
│  │  │  [Suppress]  [Create Incident]  [Show Raw Features]                 │   │   │
│  │  └──────────────────────────────────────────────────────────────────┘   │   │
│  └─────────────────────────────────────────────────────────────────────────┘   │
└────────────────────────────────────────────────────────────────────────────────┘
```

**Behavior:**
- Stats cards show alert counts per model for selected time range
- Score column color: 🔴 ≥0.9, 🟠 0.8–0.9, 🟡 0.7–0.8
- Clicking a row opens the alert detail panel below the table
- Detail panel shows SHAP feature contributions as horizontal bar chart
- "Create Incident" button promotes alert to incident via API call
- "Suppress" button marks alert as suppressed (quiet for 24h)

---

## 8. File Manifest

```
backend/pcap-ml-service/
├── cmd/
│   ├── server/
│   │   └── main.go                          # HTTP server entrypoint
│   └── trainer/
│       └── main.py                          # Training pipeline (Python)
├── internal/
│   ├── config/
│   │   └── config.go                        # Service configuration
│   ├── consumer/
│   │   ├── grpc.go                          # gRPC stream consumer
│   │   └── file_watcher.go                  # PCAP file watcher
│   ├── flow/
│   │   ├── assembler.go                     # Flow assembly (5-tuple)
│   │   └── assembler_test.go
│   ├── features/
│   │   ├── c2.go                            # C2 beacon features
│   │   ├── dns.go                           # DNS tunneling features
│   │   ├── tls.go                           # TLS fingerprint features
│   │   ├── protocol_anomaly.go              # Protocol anomaly features
│   │   └── features_test.go
│   ├── model/
│   │   ├── registry.go                      # Model registry (ONNX runtime)
│   │   ├── c2_model.go                      # C2 model inference
│   │   ├── dns_model.go                     # DNS model inference
│   │   ├── tls_model.go                     # TLS model inference
│   │   ├── anomaly_model.go                 # Anomaly model inference
│   │   └── registry_test.go
│   ├── alert/
│   │   ├── generator.go                     # Alert creation + threshold check
│   │   ├── suppressor.go                    # Alert suppression logic
│   │   └── publisher.go                     # Redis publish
│   ├── api/
│   │   ├── handler.go                       # HTTP handler registration
│   │   ├── alerts.go                        # GET /alerts
│   │   ├── models.go                        # GET /models, POST /models/deploy
│   │   └── middleware.go                    # Auth, logging, rate limiting
│   ├── db/
│   │   ├── postgres.go                      # PostgreSQL connection
│   │   ├── alerts.go                        # CRUD for pcap_ml_alerts
│   │   ├── models.go                        # CRUD for model_registry
│   │   └── migrations/
│   │       └── 001_initial.sql              # Schema migration
│   └── pipeline/
│       └── pipeline.go                      # End-to-end pipeline orchestrator
├── training/
│   ├── requirements.txt
│   ├── train_c2.py                          # Random Forest training script
│   ├── train_dns.py                         # Isolation Forest training script
│   ├── train_tls.py                         # kNN training script
│   ├── feature_sets.py                      # Shared feature definitions
│   ├── evaluate.py                          # Model evaluation + metrics
│   └── export_onnx.py                       # Export trained models to ONNX
├── Dockerfile
└── deploy/
    └── kustomization.yaml

frontend/
├── src/
│   ├── pages/
│   │   └── PcapMlAlerts.vue                # PCAP ML alerts page
│   ├── components/
│   │   ├── ModelAlertTable.vue              # Alert listing table
│   │   ├── AlertDetailPanel.vue             # Alert detail sidebar/panel
│   │   ├── ShapFeatureChart.vue             # SHAP contribution bars
│   │   └── ModelVersionSelector.vue         # Model version management
│   ├── api/
│   │   └── pcap_ml.ts                       # API client
│   └── stores/
│       └── pcap_ml.ts                       # Pinia store
```

---

## 9. Implementation Phases

### Phase 1 — PCAP Ingestion + Feature Extraction (Week 1–2)
- gRPC stream consumer from network-monitor
- Flow assembly (5-tuple)
- C2 beacon feature extractor
- DNS tunneling feature extractor
- TLS fingerprint feature extractor
- Protocol anomaly feature extractor
- Unit tests for each extractor
- **Deliverable:** Features computed from live PCAPs, stored to PG

### Phase 2 — Model Training (Week 2–3)
- Training pipeline (Python): labeled PCAP datasets
- C2 beacon: Random Forest
- DNS tunneling: Isolation Forest
- TLS fingerprinting: kNN
- Protocol anomaly: rule + statistical
- ONNX export
- **Deliverable:** 4 trained models in ONNX format, registered in model_registry

### Phase 3 — Inference + Alerting (Week 3–4)
- ONNX Runtime integration in Go service
- Model registry (load/unload/swap versions)
- Inference pipeline for each model
- Threshold-based alert generation
- SHAP computation for top features
- Redis alert publication
- **Deliverable:** End-to-end PCAP → alert pipeline operational

### Phase 4 — API + Frontend (Week 4–5)
- GET /api/pcap-ml/alerts with filtering
- GET /api/pcap-ml/models with version management
- Frontend alerts page with table, detail panel, SHAP visualization
- **Deliverable:** Full frontend integration

---

## 10. Testing Strategy

| Layer | Type | Scope |
|---|---|---|
| **Unit** | Go test | Feature extraction functions, flow assembly, threshold logic |
| **Model** | Python pytest | Training scripts, feature engineering, model accuracy thresholds (F1 > 0.9) |
| **Integration** | Go test with test DB | Pipeline end-to-end with synthetic PCAPs, API responses |
| **ONNX** | Cross-language | Compare Go ONNX inference output vs Python scikit-learn output (bit-exact within tolerance) |
| **E2E** | Playwright | Frontend alert rendering, filtering, detail panel expand/collapse |
| **Performance** | k6 | Alert query endpoint with 50/200/500 concurrent users, P95 < 300ms |
