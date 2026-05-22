# 09 — CSPM (Cloud Security Posture Management)

- **Impact:** ★★★
- **Effort:** 3/5
- **Risk:** 🟡 Medium (multi-cloud API rate limits, credential management, remediation safety)
- **New microservice:** `backend/cspm-service/`
- **Depends on:** asset-inventory, vuln-scanner, network-monitor, threat-intel service

---

## 1. Overview

The **CSPM engine** continuously assesses cloud infrastructure across AWS, Azure, and GCP against 40+ security checks per provider. It correlates findings with vulnerability scan results, network telemetry, and threat intelligence to prioritize risks, and provides an auto-remediation engine with configurable safety levels.

### 1.1 Key Design Goals

- **Multi-cloud coverage** with provider-specific check implementations behind a common interface
- **Finding correlator** that fuses CSPM findings with vulns, network exposure, and threat intel into a composite risk score
- **Auto-remediation** with 4 safety levels (monitor, suggest, semi-auto, full-auto)
- **Delta-only scanning** using cloud resource change events (AWS Config, Azure Resource Graph, GCP Asset Inventory)

### 1.2 Scope

| Scope | Description |
|---|---|
| **In scope** | Cloud connector (AWS/Azure/GCP), 40+ checks per provider, correlation engine, remediation engine, API layer, findings frontend |
| **Out of scope** | Cloud resource provisioning, IAM policy creation, cross-cloud orchestration, compliance framework mapping (CIS/ISO templates are future) |

### 1.3 Dependencies

| Dependency | Purpose |
|---|---|
| **AWS SDK** | EC2, S3, IAM, Config, SecurityHub, GuardDuty APIs |
| **Azure SDK** | Resource Graph, Security Center, RBAC, Storage, Network APIs |
| **GCP SDK** | Asset Inventory, Cloud Security Command Center, IAM, GCS, GKE APIs |
| **PostgreSQL** | Findings store, check definitions, remediation logs |
| **Redis** | Scan queue, rate-limit tokens, result cache |
| **asset-inventory** | Cloud resource reference data |
| **vuln-scanner** | CVEs linked to cloud resources (e.g., ECR images, GCR) |
| **network-monitor** | Network exposure data (public IPs, open ports) |

---

## 2. Architecture

```
┌──────────────────────────────────────────────────────────────────────────────────────┐
│                              CLOUD CONNECTOR LAYER                                      │
│                                                                                        │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐                             │
│  │  AWS Scanner  │    │  Azure        │    │  GCP Scanner  │                            │
│  │               │    │  Scanner      │    │               │                            │
│  │  • EC2        │    │               │    │  • GCE        │                            │
│  │  • S3         │    │  • VMs        │    │  • GCS        │                            │
│  │  • IAM        │    │  • Storage    │    │  • IAM        │                            │
│  │  • RDS        │    │  • RBAC       │    │  • GKE        │                            │
│  │  • Lambda     │    │  • NSGs       │    │  • Cloud SQL  │                            │
│  │  • VPC        │    │  • Key Vault  │    │  • VPC        │                            │
│  │  • Config     │    │  • SQL DB     │    │  • KMS        │                            │
│  └──────┬───────┘    └──────┬───────┘    └──────┬───────┘                             │
│         │                  │                    │                                       │
│         ▼                  ▼                    ▼                                       │
│  ┌──────────────────────────────────────────────────────────────────────────────┐     │
│  │  Check Executor                                                               │     │
│  │                                                                               │     │
│  │  For each enabled check:                                                      │     │
│  │    - Load check definition (name, category, severity, remediation)             │     │
│  │    - Execute provider-specific check logic                                     │     │
│  │    - Return CheckResult: {passed, failed, skipped, error}                      │     │
│  │    - If failed: capture resource_id, finding details, evidence                 │     │
│  │                                                                               │     │
│  │  ┌─────────────────────────────────────────────────────────────────────────┐ │     │
│  │  │  Example checks per provider:                                            │ │     │
│  │  │    AWS: s3_public_access, iam_root_mfa, ec2_ssh_open, rds_public,        │ │     │
│  │  │         kms_key_rotation, lambda_vpc_runtime, cloudtrail_enabled,         │ │     │
│  │  │         guardduty_enabled, security_group_any_0.0.0.0/0                   │ │     │
│  │  │    Azure: nsg_open_management, storage_public_access, keyvault_firewall,  │ │     │
│  │  │          rbac_owner_count, sql_auditing, disk_encryption,                 │ │     │
│  │  │          network_watcher_enabled, defender_for_cloud_enabled              │ │     │
│  │  │    GCP: bucket_public_access, iam_service_account_keys, gke_cluster_nodepool│   │
│  │  │          vpc_firewall_open, cloud_sql_ssl, kms_key_rotation,              │ │     │
│  │  │          oslogin_enabled, shielded_vm_enabled                             │ │     │
│  │  └─────────────────────────────────────────────────────────────────────────┘ │     │
│  └──────────────────────────────────┬────────────────────────────────────────────┘     │
└─────────────────────────────────────┼──────────────────────────────────────────────────┘
                                      │
                                      ▼
┌──────────────────────────────────────────────────────────────────────────────────────┐
│                              FINDING CORRELATOR                                         │
│                                                                                        │
│  ┌──────────────────────────────────────────────────────────────────────────────┐     │
│  │  For each failed check finding:                                                  │     │
│  │                                                                                 │     │
│  │    composite_risk = base_severity                                                │     │
│  │      + vuln_bonus (if CVE exists on resource: +2)                               │     │
│  │      + network_bonus (if publicly exposed: +1.5)                                │     │
│  │      + threat_bonus (if threat intel matches: +2.5)                             │     │
│  │      - compensating_control_bonus (if control exists: -1.0)                     │     │
│  │                                                                                 │     │
│  │    composite_risk = clamp(composite_risk, 1, 10)                                │     │
│  │    composite_level = {>=8: critical, >=6: high, >=4: medium, else: low}         │     │
│  │                                                                                 │     │
│  │  Output: cspm_findings table row with composite scores                          │     │
│  │  Publish to Redis: cspm:findings:new                                            │     │
│  └──────────────────────────────────┬──────────────────────────────────────────────┘     │
└─────────────────────────────────────┼──────────────────────────────────────────────────┘
                                      │
                                      ▼
┌──────────────────────────────────────────────────────────────────────────────────────┐
│                              REMEDIATION ENGINE                                         │
│                                                                                        │
│  ┌──────────────────────────────────────────────────────────────────────────────┐     │
│  │  Safety Level: monitor | suggest | semi-auto | full-auto                        │     │
│  │                                                                                 │     │
│  │  monitor:      Log finding only, no action                                       │     │
│  │  suggest:      Log finding + create remedation suggestion                        │     │
│  │  semi-auto:    Log finding + auto-remediate low/medium, suggest high/critical    │     │
│  │  full-auto:    Log finding + auto-remediate everything (with rollback snapshot)   │     │
│  │                                                                                 │     │
│  │  ┌──────────────────────────────────────────────────────────────────────────┐  │     │
│  │  │  Remediation actions per check:                                           │  │     │
│  │  │    AWS: s3_public_access → apply bucket ACL policy                        │  │     │
│  │  │    AWS: ec2_ssh_open → revoke security group ingress rule                 │  │     │
│  │  │    AWS: iam_root_mfa → attach MFA device (alert only)                    │  │     │
│  │  │    Azure: nsg_open_management → remove NSG rule                          │  │     │
│  │  │    Azure: storage_public_access → disable anonymous access                │  │     │
│  │  │    GCP: bucket_public_access → remove allUsers/allAuthenticatedUsers     │  │     │
│  │  │    GCP: vpc_firewall_open → delete firewall rule                         │  │     │
│  │  └──────────────────────────────────────────────────────────────────────────┘  │     │
│  │                                                                                 │     │
│  │  ┌──────────────────────────────────────────────────────────────────────────┐  │     │
│  │  │  Rollback capability:                                                      │  │     │
│  │  │    - Before each remediation, snapshot the resource state                   │  │     │
│  │  │    - Store snapshot in remediation_logs.undo_actions JSONB                 │  │     │
│  │  │    - POST /api/cspm/remediations/{id}/rollback → replay undo actions       │  │     │
│  │  └──────────────────────────────────────────────────────────────────────────┘  │     │
│  └──────────────────────────────────┬──────────────────────────────────────────────┘     │
└─────────────────────────────────────┼──────────────────────────────────────────────────┘
                                      │
                                      ▼
                                     API
                    ┌─────────────────────────────────────┐
                    │  GET /api/cspm/findings              │
                    │  GET /api/cspm/findings/{id}         │
                    │  GET /api/cspm/remediations          │
                    │  POST /api/cspm/remediations/{id}/   │
                    │       rollback                       │
                    │  POST /api/cspm/scan                 │
                    │  GET /api/cspm/checks                │
                    │  GET /api/cspm/summary               │
                    └─────────────────────────────────────┘
```

## 3. Data Flow

```
Step 1: Scan Trigger (scheduled every 6h or on-demand)
────────────────────────────────────────────────────
  POST /api/cspm/scan
  → Check Executor loads all enabled checks for the tenant's connected clouds
  → For each check, invokes provider-specific implementation

Step 2: Check Execution
───────────────────────
  Example: AWS S3 Public Access check
    - List all S3 buckets via ListBuckets API
    - For each bucket, call GetBucketAcl + GetBucketPolicy
    - Check if any grantee is "AllUsers" or "AuthenticatedUsers"
    - Check if bucket policy has Effect:Allow + Principal:*
    - If public → finding with resource_arn, details, evidence

Step 3: Finding Correlation
───────────────────────────
  For each failed finding:
    - Query vuln-scanner for CVEs on this resource
    - Query network-monitor for public exposure data
    - Query threat-intel for matching campaigns
    - Compute composite_risk score
    - Write to cspm_findings table

Step 4: Remediation Evaluation
──────────────────────────────
  For each finding with composite_risk >= configurable threshold:
    - Check safety level setting
    - If auto-remediable: snapshot resource, execute remediation, log result
    - If suggested: create remediation_suggestion record

Step 5: Frontend Refresh
────────────────────────
  Frontend polls GET /api/cspm/findings and GET /api/cspm/summary
  Displays findings table, stats cards, remediation actions
```

---

## 4. API Contracts

### 4.1 GET /api/cspm/findings

Returns CSPM findings with optional filters.

**Query Parameters:**

| Param | Type | Default | Description |
|---|---|---|---|
| `provider` | string | — | `aws`, `azure`, `gcp` |
| `severity` | string | — | `critical`, `high`, `medium`, `low` |
| `status` | string | `open` | `open`, `remediated`, `suppressed`, `all` |
| `check_name` | string | — | Filter by specific check |
| `resource_id` | string | — | Filter by cloud resource ID |
| `limit` | integer | 50 | Results per page |
| `offset` | integer | 0 | Pagination offset |

**Response (200):**

```json
{
  "total": 312,
  "limit": 50,
  "offset": 0,
  "results": [
    {
      "finding_id": "cspm-aws-001",
      "provider": "aws",
      "check_name": "s3_public_access",
      "check_category": "storage",
      "severity": "critical",
      "composite_risk": 9.2,
      "resource_id": "arn:aws:s3:::hr-data-prod",
      "resource_type": "s3_bucket",
      "region": "us-east-1",
      "account_id": "123456789012",
      "details": "Bucket hr-data-prod has AllUsers read access via bucket ACL",
      "evidence": {
        "acl_grants": [{"grantee": "AllUsers", "permission": "READ"}],
        "public_policy": false
      },
      "correlated": {
        "vulns": [],
        "network_exposure": true,
        "threat_signals": []
      },
      "status": "open",
      "remediation": "aws s3api put-bucket-acl --bucket hr-data-prod --acl private",
      "auto_remediable": true,
      "created_at": "2026-05-22T06:00:00Z",
      "updated_at": "2026-05-22T06:00:00Z"
    }
  ]
}
```

### 4.2 POST /api/cspm/scan

Triggers an on-demand CSPM scan.

**Request:**

```json
{
  "provider": "all",
  "checks": ["s3_public_access", "iam_root_mfa"],
  "resource_ids": ["arn:aws:s3:::hr-data-prod"]
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `provider` | string | N | `aws`, `azure`, `gcp`, `all` (default `all`) |
| `checks` | array[string] | N | Specific checks to run (default: all enabled) |
| `resource_ids` | array[string] | N | Specific resources to scan (default: all) |

**Response (202):**

```json
{
  "scan_id": "scan_01J2XYZ...",
  "status": "in_progress",
  "providers": ["aws", "azure", "gcp"],
  "checks_count": 125,
  "estimated_duration_sec": 120,
  "created_at": "2026-05-22T12:00:00Z"
}
```

### 4.3 GET /api/cspm/summary

Aggregate statistics for the dashboard.

**Response (200):**

```json
{
  "total_findings": 312,
  "by_severity": {"critical": 18, "high": 47, "medium": 98, "low": 149},
  "by_provider": {"aws": 142, "azure": 98, "gcp": 72},
  "by_status": {"open": 267, "remediated": 32, "suppressed": 13},
  "by_category": {
    "storage": 45,
    "iam": 78,
    "networking": 89,
    "compute": 52,
    "logging": 32,
    "encryption": 16
  },
  "remediation_rate": 0.42,
  "mean_remediation_time_hours": 48,
  "top_checks_failed": [
    {"check_name": "ec2_ssh_open", "count": 34},
    {"check_name": "s3_public_access", "count": 22},
    {"check_name": "iam_root_mfa", "count": 18}
  ],
  "last_scan": "2026-05-22T06:00:00Z",
  "next_scan": "2026-05-22T12:00:00Z"
}
```

### 4.4 POST /api/cspm/remediations/{id}/rollback

Rolls back an auto-remediation action.

**Response (200):**

```json
{
  "remediation_id": "rem_01J2XYZ...",
  "finding_id": "cspm-aws-001",
  "status": "rolled_back",
  "undo_actions": [
    {
      "action": "restore_bucket_acl",
      "resource": "arn:aws:s3:::hr-data-prod",
      "previous_state": {"acl": "public-read"},
      "current_state": {"acl": "private"},
      "timestamp": "2026-05-22T12:05:00Z"
    }
  ],
  "rolled_back_at": "2026-05-22T12:10:00Z"
}
```

### 4.5 GET /api/cspm/checks

Returns the catalog of available checks.

**Response (200):**

```json
{
  "total": 128,
  "checks": [
    {
      "name": "s3_public_access",
      "provider": "aws",
      "category": "storage",
      "severity": "critical",
      "description": "Checks if S3 buckets allow public access via ACL or bucket policy",
      "remediation_steps": "Remove all ACL grants to AllUsers/AuthenticatedUsers; block public access via BlockPublicAccess settings",
      "auto_remediable": true,
      "remediation_cli": "aws s3api put-bucket-acl --bucket ${BUCKET} --acl private",
      "enabled": true,
      "scan_interval_hours": 6
    }
  ]
}
```

---

## 5. Database Schema

### 5.1 cspm_findings

```sql
CREATE TABLE cspm_findings (
    id                BIGSERIAL       PRIMARY KEY,
    finding_id        VARCHAR(128)    UNIQUE NOT NULL,
    tenant_id         VARCHAR(64)     NOT NULL,
    scan_id           VARCHAR(64)     NOT NULL,

    -- Check metadata
    provider          VARCHAR(8)      NOT NULL,
    check_name        VARCHAR(128)    NOT NULL,
    check_category    VARCHAR(64)     NOT NULL,
    check_severity    VARCHAR(16)     NOT NULL,

    -- Risk
    composite_risk    REAL            NOT NULL,
    composite_level   VARCHAR(16)     NOT NULL,
    base_severity     REAL            NOT NULL,
    vuln_bonus        REAL            NOT NULL DEFAULT 0,
    network_bonus     REAL            NOT NULL DEFAULT 0,
    threat_bonus      REAL            NOT NULL DEFAULT 0,
    control_penalty   REAL            NOT NULL DEFAULT 0,

    -- Resource
    resource_id       TEXT            NOT NULL,
    resource_type     VARCHAR(64)     NOT NULL,
    region            VARCHAR(64),
    account_id        VARCHAR(32),

    -- Details
    details           TEXT            NOT NULL,
    evidence          JSONB           NOT NULL,
    correlated        JSONB           NOT NULL DEFAULT '{}',

    -- Status
    status            VARCHAR(16)     NOT NULL DEFAULT 'open',
        -- ENUM: 'open', 'remediated', 'suppressed'

    -- Remediation
    remediation       TEXT,
    auto_remediable   BOOLEAN         NOT NULL DEFAULT false,
    remediation_id    VARCHAR(128),

    -- Timing
    first_seen        TIMESTAMPTZ     NOT NULL DEFAULT NOW(),
    created_at        TIMESTAMPTZ     NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ     NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_cspm_findings_tenant ON cspm_findings (tenant_id, composite_risk DESC);
CREATE INDEX idx_cspm_findings_status ON cspm_findings (status, created_at DESC);
CREATE INDEX idx_cspm_findings_check ON cspm_findings (check_name, composite_risk DESC);
CREATE INDEX idx_cspm_findings_resource ON cspm_findings (resource_id);
```

### 5.2 cspm_remediations

```sql
CREATE TABLE cspm_remediations (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    remediation_id    VARCHAR(128)    UNIQUE NOT NULL,
    tenant_id         VARCHAR(64)     NOT NULL,
    finding_id        VARCHAR(128)    NOT NULL,

    -- Remediation details
    check_name        VARCHAR(128)    NOT NULL,
    resource_id       TEXT            NOT NULL,
    action            TEXT            NOT NULL,
    safety_level      VARCHAR(16)     NOT NULL,

    -- State
    status            VARCHAR(16)     NOT NULL DEFAULT 'pending',
        -- ENUM: 'pending', 'executing', 'completed', 'failed', 'rolled_back'
    snapshot_before   JSONB           NOT NULL,
    snapshot_after    JSONB,
    error_message     TEXT,
    undo_actions      JSONB,

    -- Timing
    executed_at       TIMESTAMPTZ,
    completed_at      TIMESTAMPTZ,
    rolled_back_at    TIMESTAMPTZ,
    created_at        TIMESTAMPTZ     NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ     NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_cspm_remediations_finding ON cspm_remediations (finding_id);
CREATE INDEX idx_cspm_remediations_status ON cspm_remediations (status);
```

### 5.3 cspm_check_definitions

```sql
CREATE TABLE cspm_check_definitions (
    id                BIGSERIAL       PRIMARY KEY,
    check_name        VARCHAR(128)    NOT NULL,
    provider          VARCHAR(8)      NOT NULL,
    category          VARCHAR(64)     NOT NULL,
    severity          VARCHAR(16)     NOT NULL,
    description       TEXT            NOT NULL,
    remediation_steps TEXT            NOT NULL,
    auto_remediable   BOOLEAN         NOT NULL DEFAULT false,
    remediation_cli   TEXT,
    enabled           BOOLEAN         NOT NULL DEFAULT true,
    scan_interval_h   INTEGER         NOT NULL DEFAULT 6,
    created_at        TIMESTAMPTZ     NOT NULL DEFAULT NOW(),

    UNIQUE (check_name, provider)
);
```

---

## 6. Frontend Design

### 6.1 CSPM Findings Page (/cspm)

```
┌────────────────────────────────────────────────────────────────────────────────┐
│  threatPulse  │  Incidents  │  CSPM  │  Remediations         [user]            │
├────────────────────────────────────────────────────────────────────────────────┤
│                                                                                │
│  ┌─────────────────────────────────────────────────────────────────────────┐   │
│  │  Cloud Security Posture Management — Findings                            │   │
│  │                                                                           │   │
│  │  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────────┐   │   │
│  │  │  312     │ │  18      │ │  42%     │ │  142     │ │  48h         │   │   │
│  │  │ Total    │ │ Critical │ │ Rem      │ │ AWS      │ │ Mean TTR     │   │   │
│  │  └──────────┘ └──────────┘ └──────────┘ └──────────┘ └──────────────┘   │   │
│  │                                                                           │   │
│  │  ┌──────────────────────────────────────────────────────────────────┐   │   │
│  │  │  [All Providers ▼]  [All Severities ▼]  [Open]  [Search...]      │   │   │
│  │  │  [Scan Now]  [Configure Safety Level: Suggest ▼]                  │   │   │
│  │  └──────────────────────────────────────────────────────────────────┘   │   │
│  │                                                                           │   │
│  │  ┌──────────────────────────────────────────────────────────────────┐   │   │
│  │  │  Risk │ Provider │ Check           │ Resource          │ Rem │    │   │   │
│  │  │───────┼─────────┼─────────────────┼──────────────────┼─────┤    │   │   │
│  │  │ 🔴 9.2│ AWS     │ s3_public_access│ hr-data-prod     │ Auto│    │   │   │
│  │  │ 🔴 8.9│ GCP     │ bucket_public   │ logs-prod        │ Auto│    │   │   │
│  │  │ 🔴 8.7│ Azure   │ nsg_open_mgmt   │ vnet-prod-sg     │ Auto│    │   │   │
│  │  │ 🟠 7.8│ AWS     │ ec2_ssh_open    │ i-0a1b2c3d       │ Sugg│    │   │   │
│  │  │ 🟠 7.3│ AWS     │ iam_root_mfa    │ root             │ N/A │    │   │   │
│  │  │ 🟠 6.9│ GCP     │ iam_svc_key     │ svc-deployer     │ Sugg│    │   │   │
│  │  └──────────────────────────────────────────────────────────────────┘   │   │
│  │                                                                           │   │
│  │  [< Prev]  Page 1 of 7  [Next >]                                         │   │
│  │                                                                           │   │
│  │  ┌──────────────────────────────────────────────────────────────────┐   │   │
│  │  │  Finding Detail: s3_public_access — hr-data-prod                   │   │   │
│  │  │                                                                     │   │   │
│  │  │  Composite Risk: 9.2 (Critical)                                     │   │   │
│  │  │  ├─ Base: 8.0 │ Network: +1.5 │ Vuln: +0 │ Threat: +0 │ Ctrl: -0.3│   │   │
│  │  │                                                                     │   │   │
│  │  │  Resource: arn:aws:s3:::hr-data-prod                                │   │   │
│  │  │  Region: us-east-1 | Account: 123456789012                          │   │   │
│  │  │                                                                     │   │   │
│  │  │  Remediation: aws s3api put-bucket-acl --bucket hr-data-prod        │   │   │
│  │  │               --acl private                                         │   │   │
│  │  │                                                                     │   │   │
│  │  │  [Auto-Remediate]  [Suppress]  [Create Incident]  [View Logs]       │   │   │
│  │  └──────────────────────────────────────────────────────────────────┘   │   │
│  └─────────────────────────────────────────────────────────────────────────┘   │
└────────────────────────────────────────────────────────────────────────────────┘
```

**Behavior:**
- Stats cards show totals, critical count, remediation rate, per-provider breakdown, mean time-to-remediate
- "Scan Now" triggers `POST /api/cspm/scan` with loading state
- Risk color: 🔴 critical (≥8), 🟠 high (6–8), 🟡 medium (4–6), 🟢 low (<4)
- "Rem" column: "Auto" = auto-remediated, "Sugg" = suggestion pending, "N/A" = not auto-remediable
- Clicking a row opens detail panel below
- Detail panel shows composite risk breakdown bar, resource info, remediation CLI command
- "Auto-Remediate" button (only on non-remediated findings) triggers remediation with confirmation dialog

---

## 7. File Manifest

```
backend/cspm-service/
├── cmd/
│   └── server/
│       └── main.go
├── internal/
│   ├── config/
│   │   └── config.go
│   ├── scanner/
│   │   ├── scanner.go                        # Scan orchestrator
│   │   ├── scheduler.go                      # Cron scheduler (every 6h)
│   │   ├── aws/
│   │   │   ├── client.go                     # AWS SDK session
│   │   │   └── checks/
│   │   │       ├── s3_public_access.go
│   │   │       ├── iam_root_mfa.go
│   │   │       ├── ec2_ssh_open.go
│   │   │       ├── rds_public.go
│   │   │       ├── kms_key_rotation.go
│   │   │       ├── cloudtrail_enabled.go
│   │   │       ├── guardduty_enabled.go
│   │   │       ├── security_group_open.go
│   │   │       └── checks_test.go
│   │   ├── azure/
│   │   │   ├── client.go
│   │   │   └── checks/
│   │   │       ├── nsg_open_management.go
│   │   │       ├── storage_public_access.go
│   │   │       ├── keyvault_firewall.go
│   │   │       ├── rbac_owner_count.go
│   │   │       ├── sql_auditing.go
│   │   │       └── disk_encryption.go
│   │   └── gcp/
│   │       ├── client.go
│   │       └── checks/
│   │           ├── bucket_public_access.go
│   │           ├── iam_service_account_keys.go
│   │           ├── gke_cluster_nodepool.go
│   │           ├── vpc_firewall_open.go
│   │           ├── cloud_sql_ssl.go
│   │           ├── kms_key_rotation.go
│   │           ├── oslogin_enabled.go
│   │           └── shielded_vm.go
│   ├── correlator/
│   │   ├── correlator.go                     # Finding correlation engine
│   │   ├── vuln_lookup.go                    # Query vuln-scanner
│   │   ├── network_lookup.go                  # Query network-monitor
│   │   └── threat_lookup.go                   # Query threat-intel
│   ├── remediation/
│   │   ├── engine.go                          # Remediation orchestrator
│   │   ├── safety_levels.go                   # Safety level enforcement
│   │   ├── executor.go                        # Cloud API remediation executor
│   │   ├── rollback.go                        # Rollback logic
│   │   └── executor_test.go
│   ├── api/
│   │   ├── handler.go
│   │   ├── findings.go                        # GET findings, GET findings/{id}
│   │   ├── scan.go                            # POST scan
│   │   ├── remediations.go                    # GET remediations, POST rollback
│   │   ├── checks.go                          # GET checks
│   │   └── summary.go                         # GET summary
│   ├── db/
│   │   ├── postgres.go
│   │   ├── findings.go
│   │   ├── remediations.go
│   │   ├── checks.go
│   │   └── migrations/
│   │       └── 001_initial.sql
│   └── check_registry/
│       └── registry.go                        # Dynamic check registration
├── Dockerfile
└── deploy/
    └── kustomization.yaml

frontend/
├── src/
│   ├── pages/
│   │   └── CspmFindings.vue                  # CSPM findings page
│   ├── components/
│   │   ├── FindingTable.vue                   # Findings listing table
│   │   ├── FindingDetailPanel.vue             # Finding detail view
│   │   ├── SummaryStatsCards.vue              # Stats cards
│   │   ├── RiskBreakdownBar.vue               # Composite risk component breakdown
│   │   └── RemediationWorkflow.vue            # Remediation trigger + confirmation
│   ├── api/
│   │   └── cspm.ts                            # API client
│   └── stores/
│       └── cspm.ts                            # Pinia store
```

---

## 8. Implementation Phases

### Phase 1 — AWS Scanner (Week 1)
- AWS SDK integration
- Check interface + registry
- 15 AWS checks: S3 public access, IAM root MFA, EC2 SSH open, RDS public, KMS rotation, CloudTrail, GuardDuty, SecurityGroup any/0, EBS encryption, Lambda VPC, RDS encryption, S3 versioning, S3 encryption, IAM password policy, VPC Flow Logs
- **Deliverable:** AWS scanning functional, findings in PostgreSQL

### Phase 2 — Azure + GCP (Week 2)
- Azure SDK integration + 15 checks
- GCP SDK integration + 15 checks
- **Deliverable:** All three clouds scannable

### Phase 3 — Correlation Engine (Week 3)
- Vuln-lookup integration
- Network exposure lookups
- Threat intel matching
- Composite risk scoring
- **Deliverable:** Findings include correlated risk scores

### Phase 4 — Remediation Engine (Week 3–4)
- Safety level implementation
- Remediation executor per check
- Rollback snapshot logic
- **Deliverable:** Auto-remediation operational for 30+ checks

### Phase 5 — Frontend (Week 4–5)
- Findings table with filtering/sorting
- Finding detail panel with risk breakdown
- Stats summary cards
- Remediation workflow UI
- **Deliverable:** Full CSPM frontend

---

## 9. Testing Strategy

| Layer | Type | Scope |
|---|---|---|
| **Unit** | Go test | Check logic (mocked cloud APIs), correlation formulas, remediation executor |
| **Integration** | Go test with test DB | Scan orchestration, finding persistence, remediation rollback |
| **Cloud** | Integration with sandbox | Real AWS/Azure/GCP accounts (limited scope, read-only checks) |
| **E2E** | Playwright | Frontend rendering, filtering, scan trigger, detail panel |
| **Security** | Review | Credential storage (Vault/K8s secrets), API rate limiting, least-privilege IAM for check execution |
