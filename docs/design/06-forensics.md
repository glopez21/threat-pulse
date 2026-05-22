# Automated Forensics Pipeline

| Metadata | Value |
|----------|-------|
| Status | Draft |
| Owner | SOC Platform Team |
| Impact | ★★★ |
| Effort | 4/5 |
| Risk | 🔴 High |
| Depends On | Docker, Volatility 3, YARA, CAPE sandbox, LiME, bulk_extractor |
| New Services | `backend/forensics-pipeline/` |

---

## 1. Overview

The **Automated Forensics Pipeline** ingests critical-severity alerts from the threatPulse detection engine and runs a fully automated, four-phase digital forensics workflow. When a `CRITICAL` alert fires, the pipeline acquires a memory snapshot, disk image, network capture, and live triage data from the affected endpoint; analyzes the artifacts with industry-standard forensic tools; correlates findings with the SIEM timeline and threat intelligence; and produces a structured forensic report with an LLM-generated executive summary.

**Goals**

- Reduce mean-time-to-forensic-report from hours to ~8 minutes per case.
- Capture volatile evidence before the endpoint is isolated or remediated.
- Normalize findings into a single evidence store so analysts can pivot between memory, disk, and network artifacts.
- Provide a defensible chain-of-custody record for every acquisition step.

**Non-Goals**

- Replace deep manual forensics for advanced persistent threats.
- Perform kernel-level rootkit detection beyond Volatility's plugin surface.
- Acquire evidence from air-gapped or offline hosts (agent must beacon to platform).

---

## 2. Architecture

```
                               ┌──────────────────────────────────────────────┐
                               │              threatPulse Platform              │
                               │  ┌──────────┐   ┌──────────┐   ┌──────────┐  │
                               │  │ Detection│   │   SIEM   │   │   Case   │  │
                               │  │  Engine  │   │ Timeline │   │   Mgt    │  │
                               │  └────┬─────┘   └──────────┘   └──────────┘  │
                               │       │                                       │
                               └───────┼───────────────────────────────────────┘
                                       │ CRITICAL alert (event payload)
                                       ▼
┌──────────────────────────────────────────────────────────────────────────────────┐
│                     🛡️  forensics-pipeline (Go microservice)                      │
│                                                                                  │
│  ┌──────────────────────────────────────────────────────────────────────────┐    │
│  │                         Orchestrator                                      │    │
│  │  ● Creates case record in evidence store                                 │    │
│  │  ● Generates chain-of-custody ID (COC-<UUID>)                            │    │
│  │  ● Kicks off Phase 1 → waits → Phase 2 → waits → Phase 3 → Phase 4      │    │
│  │  ● Heartbeat / progress updates to Redis pub/sub                        │    │
│  └─────────────┬────────────────────────────────────────────────────────────┘    │
│                │                                                                  │
│    ┌───────────┼───────────┬───────────────┬──────────────────┐                  │
│    ▼           ▼           ▼               ▼                  ▼                  │
│ ┌────────┐ ┌────────┐ ┌────────┐ ┌─────────────┐ ┌──────────────────────┐      │
│ │ Phase 1│ │ Phase 2│ │ Phase 3│ │  Phase 4    │ │   Evidence Store     │      │
│ │Acquire │ │Analyze │ │Correlat│ │  Report     │ │   (PostgreSQL + S3)  │      │
│ │        │ │        │ │        │ │             │ │                      │      │
│ │Docker  │ │Docker  │ │Docker  │ │ Go + LLM   │ │  ┌────┐ ┌────┐      │      │
│ │  job   │ │  job   │ │  job   │ │  client    │ │  │ S3 │ │ PG │      │      │
│ └───┬────┘ └───┬────┘ └───┬────┘ └──────┬──────┘ │  │raw │ │meta│      │      │
│     │          │          │              │        │  │art.│ │+   │      │      │
│     │          │          │              │        │  │    │ │coc │      │      │
│     │          │          │              │        │  └────┘ └────┘      │      │
│     └──────────┴──────────┴──────────────┴──────────┴──────────────────┘      │
└──────────────────────────────────────────────────────────────────────────────────┘
        │              │              │               │
        ▼              ▼              ▼               ▼
┌────────────┐ ┌────────────┐ ┌────────────┐ ┌────────────────┐
│ Endpoint   │ │  Docker    │ │ Threat     │ │  Analyst       │
│ (agent)    │ │  workers   │ │ Intel Feeds│ │  Dashboard    │
│            │ │            │ │            │ │                │
│ LiME, dd,  │ │ Volatility │ │ MISP, OTX, │ │  WebSocket     │
│ tcpdump,   │ │ YARA, CAPE │ │ VirusTotal │ │  live updates  │
│ triage     │ │ bulk_extr. │ │            │ │  /api/forensics │
└────────────┘ └────────────┘ └────────────┘ └────────────────┘
```

### 2.1 Container Topology

| Container | Image | Resources | Base |
|-----------|-------|-----------|------|
| `forensics-orchestrator` | `threatpulse/forensics-orch:latest` | 1 vCPU, 512 MB | `golang:1.22-alpine` |
| `phase-acquire` | `threatpulse/phase-acquire:latest` | 2 vCPU, 2 GB | `ubuntu:22.04` |
| `phase-analyze` | `threatpulse/phase-analyze:latest` | 4 vCPU, 8 GB | `ubuntu:22.04` + Volatility 3 + YARA |
| `phase-correlate` | `threatpulse/phase-correlate:latest` | 1 vCPU, 1 GB | `python:3.12-slim` |
| `phase-report` | `threatpulse/phase-report:latest` | 2 vCPU, 4 GB | `golang:1.22-alpine` + OpenAI SDK |

Each phase runs as an ephemeral Docker container with a temp volume mounted for evidence staging. On completion the container is destroyed.

### 2.2 Evidence Store Schema

```
┌─────────────────┐       ┌─────────────────────┐       ┌───────────────────┐
│   forensics_case │       │   acquisition_record │       │ forensic_finding  │
├─────────────────┤       ├─────────────────────┤       ├───────────────────┤
│ id UUID PK       │──1:N──│ id UUID PK           │──1:N──│ id UUID PK         │
│ alert_id UUID    │       │ case_id UUID FK      │       │ case_id UUID FK    │
│ status TEXT       │       │ phase INT             │       │ source TEXT         │
│ coc_id TEXT       │       │ artifact_type TEXT    │       │ plugin TEXT         │
│ target_host TEXT  │       │ file_path TEXT        │       │ severity TEXT       │
│ target_ip INET    │       │ hash_sha256 TEXT      │       │ title TEXT          │
│ started_at TS     │       │ size_bytes BIGINT     │       │ description TEXT    │
│ completed_at TS   │       │ collected_at TS       │       │ mitre_attack_id TEXT│
│ report_s3_key TEXT│       │ chain_of_custody JSONB│       │ raw_data JSONB      │
└─────────────────┘       └─────────────────────┘       │ created_at TS       │
                                                         └───────────────────┘
```

S3 bucket structure:
```
s3://threatpulse-forensics/
  └── cases/
      └── <case_id>/
          ├── phase-1-memory/
          │   ├── mem.dump                         (LiME)
          │   └── mem.dump.sha256
          ├── phase-1-disk/
          │   ├── disk.dd                           (dd)
          │   └── disk.dd.sha256
          ├── phase-1-network/
          │   ├── capture.pcap                      (tcpdump)
          │   └── capture.pcap.sha256
          ├── phase-1-triage/
          │   ├── process_list.json
          │   ├── network_connections.json
          │   ├── registry_sam.txt
          │   ├── registry_system.txt
          │   ├── registry_software.txt
          │   ├── event_logs.json
          │   └── autoruns.csv
          ├── phase-2-artifacts/
          │   ├── volatility_pslist.json
          │   ├── volatility_netscan.json
          │   ├── volatility_malfind.json
          │   ├── volatility_dlllist.json
          │   ├── volatility_handles.json
          │   ├── yara_matches.json
          │   ├── cape_report.json
          │   └── bulk_extractor_results/
          │       ├── creditcard.txt
          │       ├── email.txt
          │       └── url.txt
          └── phase-4-report/
              ├── executive_summary.md
              ├── technical_timeline.json
              ├── evidence_table.csv
              ├── chain_of_custody.pdf
              └── full_report.pdf
```

---

## 3. Data Flow — Full Forensics Case

### Phase 1 — Acquire (target endpoint, ~120 s timeout)

The orchestrator sends a signed acquisition manifest to the endpoint agent via the existing WebSocket control channel. The agent executes the following **in order**, streaming progress back as `phase:1, step:x/11`.

| # | Command / Action | Artifact | Purpose |
|---|-----------------|----------|---------|
| 1 | `sudo lime-`format` mem.dump` | Raw memory image | Capture RAM before anything changes |
| 2 | `sha256sum mem.dump > mem.dump.sha256` | Integrity hash | Chain of custody |
| 3 | `sudo dd if=/dev/sda of=disk.dd bs=4M` | Disk image | File-system-level artifacts |
| 4 | `sha256sum disk.dd > disk.dd.sha256` | Integrity hash | Chain of custody |
| 5 | `tcpdump -i eth0 -w capture.pcap -s 65535 -C 200` | PCAP (rolling) | Network evidence |
| 6 | `ps aux --forest > process_list.txt` | Process tree | Live process enumeration |
| 7 | `ss -tuanp > network_connections.txt` | Socket state | Active connections |
| 8 | `reg save HKLM\SAM sam.hive` | SAM registry | Local account hashes |
| 9 | `reg save HKLM\SYSTEM system.hive` | SYSTEM registry | Boot config, keys |
| 10 | `reg save HKLM\SOFTWARE software.hive` | SOFTWARE registry | Installed software |
| 11 | `wevtutil epl System, Security, Application syslog.evtx` | Event logs | Windows event records |
| 12 | `autorunsc64 -a -c > autoruns.csv` | Autoruns | Persistence mechanisms |

On completion the agent compresses all artifacts into a tarball, uploads to the S3 presigned URL (provided in the manifest), and sends a `PHASE_1_COMPLETE` message. The orchestrator then validates SHA-256 hashes before proceeding.

**If the endpoint is offline or the agent does not respond within 120 seconds**, the orchestrator marks the case as `PARTIAL` and proceeds with any data already collected.

### Phase 2 — Analyze (Docker worker, ~240 s timeout)

The orchestrator spawns a `phase-analyze` container with the case's S3 path mounted as a volume. All analysis is run inside the container.

#### 2a — Memory Analysis (Volatility 3)

```bash
vol -f mem.dump windows.pslist.PsList       --output=json > volatility_pslist.json
vol -f mem.dump windows.netscan.NetScan     --output=json > volatility_netscan.json
vol -f mem.dump windows.malfind.Malfind     --output=json > volatility_malfind.json
vol -f mem.dump windows.dlllist.DllList     --output=json > volatility_dlllist.json
vol -f mem.dump windows.handles.Handles     --output=json > volatility_handles.json
vol -f mem.dump windows.cmdline.CmdLine     --output=json > volatility_cmdline.json
vol -f mem.dump windows.callbacks.Callbacks --output=json > volatility_callbacks.json
vol -f mem.dump windows.registry.Registry   --output=json > volatility_registry.json
vol -f mem.dump windows.modscan.ModScan     --output=json > volatility_modscan.json
vol -f mem.dump windows.psscan.PsScan       --output=json > volatility_psscan.json
vol -f mem.dump windows.pstree.PsTree       --output=json > volatility_pstree.json
vol -f mem.dump windows.envars.Envars       --output=json > volatility_envars.json
vol -f mem.dump windows.privileges.Privs    --output=json > volatility_privileges.json
vol -f mem.dump windows.svcscan.SvcScan     --output=json > volatility_svcscan.json
vol -f mem.dump windows.mftinfo.MFTInfo     --output=json > volatility_mft.json
vol -f mem.dump linux.pslist.PsList         --output=json > volatility_linux_pslist.json   # if Linux mem
vol -f mem.dump linux.check_afinfo.Check_afinfo --output=json > volatility_linux_rootkit.json
vol -f mem.dump linux.mods.Mods             --output=json > volatility_linux_mods.json
```

**Key findings extractor** — a Python script scans every Volatility JSON output and emits normalized `forensic_finding` rows:
- **Hidden processes** — processes in `psscan` but not in `pslist`
- **Injected code** — `malfind` regions with `MEM_COMMIT | MEM_PRIVATE | PAGE_EXECUTE_READWRITE`
- **Unlinked DLLs** — DLLs in `dlllist` that don't appear in `ldrmodules`
- **Suspicious callbacks** — callback tables pointing to unbacked memory regions
- **Network implants** — connections to known-bad IPs/ports, reverse shells, beacon intervals

#### 2b — File Scanning (YARA + bulk_extractor)

```bash
# YARA — scan entire disk image
yara -r -s -m /rules/malware.yar disk.dd     > yara_matches_1.txt
yara -r -s -m /rules/exploit_kits.yar disk.dd > yara_matches_2.txt
yara -r -s -m /rules/apt.yar disk.dd          > yara_matches_3.txt

# Bulk extractor — carve PII, URLs, creds
bulk_extractor -o bulk_extractor_results/ disk.dd
```

YARA matches are parsed and inserted as `forensic_finding` rows with the matched rule name, offset, and hex dump of the match region.

#### 2c — Dynamic Analysis (CAPE sandbox)

If the disk image contains PE/ELF files that were not present in a known-good baseline, the top 10 most suspicious (by YARA score, entropy, or unsigned status) are submitted to CAPE:

```bash
cape_submit.py --timeout 120 /artifacts/suspicious/unknown_agent.exe
# CAPE returns JSON report with:
#   - network traffic (domains, IPs, HTTP requests)
#   - dropped files
#   - mutex names
#   - registry modifications
#   - process tree
```

The CAPE report JSON is stored as-is in S3 and parsed for key indicators (C2 domains, dropped payload hashes).

### Phase 3 — Correlate (Docker worker, ~60 s timeout)

The correlate worker runs in Python and connects to internal threatPulse services.

#### 3a — SIEM Timeline Mapping

```
for each finding.timestamp:
  query SIEM: "SELECT * FROM events WHERE host=case.target_host
               AND time BETWEEN finding.ts - 5min AND finding.ts + 5min"
  overlap_findings = SIEM events that intersect with forensic artifact timestamps
  store as correlation_record (forensic_id, siem_event_id, confidence)
```

This produces a unified timeline where forensic artifacts and SIEM events are interleaved with millisecond precision.

#### 3b — Threat Intelligence Cross-Reference

```
for each IOC extracted (IP, domain, hash, registry key):
  query MISP event search
  query OTX pulse search
  query VirusTotal file report (if hash)
  if matches:
    store as threat_intel_hit (ioc, feed, threat_actor, malware_family)
```

#### 3c — MITRE ATT&CK Mapping

Each finding is mapped to a MITRE technique using a rules engine:

| Finding Pattern | MITRE ID | Technique |
|----------------|----------|-----------|
| malfind + netscan reverse shell | T1059 | Command and Scripting Interpreter |
| Credential dumping (SAM access) | T1003.002 | OS Credential Dumping: SAM |
| Autoruns new entry (HKLM\...\Run) | T1547.001 | Boot or Logon Autostart: Registry Run Keys |
| CAPE C2 beacon (periodic HTTP) | T1071.001 | Application Layer Protocol: Web Protocols |
| YARA meterpreter detected | T1218.011 | Signed Binary Proxy Execution: Rundll32 |

#### 3d — Patient Zero Identification

The worker analyzes the unified timeline looking for the **earliest** event chain:

1. Find the first process that was created outside of normal deployment patterns (not in golden image baseline).
2. Trace parent process ancestry back to the initial infection vector.
3. Cross-reference with email gateway / phishing alerts.
4. Emit `patient_zero` block with: initial process, parent chain, initial file, infection vector (if identified), estimated initial access timestamp.

### Phase 4 — Report (Go worker + LLM, ~90 s timeout)

#### 4a — LLM Executive Summary

The Go worker assembles a prompt containing:
- Case metadata (host, IP, alert type, start time)
- Summary of all findings grouped by severity (CRITICAL, HIGH, MEDIUM, LOW)
- MITRE techniques identified
- IOCs (hashes, IPs, domains)
- Patient zero analysis

Request to OpenAI GPT-4o (or local LLM via vLLM):

```json
{
  "model": "gpt-4o",
  "messages": [{
    "role": "system",
    "content": "You are a senior DFIR analyst. Write an executive summary for a forensic report.
                Structure: Incident Overview, Key Findings, Timeline Summary, Recommended Actions.
                Be concise, factual, and avoid speculation. Use markdown."
  }, {
    "role": "user",
    "content": "<assembled prompt>"
  }],
  "temperature": 0.2,
  "max_tokens": 2000
}
```

The response is saved as `executive_summary.md`.

#### 4b — Technical Timeline

The correlated events (forensic + SIEM) are merged, sorted by `timestamp`, and written as a JSON array:

```json
[
  {"ts": "2026-05-22T01:23:45Z", "source": "forensic", "artifact": "mem.dump", "finding": "malfind injection in PID 4404 svchost.exe", "mitre": "T1055.001"},
  {"ts": "2026-05-22T01:23:46Z", "source": "siem", "artifact": "event 5662", "finding": "Windows Defender disabled via registry", "mitre": "T1562.001"},
  ...
]
```

#### 4c — Evidence Table

A CSV with columns:
`Artifact, Type, SHA-256, Size, Phase, Collection Timestamp, Chain-of-Custody Entry`

#### 4d — Chain of Custody

Every state transition is logged with a signed entry:

```json
{
  "coc_id": "COC-a1b2c3d4",
  "entries": [
    {"action": "ACQUIRED", "performer": "agent.host123", "timestamp": "...", "hash": "sha256:abc...", "notes": "LiME memory capture"},
    {"action": "TRANSFERRED", "performer": "forensics-pipeline", "timestamp": "...", "hash": "sha256:abc...", "notes": "Upload to S3"},
    {"action": "ANALYZED",   "performer": "phase-analyze", "timestamp": "...", "notes": "Volatility pslist, netscan, malfind"},
    {"action": "CORRELATED", "performer": "phase-correlate", "timestamp": "...", "notes": "SIEM timeline merge, TI cross-ref"},
    {"action": "REPORTED",   "performer": "phase-report", "timestamp": "...", "notes": "LLM summary generated"}
  ]
}
```

The PDF version is generated using Go's `maroto` library.

#### 4e — Finalize

1. Upload all report artifacts to `s3://.../phase-4-report/`
2. Update `forensics_case.report_s3_key`
3. Set `forensics_case.status = 'COMPLETED'`
4. Send WebSocket event `forensics.case.completed` to subscribed analysts
5. Push notification to case management: automated forensics report ready

---

## 4. API Contracts

### 4.1 POST /api/forensics/trigger

Triggers a new forensics case for a given alert.

**Request**

```json
{
  "alert_id": "uuid-string",
  "target_host": "WIN-CORP-023",
  "target_ip": "10.12.45.89",
  "os": "windows",
  "priority": "CRITICAL",
  "reason": "ALERT: Meterpreter reverse shell detected on endpoint",
  "triggered_by": "detection-engine",
  "acquisition_timeout_secs": 120,
  "notify_roles": ["soc-analyst", "tier-2-ir"]
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `alert_id` | UUID | Yes | Source alert that triggered the case |
| `target_host` | string | Yes | Hostname of affected endpoint |
| `target_ip` | string | Yes | Management IP of endpoint |
| `os` | enum | Yes | `windows` \| `linux` |
| `priority` | enum | Yes | `CRITICAL` only (lower priorities ignored) |
| `reason` | string | No | Human-readable trigger reason |
| `triggered_by` | string | No | Source service name |
| `acquisition_timeout_secs` | int | No | Override default 120 s acquisition window |
| `notify_roles` | string[] | No | Roles to notify on completion |

**Response 202 Accepted**

```json
{
  "case_id": "3a7b2f1e-9d8c-4b5a-8f2e-1c3d4e5f6a7b",
  "coc_id": "COC-a1b2c3d4-e5f6-7890-abcd-ef1234567890",
  "status": "ACQUIRING",
  "phases": [
    {"phase": 1, "name": "Acquire", "status": "pending", "progress_pct": 0},
    {"phase": 2, "name": "Analyze", "status": "pending", "progress_pct": 0},
    {"phase": 3, "name": "Correlate", "status": "pending", "progress_pct": 0},
    {"phase": 4, "name": "Report", "status": "pending", "progress_pct": 0}
  ],
  "created_at": "2026-05-22T01:23:00.123456Z",
  "estimated_completion_secs": 510,
  "_links": {
    "self": "/api/forensics/cases/3a7b2f1e-9d8c-4b5a-8f2e-1c3d4e5f6a7b",
    "events": "wss://api.threatpulse.internal/ws?case_id=3a7b2f1e-9d8c-4b5a-8f2e-1c3d4e5f6a7b"
  }
}
```

### 4.2 GET /api/forensics/cases/{id}

Retrieves the full forensics case detail, including all findings and report links.

**Response 200**

```json
{
  "case_id": "3a7b2f1e-9d8c-4b5a-8f2e-1c3d4e5f6a7b",
  "coc_id": "COC-a1b2c3d4-e5f6-7890-abcd-ef1234567890",
  "alert_id": "b8c7d6e5-4a3b-2c1d-0e9f-8a7b6c5d4e3f",
  "target_host": "WIN-CORP-023",
  "target_ip": "10.12.45.89",
  "os": "windows",
  "status": "COMPLETED",
  "phases": [
    {"phase": 1, "name": "Acquire",  "status": "completed", "progress_pct": 100, "duration_secs": 87},
    {"phase": 2, "name": "Analyze",  "status": "completed", "progress_pct": 100, "duration_secs": 213},
    {"phase": 3, "name": "Correlate","status": "completed", "progress_pct": 100, "duration_secs": 42},
    {"phase": 4, "name": "Report",   "status": "completed", "progress_pct": 100, "duration_secs": 68}
  ],
  "total_duration_secs": 410,
  "findings": {
    "total": 47,
    "by_severity": {
      "CRITICAL": 3,
      "HIGH": 8,
      "MEDIUM": 21,
      "LOW": 15
    },
    "by_mitre": {
      "T1059": {"technique": "Command and Scripting Interpreter", "count": 5},
      "T1003.002": {"technique": "OS Credential Dumping: SAM", "count": 2},
      "T1547.001": {"technique": "Boot or Logon Autostart: Registry Run Keys", "count": 7},
      "T1071.001": {"technique": "Application Layer Protocol: Web Protocols", "count": 3},
      "T1055.001": {"technique": "Process Injection: DLL Injection", "count": 4},
      "T1562.001": {"technique": "Impair Defenses: Disable or Modify Tools", "count": 1}
    }
  },
  "top_findings": [
    {
      "severity": "CRITICAL",
      "title": "Meterpreter injection detected in svchost.exe (PID 4404)",
      "source": "volatility_malfind",
      "mitre_id": "T1055.001",
      "description": "Region 0x7f8a0000 is RWX, contains MZ header with embedded shellcode matching Meterpreter signature",
      "ioc": "0x7f8a0000",
      "timestamp": "2026-05-22T01:23:50.123Z"
    },
    {
      "severity": "CRITICAL",
      "title": "C2 beaconing to 185.234.72.18:443 every 30s",
      "source": "volatility_netscan",
      "mitre_id": "T1071.001",
      "description": "Process PID 4404 established TCP connection to 185.234.72.18:443 with 30s periodic pattern",
      "ioc": "185.234.72.18",
      "timestamp": "2026-05-22T01:23:55.456Z"
    },
    {
      "severity": "CRITICAL",
      "title": "LSASS process memory dumped via comsvcs.dll",
      "source": "volatility_cmdline",
      "mitre_id": "T1003.001",
      "description": "rundll32.exe C:\\Windows\\System32\\comsvcs.dll MiniDump PID 668 lsass.dmp full",
      "ioc": "lsass.dmp",
      "timestamp": "2026-05-22T01:22:10.789Z"
    }
  ],
  "threat_intel_hits": [
    {
      "ioc": "185.234.72.18",
      "type": "ip",
      "feed": "MISP",
      "threat_actor": "TA577",
      "malware_family": "IcedID",
      "confidence": "high"
    },
    {
      "ioc": "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0",
      "type": "sha256",
      "feed": "VirusTotal",
      "malware_family": "CobaltStrike",
      "confidence": "high"
    }
  ],
  "patient_zero": {
    "initial_process": "WINWORD.EXE (PID 3321)",
    "parent_chain": ["explorer.exe (PID 1234)", "WINWORD.EXE (PID 3321)", "powershell.exe (PID 3890)", "svchost.exe (PID 4404)"],
    "initial_file": "Invoice_2026-05-22.docm",
    "vector": "phishing (email from external: invoices@malicious-host.ru)",
    "estimated_access": "2026-05-22T01:20:00Z"
  },
  "report": {
    "executive_summary_url": "/api/forensics/cases/3a7b2f1e/export/executive_summary.md",
    "technical_timeline_url": "/api/forensics/cases/3a7b2f1e/export/technical_timeline.json",
    "evidence_table_csv_url": "/api/forensics/cases/3a7b2f1e/export/evidence_table.csv",
    "chain_of_custody_pdf_url": "/api/forensics/cases/3a7b2f1e/export/chain_of_custody.pdf",
    "full_report_pdf_url": "/api/forensics/cases/3a7b2f1e/export/full_report.pdf"
  },
  "evidence": [
    {
      "artifact": "mem.dump",
      "type": "memory_image",
      "size_bytes": 8589934592,
      "hash_sha256": "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2",
      "phase": 1,
      "collected_at": "2026-05-22T01:23:10Z",
      "download_url": "/api/forensics/cases/3a7b2f1e/download/mem.dump"
    }
  ],
  "started_at": "2026-05-22T01:23:00.123456Z",
  "completed_at": "2026-05-22T01:29:50.987654Z"
}
```

---

## 5. Frontend Design

The Forensics tab lives inside the Incident Detail page and is rendered below the incident metadata bar.

```
┌──────────────────────────────────────────────────────────────────────────────┐
│  Incident #INC-2026-00042  ● CRITICAL  ● WIN-CORP-023  ● 2026-05-22 01:23  │
│  [Overview] [Timeline] [Evidence] [Forensics ⬤] [Playbook] [History]       │
├──────────────────────────────────────────────────────────────────────────────┤
│                                                                            │
│  ┌────────────────────────────────────────────────────────────────────────┐ │
│  │ Forensics Case ● COC-a1b2c3d4                  Status: ● Completed    │ │
│  │                                                     410s total       │ │
│  │  Pipeline Progress:                                                   │ │
│  │  ┌──────────┬──────────┬──────────┬──────────┐                       │ │
│  │  │ Acquire  │ Analyze  │Correlate │  Report  │                       │ │
│  │  │  ✓ 100%  │  ✓ 100%  │  ✓ 100%  │  ✓ 100%  │                       │ │
│  │  │  87s     │  213s    │  42s     │  68s     │                       │ │
│  │  └──────────┴──────────┴──────────┴──────────┘                       │ │
│  └────────────────────────────────────────────────────────────────────────┘ │
│                                                                            │
│  ┌─── Key Findings ────────────────────────────────────────────────────┐   │
│  │  🔴  Meterpreter injection in svchost.exe (PID 4404)               │   │
│  │      → T1055.001 (Process Injection) — volatility_malfind          │   │
│  │  🔴  C2 beacon to 185.234.72.18:443 every 30s                     │   │
│  │      → T1071.001 (Web Protocols) — volatility_netscan              │   │
│  │  🔴  LSASS credential dumping via comsvcs.dll                      │   │
│  │      → T1003.001 (OS Credential Dumping) — volatility_cmdline      │   │
│  │  🟡  New autorun entry: HKCU\...\Run\JavaUpdate                    │   │
│  │      → T1547.001 (Registry Run Keys) — autoruns.csv                │   │
│  │  🟡  YARA match: meterpreter_payload at offset 0x7f8a0000          │   │
│  │      → T1055.001 — rule: apt_meterpreter_agent.yar                 │   │
│  └────────────────────────────────────────────────────────────────────┘   │
│                                                                            │
│  ┌─── Attack Timeline ───────────────────────────────────────────────┐   │
│  │  01:20:00  ██  Phishing email received (from invoices@...)        │   │
│  │  01:20:03  ██  WINWORD.EXE launched (PID 3321)                   │   │
│  │  01:20:05  ██  Macro execution → powershell.exe (PID 3890)       │   │
│  │  01:20:08  ██  Stage 2 payload downloaded from 185.234.72.18     │   │
│  │  01:20:10  ██  svchost.exe injected (PID 4404)                   │   │
│  │  01:20:15  ██  C2 beacon established (30s interval)              │   │
│  │  01:22:10  ███ LSASS dumped → credential access                  │   │
│  │  01:22:30  ██  Lateral movement to 10.12.45.90 (SMB)             │   │
│  │  01:23:00  ⚡  ALERT FIRED (Meterpreter detection)                │   │
│  │  01:23:10  🔵 Forensics pipeline triggered                        │   │
│  └────────────────────────────────────────────────────────────────────┘   │
│                                                                            │
│  ┌─── Evidence ───────────────────────────────────────────────────────┐   │
│  │  ⬇  mem.dump                        8.0 GB  SHA256: a1b2...c3d4  │   │
│  │  ⬇  disk.dd                        80.0 GB  SHA256: d4e5...f6a7  │   │
│  │  ⬇  capture.pcap                  200.0 MB  SHA256: b8c9...d0e1  │   │
│  │  ⬇  volatility_malfind.json         4.2 MB                         │   │
│  │  ⬇  volatility_netscan.json         1.8 MB                         │   │
│  │  ⬇  yara_matches.json             320.0 KB                         │   │
│  │  ⬇  cape_report.json               12.0 MB                         │   │
│  │  ⬇  autoruns.csv                   45.0 KB                         │   │
│  │  ⬇  bulk_extractor_results/        15.0 MB  [zip]                 │   │
│  └────────────────────────────────────────────────────────────────────┘   │
│                                                                            │
│  ┌─── Threat Intelligence Matches ───────────────────────────────────┐   │
│  │  IOC                      Type      Feed          Label          │   │
│  │  185.234.72.18             IP      MISP          TA577 / IcedID  │   │
│  │  a1b2c3d4...e5f6         SHA256   VirusTotal    CobaltStrike    │   │
│  │  malicious-host.ru       Domain   OTX           TA577           │   │
│  └────────────────────────────────────────────────────────────────────┘   │
│                                                                            │
│  ┌─── Reports ───────────────────────────────────────────────────────┐   │
│  │  📄 Executive Summary (MD)     📊 Technical Timeline (JSON)      │   │
│  │  📋 Evidence Table (CSV)       🔐 Chain of Custody (PDF)         │   │
│  │  📑 Full Report (PDF)                                             │   │
│  └────────────────────────────────────────────────────────────────────┘   │
└──────────────────────────────────────────────────────────────────────────────┘
```

### 5.1 Component Tree (React)

```
IncidentDetailPage
  └── ForensicsTab
        ├── CaseHeader              — COC ID, status badge, duration
        ├── PipelineProgress        — 4-phase progress bar with timings
        ├── KeyFindingsPanel        — grouped by severity, MITRE tags
        ├── AttackTimeline          — interactive SVG timeline, filterable
        ├── EvidenceList            — sortable table, download buttons
        ├── ThreatIntelPanel        — IOC match table
        └── ReportsSection          — download links for each report format
```

### 5.2 WebSocket Events

| Event | Payload | Trigger |
|-------|---------|---------|
| `forensics.phase.progress` | `{case_id, phase, step, pct}` | Every step completion |
| `forensics.phase.complete` | `{case_id, phase, duration_s}` | Phase finishes |
| `forensics.finding.new` | `{case_id, severity, title, mitre}` | New high/crit finding |
| `forensics.case.completed` | `{case_id, duration_s, finding_count}` | Case done |

---

## 6. File Manifest

```
backend/forensics-pipeline/
├── Dockerfile
├── Makefile
├── README.md
├── go.mod
├── go.sum
├── cmd/
│   └── orchestrator/
│       └── main.go                          # HTTP server + orchestrator loop
├── internal/
│   ├── orchestrator/
│   │   ├── orchestrator.go                  # Phase state machine
│   │   ├── orchestrator_test.go
│   │   ├── progress.go                      # Redis pubsub heartbeat
│   │   └── progress_test.go
│   ├── api/
│   │   ├── handler.go                       # Gin/Chi HTTP handlers
│   │   ├── handler_test.go
│   │   ├── middleware.go                    # Auth, rate-limit, audit
│   │   ├── request.go                       # Request validation
│   │   ├── response.go                      # Response builders
│   │   └── routes.go                        # Route registration
│   ├── models/
│   │   ├── case.go                          # forensics_case struct + DB methods
│   │   ├── acquisition.go                   # acquisition_record
│   │   ├── finding.go                       # forensic_finding
│   │   ├── correlation.go                   # correlation_record
│   │   ├── threat_intel.go                  # threat_intel_hit
│   │   └── coc.go                           # chain-of-custody entry
│   ├── store/
│   │   ├── postgres.go                      # PG client + migrations
│   │   ├── s3.go                            # S3 upload/download client
│   │   └── migrations/
│   │       ├── 001_create_cases.sql
│   │       ├── 002_create_acquisitions.sql
│   │       ├── 003_create_findings.sql
│   │       └── 004_create_correlations.sql
│   ├── phases/
│   │   ├── acquire.go                       # Phase 1 runner
│   │   ├── analyze.go                       # Phase 2 runner
│   │   ├── correlate.go                     # Phase 3 runner
│   │   ├── report.go                        # Phase 4 runner
│   │   └── types.go                         # PhaseConfig, PhaseResult
│   ├── docker/
│   │   ├── client.go                        # Docker SDK wrapper (lifecycle)
│   │   ├── image.go                         # Image pull / cache
│   │   └── volume.go                        # Temp volume management
│   ├── report/
│   │   ├── executive.go                     # LLM client + prompt builder
│   │   ├── timeline.go                      # Merge & sort events
│   │   ├── evidence_table.go                # CSV builder
│   │   ├── coc_pdf.go                       # PDF generation (maroto)
│   │   └── report_test.go
│   ├── llm/
│   │   ├── client.go                        # OpenAI / vLLM client
│   │   ├── prompts.go                       # Template strings
│   │   └── client_test.go
│   ├── signatures/
│   │   ├── verification.go                  # SHA-256 verify
│   │   └── signing.go                       # COC HMAC signing
│   └── config/
│       └── config.go                        # Env-based configuration
├── docker/
│   ├── phase-acquire/
│   │   ├── Dockerfile                       # ubuntu:22.04 + LiME + dd + tcpdump
│   │   └── scripts/
│   │       ├── acquire.sh                   # Main acquisition orchestration
│   │       ├── live_triage.sh               # ps, ss, reg, wevtutil, autorunsc
│   │       └── validate.sh                  # Hash verification
│   ├── phase-analyze/
│   │   ├── Dockerfile                       # ubuntu:22.04 + Volatility3 + YARA + CAPE client + bulk_extractor
│   │   ├── volatility/
│   │   │   ├── run_volatility.sh            # Execute all plugins
│   │   │   └── extract_findings.py          # Parse JSON → finding rows
│   │   ├── yara/
│   │   │   ├── run_yara.sh                  # Execute YARA scans
│   │   │   └── rules/
│   │   │       ├── malware.yar              # Generic malware signatures
│   │   │       ├── exploit_kits.yar         # Exploit kit signatures
│   │   │       └── apt.yar                  # APT group signatures
│   │   ├── cape/
│   │   │   ├── submit_to_cape.py            # Submit suspicious files
│   │   │   └── parse_cape.py                # Parse CAPE JSON output
│   │   └── bulk_extractor/
│   │       └── run_bulk_extractor.sh        # Carve disk image
│   ├── phase-correlate/
│   │   ├── Dockerfile                       # python:3.12-slim
│   │   └── scripts/
│   │       ├── siem_timeline.py             # SIEM event overlap
│   │       ├── threat_intel.py              # MISP / OTX / VT queries
│   │       ├── mitre_mapper.py              # Rule engine → ATT&CK
│   │       └── patient_zero.py             # Earliest event tracing
│   └── phase-report/
│       ├── Dockerfile                       # golang:1.22-alpine
│       └── scripts/
│           ├── executive_summary.go          # LLM prompt + write
│           ├── technical_timeline.go         # Merge & sort
│           ├── evidence_table.go             # CSV generation
│           └── chain_of_custody.go           # PDF generation
├── tests/
│   ├── integration/
│   │   ├── pipeline_test.go                 # End-to-end orchestration test
│   │   ├── docker_client_test.go            # Container lifecycle
│   │   └── s3_store_test.go                 # Evidence upload/download
│   └── fixtures/
│       ├── mem.dump.gz                      # Compressed memory sample (1 MB)
│       ├── disk.dd.gz                       # Compressed disk sample (10 MB)
│       ├── capture.pcap                     # Sample network capture
│       └── yara_rule.yar                    # Test YARA rule
└── deploy/
    ├── kustomization.yaml
    ├── namespace.yaml
    ├── deployment.yaml                      # Orchestrator deployment
    ├── service.yaml                         # ClusterIP service
    ├── hpa.yaml                             # Horizontal pod autoscaler
    ├── rbac.yaml                            # ServiceAccount + roles
    ├── pvc.yaml                             # Evidence temp volume (if not S3)
    ├── configmap.yaml                       # Phase config (timeouts, endpoints)
    └── secrets.yaml                         # API keys (LLM, VT, MISP)

ui/src/
└── pages/
    └── incidents/
        └── detail/
            └── tabs/
                └── ForensicsTab/
                    ├── ForensicsTab.tsx               # Main tab component
                    ├── ForensicsTab.module.css
                    ├── CaseHeader.tsx
                    ├── PipelineProgress.tsx
                    ├── KeyFindingsPanel.tsx
                    ├── KeyFindingsPanel.module.css
                    ├── AttackTimeline.tsx
                    ├── AttackTimeline.module.css
                    ├── EvidenceList.tsx
                    ├── EvidenceList.module.css
                    ├── ThreatIntelPanel.tsx
                    ├── ReportsSection.tsx
                    ├── hooks/
                    │   ├── useForensicsCase.ts        # GET + polling or WS
                    │   ├── useForensicsEvents.ts      # WebSocket subscription
                    │   └── useDownloadEvidence.ts     # Download with auth
                    ├── types.ts
                    └── __tests__/
                        ├── ForensicsTab.test.tsx
                        ├── PipelineProgress.test.tsx
                        └── AttackTimeline.test.tsx
```

---

## 7. Implementation Phases

### Phase 1 — Skeleton & Acquisition (4 weeks)

| Week | Deliverable |
|------|-------------|
| 1 | Scaffold Go module, models, config, DB migrations, S3 client |
| 2 | POST /trigger handler + orchestrator state machine (no-op phases) |
| 3 | `phase-acquire` Docker image, agent manifest protocol, S3 upload |
| 4 | End-to-end: trigger → acquire → store → case status COMPLETED |

**Exit criteria:** A POST to `/api/forensics/trigger` results in a memory/disk/network capture stored in S3 with verified hashes and a DB record.

### Phase 2 — Analysis (3 weeks)

| Week | Deliverable |
|------|-------------|
| 1 | `phase-analyze` Docker image with Volatility 3 plugin runner |
| 2 | YARA scanner + `bulk_extractor` runner; CAPE submission wrapper |
| 3 | `extract_findings.py` — normalize all tool outputs into `forensic_finding` rows |

**Exit criteria:** Artifacts from Phase 1 produce findings in the DB with severity, MITRE mapping, and source attribution.

### Phase 3 — Correlation & Reporting (3 weeks)

| Week | Deliverable |
|------|-------------|
| 1 | `phase-correlate` — SIEM timeline query, MISP/OTX/VT cross-ref, MITRE mapper |
| 2 | `phase-report` — LLM executive summary, technical timeline, evidence table CSV |
| 3 | Chain-of-custody PDF, full report PDF, WebSocket events for live UI updates |

**Exit criteria:** A full pipeline run produces every artifact in the manifest and the API returns the full case detail object.

### Phase 4 — Frontend & Production Hardening (3 weeks)

| Week | Deliverable |
|------|-------------|
| 1 | ForensicsTab React components (CaseHeader, PipelineProgress, EvidenceList) |
| 2 | KeyFindingsPanel, AttackTimeline SVG, ReportsSection, WebSocket integration |
| 3 | Auth/rate-limit middleware, error handling, retries, HPA, monitoring dashboards |

**Exit criteria:** Analysts can trigger, watch progress, view findings, download artifacts, and export reports entirely from the UI.

### Phase 5 — Edge Cases & Scale (2 weeks)

| Week | Deliverable |
|------|-------------|
| 1 | Timeout / partial acquisition paths, offline endpoint fallback, large disk (>500 GB) streaming |
| 2 | Load testing (10 concurrent cases), container resource tuning, Redis backpressure |

**Exit criteria:** Pipeline handles 10 concurrent CRITICAL cases without OOM or timeout failures. Partial data cases are clearly flagged in the UI.

---

## Rollback & Recovery

- **If a phase container crashes:** The orchestrator retries up to 2 times with exponential backoff (5 s, 25 s). After 3 failures the case is marked `FAILED` and the error is recorded in the case's `error_log` JSONB column.
- **If the orchestrator itself crashes:** It is stateless — case state lives in PostgreSQL. On restart it scans for cases with `status IN ('ACQUIRING', 'ANALYZING', 'CORRELATING')` and re-attaches the next unstarted phase. Stale phases (no heartbeat > 300 s) are retried.
- **If S3 is unreachable:** The agent falls back to uploading artifacts in chunks via the control channel (rate-limited, 10 MB/s max). The orchestrator reassembles chunks after the phase completes.
- **If LLM API is unavailable:** Phase 4 generates a template-based report using pre-written sentence fragments keyed by finding patterns. The LLM section is flagged with `"⚠️ Auto-generated — LLM was unavailable"`.
