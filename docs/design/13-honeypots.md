# AI-Driven Adaptive Honeypot Farm

**Status:** Research  
**Priority:** Low  
**Owner:** Infrastructure Team  
**Dependencies:** Docker Engine API, LLM API access, threat-intel pipeline

---

## 1. Objective

Deploy a dynamic honeypot farm that detects attacker scans, classifies attacker interest in real-time, and uses an LLM to generate a convincing fake service tailored to the attacker's behavior. Extracts actionable intelligence and feeds it into the threat-intel pipeline. Containers auto-destruct after session termination.

---

## 2. Architecture

```
┌────────────┐     ┌────────────────────┐     ┌──────────────┐
│ Scanner    │────>│ Classification     │────>│ LLM Generator │
│ Detection  │     │ Engine             │     │ (fake service)│
│(p0f/zeek) │     │ (ML classifier)    │     └──────────────┘
└────────────┘     └────────────────────┘            │
       │                  │                           v
       v                  v                  ┌──────────────┐
┌────────────┐     ┌────────────────────┐     │ Docker SDK   │
│ Packet     │     │ Interest Profile   │────>│ Container    │
│ Capture    │     │ (techniques, TTPs)  │     │ Spawner      │
└────────────┘     └────────────────────┘     └──────────────┘
                                                    │
                                                    v
                                          ┌────────────────────┐
                                          │ Interaction Engine │
                                          │ (LLM-driven        │
                                          │  conversation)     │
                                          └────────────────────┘
                                                    │
                                                    v
                                          ┌────────────────────┐
                                          │ Intel Extraction   │
                                          │ + Auto-Takedown    │
                                          └────────────────────┘
```

### 2.1 Components

#### 2.1.1 Scanner Detection

- Listens on unused IP ranges (darknet / honeynet prefixes)
- Zeek-based packet capture for protocol identification
- p0f for passive OS fingerprinting
- GeoIP, ASN, and reputation lookup on source IP
- **Output:** Connection tuple (src_ip, dst_port, protocol, banner, timestamp, fingerprint)

#### 2.1.2 Classification Engine

- Lightweight ML classifier (XGBoost / small transformer) trained on attacker session data
- Labels: `{scan, probe, exploit-attempt, interactive-session, crawler, benign}`
- Features: packet inter-arrival times, sequence of ports probed, payload entropy, known exploit signatures
- Multi-head classifier also predicts:
  - Attacker skill level (script kiddie / intermediate / advanced / APT)
  - Target intent (recon / credential theft / ransomware / persistence)
  - Preferred protocol family (SMB / HTTP / SSH / SQL / RDP)

#### 2.1.3 LLM Fake Service Generator

- Prompt template receives attacker profile and desired service type
- Generates:
  - Service banner (version string, welcome message, OS fingerprint)
  - Protocol responses (SMTP dialog, HTTP headers, SSH key exchange)
  - Fake data files (configs, databases, credentials with realistic hashes)
  - Interactive shell responses (limited, deterministic)
- Uses few-shot prompting with real service banners from training data
- **Model:** Mixtral 8x7B or GPT-4 (small model for speed, large model for complex services)
- Generation target: < 500ms for banner, < 5s for full service

#### 2.1.4 Docker SDK Container Spawner

- Uses Python Docker SDK to manage container lifecycle
- Pre-built base images: `honeypot-http`, `honeypot-ssh`, `honeypot-smb`, `honeypot-sql`, `honeypot-rdp`
- LLM-generated config injected as environment variables or bind-mounted files
- Container assigned to police-NAT network (outbound blocked, inbound allowed only on specific port)
- Resource limits: 0.5 CPU, 256 MB RAM max per container
- **Spawn time target:** < 3 seconds from decision

#### 2.1.5 Interaction Engine

- For interactive sessions (SSH, RDP): LLM generates realistic responses to attacker commands
- Keystroke-level timing simulation (human typing delays)
- Session recording: full TTY/input log stored to disk
- Anti-troll protection: rate limit attacker inputs, drop session if abusive
- Max session duration: 30 minutes (configurable)

#### 2.1.6 Intel Extraction

After session ends or attacker disconnects, run extraction pipeline:

1. Extract files transferred by attacker (downloads + uploads)
2. Parse keystroke logs for credentials, commands, IPs
3. Run malware samples through static analysis (CAPE sandbox if resources available)
4. Generate STIX 2.1 formatted intel (indicators, observed TTPs)
5. Push to threat-intel pipeline (MISP or custom TIP)

#### 2.1.7 Auto-Takedown

- **Trigger conditions:**
  - Session idle > 5 minutes
  - Attacker IP blocked (reputation drops)
  - Max session time reached
  - Container resource usage exceeds limits
  - Manual takedown signal from SOC
- **Procedure:**
  1. `docker stop <container>` (SIGTERM, grace 5s)
  2. `docker logs <container>` captured to persistent storage
  3. `docker rm <container>` with `--force`
  4. Network rules cleaned up
  5. Event logged: takedown reason, session duration, intel extracted

---

## 3. Service Templates

| Service | Port | LLM Generation Target |
|---------|------|-----------------------|
| HTTP/HTTPS | 80/443 | Server header, index page, login form, API endpoints |
| SSH | 22 | Banner, key exchange, fake filesystem, command responses |
| SMB | 445 | Share names, file listings, SMB dialect negotiation |
| MSSQL | 1433 | Banner, login prompt, fake table names |
| RDP | 3389 | NLA negotiation, desktop wallpaper, open application windows |
| SMTP | 25 | EHLO response, fake mailbox names, spam trap |
| FTP | 21 | Banner, directory listing, file download/upload |
| Telnet | 23 | Banner, login prompt, fake shell |
| MySQL | 3306 | Handshake, version string, fake database names |
| SIP | 5060 | VoIP service simulation |

---

## 4. LLM Prompt Template

```
You are generating a realistic [SERVICE_NAME] honeypot configuration.
Attacker profile:
- Skill level: [SKILL]
- Target intent: [INTENT]
- Protocol: [PROTOCOL]
- Observed TTPs: [TTP_LIST]

Generate:
1. Service banner / version string
2. [Protocol-specific fields]
3. Fake data files (list with descriptions)
4. Interactive response patterns for common commands

Make the service convincingly real. Use realistic version numbers,
patch levels, and configuration quirks commonly seen in production.
Do not include any indication this is a honeypot.
```

---

## 5. Scoring & Metrics

| Metric | Target | Description |
|--------|--------|-------------|
| Time-to-container | < 3s | From detection to service running |
| Attacker engagement time | > 5 min | Average session duration |
| Intel extraction rate | > 70% | Sessions yielding actionable intel |
| Detection avoidance | < 1% | Attacker identifies honeypot |
| Container takedown time | < 2s | From trigger to container stopped |
| False positive rate | < 5% | Benign traffic classified as attack |

---

## 6. Anti-Detection Techniques

- **Realistic jitter:** Packet delays follow human-like distributions
- **Banner freshness:** Generated banners are no older than 60 days matching real CVEs
- **Content diversity:** No two deployments of same service generate identical banners
- **Error handling:** Random invalid input responses match real service behavior
- **IPv6 support:** Honeypots also listen on IPv6 ranges
- **MAC OUI randomization:** Container MACs match real hardware vendors

---

## 7. Integration Points

| System | Integration |
|--------|-------------|
| threat-intel pipeline | STIX output consumed by MISP/TIP |
| SIEM | All events forwarded via Syslog / Kafka |
| Alerting | Alert on: new malware capture, APT-level interaction, intel match |
| Forensics | Full pcap + session logs stored to forensics storage |
| Asset management | Honeypot IPs excluded from asset inventory |
| SOAR | Playbook trigger on high-value intel extraction |

---

## 8. Open Questions

- Should honeypots spawn in response to port scans (reactive), pre-deploy on subnet ranges (proactive), or both?
- LLM cost at scale — can we cache generated services and reuse for similar attacker profiles?
- How to handle legal liability if attacker exfiltrates fake data containing disinformation?
