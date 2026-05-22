# AI vs AI SOC (Red vs Blue)

**Status:** Research  
**Priority:** Low  
**Owner:** ML/AI Team  
**Dependencies:** RL infrastructure, LLM API access, sandboxed execution environment

---

## 1. Objective

Build an adversarial reinforcement learning loop in which two AI agents — a **Red** (attacker) and a **Blue** (defender) — continuously improve against each other. The Red agent learns to evade detection; the Blue agent learns to detect evasive attacks. The system quantifies SOC defense gaps and generates synthetic attack data for training.

---

## 2. Architecture

```
┌─────────────────────────────────────────────────────┐
│                   Training Loop                       │
│                                                       │
│  ┌──────────┐     ┌───────────┐     ┌──────────┐    │
│  │  Red      │────>│ Simulation│────>│ Blue     │    │
│  │  Agent    │     │ Engine    │     │ Agent    │    │
│  │(attacker) │<────│(sandbox)  │<────│(defender)│    │
│  └──────────┘     └───────────┘     └──────────┘    │
│       │                                │              │
│       v                                v              │
│  ┌──────────┐                   ┌──────────┐         │
│  │ Reward   │                   │ Reward   │         │
│  │ (evasion)│                   │(detection)│         │
│  └──────────┘                   └──────────┘         │
│                                                       │
│  ┌──────────────────────────────────────────┐         │
│  │         Scoring & ELO Leaderboard         │         │
│  └──────────────────────────────────────────┘         │
└─────────────────────────────────────────────────────┘
```

### 2.1 Red Agent (RL)

- **Policy:** PPO-based discrete action space over attack primitives
- **Observations:** Network topology (subnet graph), known defenses (EDR, NDR, WAF), asset criticality
- **Action space:**
  - C2 channel selection (HTTPS, DNS tunneling, DoH, WebSocket, ICMP)
  - Phishing template parameterization (sender domain, link URL entropy, payload type)
  - Malware obfuscation (packer choice, entropy threshold, sleep/sandbox evasion)
  - Lateral movement path selection (PSRemoting, WMI, SMB, SSH pivot)
- **Reward:** +1 per detection evaded, −2 per detection, +5 if persistence achieved

### 2.2 Blue Agent (LLM + RL)

- **Policy:** LLM backbone (fine-tuned CodeLlama/Mistral) with RLHF-style tuning on detection actions
- **Observations:** Raw alerts, enriched IOCs, correlation graph subgraph, host process trees
- **Action space:**
  - Alert classification (true positive / false positive / investigate)
  - Rule creation (sigma syntax generated via LLM)
  - Response action (isolate host, block IP, kill process, quarantine file)
  - Escalation to human (with confidence score and rationale)
- **Reward:** +2 per true positive, +1 per correct benign classification, −5 per missed detection (false negative), −3 per false positive

### 2.3 Simulation Engine

- Container-based sandbox (Docker compose with simulated services)
- Configurable network topologies (flat, DMZ, segmented, zero-trust)
- Traffic generator (mimics real user behavior from baseline captures)
- Time acceleration (1 simulated hour = 10 seconds real time)
- Episodes capped at 30 minutes real time

---

## 3. C2 Evolution Parameters

| Parameter | Range | Description |
|-----------|-------|-------------|
| Beacon interval | 1–3600 s | Time between C2 check-ins |
| Jitter | 0–50% | Random variance on beacon interval |
| Protocol | {HTTPS, DNS, DoH, WS, ICMP} | Transport protocol for C2 |
| Domain flux | DGA pattern | Domain generation algorithm entropy |
| Payload encoding | {base64, AES, custom} | Encoding layer on C2 payloads |

Red agent tunes these per episode. Blue agent must detect anomalies in timing, protocol, or payload structure.

---

## 4. Phishing Evolution Parameters

| Parameter | Range | Description |
|-----------|-------|-------------|
| Sender reputation | spoofed‑low → compromised‑high | Sender domain trustworthiness |
| Link entropy | 0.0–1.0 | How suspicious the URL looks |
| Payload type | {macro, link, attachment, callback} | Initial access mechanism |
| Language model | GPT variants | Controls email body quality |
| Personalization depth | {none, name, title, full context} | How much victim context is used |

Red agent generates emails via LLM, Blue agent inspects header anomalies, NLP sentiment, and link reputation.

---

## 5. Malware Evolution Parameters

| Parameter | Range | Description |
|-----------|-------|-------------|
| Packer | {UPX, Themida, custom} | Executable packing |
| Entropy threshold | 4.0–8.0 | File entropy (lower = more obfuscated) |
| Sleep | 0–300 s | Sleep before decrypting payload |
| Anti-sandbox | {VM detection, debugger check, timing} | Evasion techniques |
| API call obfuscation | {direct, indirect, XOR, hash} | How Windows APIs are resolved |

---

## 6. Lateral Movement Evolution Parameters

| Parameter | Range | Description |
|-----------|-------|-------------|
| Protocol | {WMI, PSRemoting, SMB, SSH, RDP} | Movement technique |
| Credential source | {LSASS dump, keylog, pass-the-hash} | How credentials are harvested |
| Pacing | 0.1–10 min | Time between lateral hops |
| Target selection | {random, critical-first, path-minimizing} | How next target is chosen |

---

## 7. Scoring & Leaderboard

- **ELO rating** per agent, updated after each episode
- Matchmaking: agents paired with similar ELO for balanced training
- **Standalone eval:** agents frozen and tested against held-out defense/attack configurations
- Metrics logged to MLflow: reward curves, evasion rate, detection rate, false positive rate, average dwell time

---

## 8. Training Pipeline

1. **Warm-up:** Red plays against rule-based defenses; Blue plays against static attacks
2. **Adversarial training:** Both agents play full episodes (2000 episodes)
3. **Curriculum learning:** Increase network complexity, introduce new attack vectors every 200 episodes
4. **Evaluation:** Freeze both agents, run 100 eval episodes, report metrics
5. **Deploy:** Export Blue agent policy for real-time detection enhancement; export Red agent attack traces for SOC drills

---

## 9. Risks & Mitigations

| Risk | Mitigation |
|------|-----------|
| Red agent finds real-world 0-days | Sandbox is fully isolated; no internet access |
| Blue agent overfits to Red | Periodically inject random attacks from public datasets |
| Training too expensive | Use smaller models for exploration, distill to production model |
| Reward hacking | Validate rewards with secondary judge model; clip extreme values |

---

## 10. Open Questions

- Should Red agent have access to Blue agent's confidence scores (partial observability)?
- How to prevent mode collapse where both agents converge to a single tactic?
- Should we support human-in-the-loop for Blue agent rollouts?
