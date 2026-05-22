# Deepfake & AI-Generated Attack Simulation

**Status:** Research  
**Priority:** Low  
**Owner:** Red Team / Security Awareness  
**Dependencies:** LLM API, TTS engine (ElevenLabs / Coqui), email relay infrastructure, PBX simulator

---

## 1. Objective

Build a simulation engine that uses generative AI to craft hyper-realistic social engineering attacks for testing organizational defenses and human awareness. Covers spear-phishing (email), vishing (voice), and cloned internal communications (Slack/Teams/email threads).

---

## 2. Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    Campaign Manager                           │
│  (orchestrates attack lifecycle, tracking, reporting)        │
└─────────────────────────────────────────────────────────────┘
         │                    │                      │
         v                    v                      v
┌─────────────────┐ ┌─────────────────┐ ┌─────────────────────┐
│ Spear-Phishing   │ │ Vishing Engine  │ │ Internal Comms      │
│ Engine           │ │ (TTS + Script)  │ │ Cloner              │
└─────────────────┘ └─────────────────┘ └─────────────────────┘
         │                    │                      │
         v                    v                      v
┌─────────────────┐ ┌─────────────────┐ ┌─────────────────────┐
│ Email Relay     │ │ VoIP / SIP      │ │ Slack/Teams API     │
│ (SMTP)          │ │ Simulator       │ │ (sandboxed)         │
└─────────────────┘ └─────────────────┘ └─────────────────────┘
         │                    │                      │
         └────────────────────┴──────────────────────┘
                              │
                              v
                    ┌─────────────────────┐
                    │ Results & Metrics   │
                    │ (click rates,       │
                    │  report rates,      │
                    │  credential capture)│
                    └─────────────────────┘
```

---

## 3. Spear-Phishing Engine

### 3.1 Capabilities

- **Context gathering:** OSINT scrape of target's public social media, company website, recent news, job postings
- **Personalization parameters:**
  - Sender name and email (spoofed domain or cousin domain)
  - Subject line (urgent, relevant, contextual)
  - Email body (LLM-generated, matches sender's writing style)
  - Attachment (benign payload or tracked document)
  - Link (to credential harvesting page or tracking pixel)
- **Cousin domain generator:** registers lookalike domains (via API) for authenticity
- **Conversation threading:** can reply to target replies, maintaining persona

### 3.2 LLM Prompt Template

```
You are a [ROLE] at [COMPANY]. Write an email to [TARGET_NAME]
about [TOPIC]. The email should:
- Match the writing style of [SENDER_NAME] (formal/casual/technical)
- Reference [RECENT_EVENT] to establish context
- Include a [CALL_TO_ACTION] (click link / download / reply with info)
- Sound urgent but not suspicious

Target's background: [OSINT_DIGEST]
Sender's typical email style: [STYLE_SAMPLE]

Email length: [SHORT/MEDIUM/LONG]
Tone: [URGENT/FRIENDLY/AUTHORITATIVE]
```

### 3.3 Email Security Bypass

| Technique | Implementation |
|-----------|---------------|
| SPF bypass | Send from legitimate compromised sender or use correct SPF on cousin domain |
| DKIM bypass | Generate valid DKIM for owned cousin domains |
| DMARC bypass | Use subdomain of legitimate domain with permissive DMARC |
| URL scanner evasion | Use redirect chains through legitimate services (Google Amp, LinkedIn redirect) |
| Attachment evasion | Password-protected docx with macro; or link to download instead of attachment |

### 3.4 Credential Harvesting

- Landing page served via containerized Flask app
- Real-time clone of target's SSO/O365/Google login page
- Captured credentials hashed and stored (never exfiltrated)
- MFA bypass simulation (adversary-in-the-middle proxy)

---

## 4. Vishing Engine

### 4.1 Components

- **TTS Engine:** ElevenLabs API (premium voice cloning) or local Coqui TTS
- **Voice cloning:** 30-second audio sample required per cloned voice
- **Script generator:** LLM generates conversation tree with branch points based on victim responses
- **Call delivery:** SIP simulator (Asterisk/FreeSWITCH) or Twilio API
- **Real-time adaptation:** LLM listens (speech-to-text) and adjusts script mid-call

### 4.2 Script Format

```
Call: [VICTIM_NUMBER] → [SPOOFED_CALLER_ID]
Scenario: [IT_SUPPORT / HR / EXECUTIVE / VENDOR]

Main script:
  - Greeting: "Hi [NAME], this is [CLONE_NAME] from IT..."
  - Context: "We're seeing unusual login attempts on your account..."
  - Call to action: "I need you to verify your password / install this update / share the MFA code"

Branch: if victim expresses skepticism:
  - "I understand the concern. You can verify by checking ticket #[FAKE_TICKET]"
  - "Let me confirm your details — you're in [DEPARTMENT], right?"

Branch: if victim asks to call back:
  - "Sure, the direct line is [SPOOFED_NUMBER]"
  - "Actually this is the callback number from the ticket, you can call me right back"

Fallback: if victim hangs up or reports:
  - Log as "reported" (positive metric)
  - End call gracefully
```

### 4.3 Voice Cloning Ethics

- Only clone voices of consenting organization members (CISO, IT director, CEO with written consent)
- Cloned voice samples stored encrypted, access logged
- Voice samples automatically destroyed 30 days after campaign ends
- Audit trail of all generated calls

---

## 5. Internal Communications Cloner

### 5.1 Capabilities

- **Slack/Teams clone:** Generate fake internal messages that look like real platform notifications
- **Email thread clone:** LLM generates multi-turn email threads matching organizational communication patterns
- **Targets:**
  - Fake "password expired" notification from IT
  - Fake "urgent approval request" from manager
  - Fake "document shared" notification in internal tool
  - Fake "compliance deadline" with link

### 5.2 Template Examples

| Type | Platform | Content |
|------|----------|---------|
| Password reset | Email (spoofed IT) | "Your password expires in 24 hours. Reset here: [link]" |
| Doc approval | Slack webhook | "[User] shared 'Q3_Budget.xlsx' — click to review" |
| MFA enrollment | Email (spoofed security) | "Optional MFA update: enroll via [link]" |
| Calendar invite | Email | "Meeting: Security Review — accepts/declines tracked" |
| DMs | Slack/Teams API | "Hey, can you review this PR / approve this request?" |

---

## 6. Campaign Lifecycle

1. **Target selection** — choose groups (executives, finance, IT, recent hires)
2. **OSINT gathering** — scrape publicly available context for personalization
3. **Asset preparation** — register cousin domains, clone voices, craft payloads
4. **Campaign launch** — schedule emails/calls/messages with randomized timing
5. **Active monitoring** — track opens, clicks, call pickups, credential entry
6. **Auto-escalation** — if target engages, deepen the attack (reply to email, transfer call)
7. **Campaign end** — send deconfliction email / internal notification that it was a test
8. **Report generation** — click rates, credential submission rates, department comparisons

---

## 7. Metrics

| Metric | Description |
|--------|-------------|
| Click rate | % of recipients who clicked the link |
| Credential submission rate | % who entered credentials on harvest page |
| Report rate | % who reported the email/call as suspicious |
| Reply rate | % who replied to phishing email |
| Call pick-up rate | % who answered the vishing call |
| Call duration | Average time attacker spoke with victim |
| Spear-phishing vs generic lift | Improvement in click rate vs. generic template |
| Department vulnerability score | Ranking of most susceptible departments |
| Repeat victim rate | % who fell for same attack type in consecutive campaigns |

---

## 8. Safety & Ethics

| Principle | Implementation |
|-----------|---------------|
| Informed consent | CISO signs campaign authorization; targets notified via policy |
| No real harm | No malware, no data exfiltration, no lateral movement |
| Deconfliction | Test is called off and explained to victim if they engage |
| Data privacy | All captured data (keystrokes, credentials) stored encrypted with short TTL |
| Psychological safety | Post-campaign training provided instead of punishment |
| Voice consent | Written consent required from voice clone subject |
| Opt-out | Users can opt out of simulations via HR request |

---

## 9. Integration Points

| System | Integration |
|--------|-------------|
| Awareness LMS | Campaign results feed into training assignment engine |
| SIEM | Simulation alerts tagged with `simulation=true` to avoid noise |
| HR system | Manager lookup for personalized sender names |
| Email security gateway | Test efficacy against current email security controls |
| AD/LDAP | Target group membership lookup |

---

## 10. Open Questions

- Should we allow fully automated campaigns or require manual approval per campaign?
- How to handle vishing calls that reach voicemail (leave message or skip)?
- Should we test MFA fatigue (repeated push notifications) as part of the suite?
