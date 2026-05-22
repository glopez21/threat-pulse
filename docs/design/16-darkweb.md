# Real-Time Dark Web Monitoring

**Status:** Research  
**Priority:** Low  
**Owner:** Threat Intelligence Team  
**Dependencies:** Tor proxy, Telegram Bot API, NLP classification pipeline

---

## 1. Objective

Deploy a Tor-based crawler that continuously monitors dark web paste sites, forums, and Telegram channels for mentions of the organization's assets — company names, domains, email addresses, IP ranges, and code signatures. Findings are matched against the asset inventory, enriched, and surfaced as alerts.

---

## 2. Architecture

```
┌─────────────┐     ┌──────────────┐     ┌───────────────┐
│ Tor Proxy    │────>│ Crawler       │────>│ Parser &      │
│ (stem/       │     │ Scheduler    │     │ Extractor     │
│  socks)      │     │ (Redis Queue)│     │ (NLP + regex) │
└─────────────┘     └──────────────┘     └───────────────┘
                           │                      │
                           v                      v
                    ┌──────────────┐     ┌───────────────┐
                    │ Target List  │     │ Asset Matcher │
                    │ (paste sites │     │ (fuzzy match) │
                    │  , forums,   │     └───────────────┘
                    │   Telegram)  │            │
                    └──────────────┘            v
                                         ┌───────────────┐
                                         │ Enrichment    │
                                         │ (context,     │
                                         │  translation, │
                                         │  screenshot)  │
                                         └───────────────┘
                                                │
                                                v
                                         ┌───────────────┐
                                         │ Alert Engine  │
                                         └───────────────┘
                                                │
                                                v
                                         ┌───────────────┐
                                         │ Threat-Intel  │
                                         │ Pipeline      │
                                         └───────────────┘
```

### 2.1 Components

#### 2.1.1 Tor Proxy

- Python `stem` library to control Tor daemon
- SOCKS5 proxy on localhost:9050
- Automatic circuit rotation every 10 requests
- New Tor identity after connection errors / CAPTCHA detection
- Fallback to multiple Tor instances for parallel crawling

#### 2.1.2 Crawler Scheduler

- Redis-backed task queue (RQ / Celery)
- Crawl frequency per target:
  - Paste sites: every 5 minutes
  - Forums: every 30 minutes
  - Telegram channels: real-time (via MTProto)
- Respect `robots.txt` only on clearnet mirrors
- Rate limiting: 1 request per 3 seconds per Tor circuit

#### 2.1.3 Parser & Extractor

- HTML → text extraction (trafilatura/readability)
- Regex extraction patterns:
  - Email addresses
  - Domain names (including subdomains)
  - IPv4/IPv6 addresses
  - URLs
  - Bitcoin/crypto wallet addresses
  - API keys and secrets (pattern-matched)
- NLP entity extraction (spaCy NER for company names, person names)
- Language detection (fastText)
- Translation pipeline for non-English content (OPUS-MT)

#### 2.1.4 Asset Matcher

- Loads asset inventory from asset management service regularly
- Fuzzy matching (Levenshtein distance < 0.2 normalized) for domain names
- Exact matching for email addresses, IPs, crypto addresses
- Domain cousin detection (e.g., `mycornpany.com` vs `mycompany.com`)
- Confidence scoring: `[0, 1]` based on match quality and source credibility

#### 2.1.5 Enrichment

- Screenshot of the page (headless Chromium via Tor)
- Archive page content to local storage (WARC format)
- WHOIS lookup on mentioned domains
- VirusTotal check on mentioned IPs/URLs
- Translation of surrounding context (if non-English)
- MITRE ATT&CK mapping of the threat type

#### 2.1.6 Alert Engine

- Severity classification:
  - **Critical:** Credential leak, source code leak, planned attack
  - **High:** Data leak (internal docs), executive targeting
  - **Medium:** Company mention in forum, domain cousin registration
  - **Low:** Email mention, general monitoring
- Alert deduplication (hash of content snippet + asset)
- Alert aggregation (same asset across multiple sources)
- Notification routing: Slack / PagerDuty / email per severity

---

## 3. Target Sources

### 3.1 Paste Sites (.onion)

| Site | URL (.onion) | Crawl Strategy |
|------|-------------|----------------|
| Dread | dreadditeblidnn.pw... | Forum scraping |
| Pastebin (mirrors) | Various | Recent pastes |
| DeepPaste | deeppaste... | Recent pastes |
| Ghostbin (mirrors) | Various | Recent pastes |
| Ransomware leak sites | Per-group | Updated on new victim |
| Data leak marketplaces | Various | New listings |

### 3.2 Forums (.onion & clearnet mirrors)

| Forum | Focus | Crawl Strategy |
|-------|-------|----------------|
| XSS | Russian exploit forum | New threads |
| Exploit.in | Russian hacking | New threads |
| RaidForums (mirrors) | Data trading | New posts |
| BreachForums | Data trading | New posts |
| Various carding forums | Financial crime | Keywords search |

### 3.3 Telegram

- Official channels of ransomware groups, hacktivists
- Data leak announcement channels
- Private groups with invite-based access (manual onboarding)
- via Telethon / MTProto API with authenticated session

### 3.4 Other

- IRC channels (rare, manual)
- Discord servers (via self-bot, limited)
- ICQ channels (Russian crime groups)

---

## 4. Crawler Implementation Notes

```python
# Crawler pseudocode
class DarkWebCrawler:
    def __init__(self):
        self.tor_session = tor_session()
        self.redis_queue = redis_client()
        self.seen_urls = redis_set("seen_urls", ttl=86400 * 30)

    def crawl_paste(self, url):
        if self.seen_urls.contains(url):
            return
        content = self.tor_session.get(url)
        self.seen_urls.add(url)
        extracted = self.extract_entities(content)
        matches = self.asset_matcher.match(extracted)
        if matches:
            self.enrich_and_alert(url, content, matches)

    def run_forever(self):
        while True:
            target = self.redis_queue.pop()
            try:
                self.crawl_paste(target.url)
            except TorError:
                self.tor_session.renew_identity()
                self.redis_queue.push(target)  # retry
            time.sleep(3)
```

---

## 5. Asset Inventory Matching

The system maintains a local cache of assets for rapid matching:

| Asset Type | Source | Match Method |
|------------|--------|-------------|
| Company names | Asset DB | spaCy NER + exact match |
| Domains | Asset DB + WHOIS | Exact + Levenshtein (cousin detection) |
| Email addresses | HR feed (hash only) | bcrypt hash comparison |
| IP ranges | Network DB | CIDR containment check |
| Code signatures | Dev signing keys | Exact match |
| Brand names | Marketing input | Regex + fuzzy |
| Executive names | HR feed | Exact match |

**Privacy:** Employee email addresses are stored as bcrypt hashes only. Matching is done by hashing candidate emails from dark web and comparing hashes.

---

## 6. Alert Format

```json
{
  "id": "dw-20240522-001",
  "timestamp": "2026-05-22T14:30:00Z",
  "source": {
    "type": "paste_site",
    "url": "http://deeppaste.../abc123",
    "screenshot_url": "https://internal/screenshots/abc123.png",
    "archive_url": "s3://darkweb-archive/abc123.warc.gz"
  },
  "assets_matched": [
    {"type": "domain", "value": "acmecorp.com", "confidence": 0.95},
    {"type": "email_hash", "value": "$2b$12$...", "confidence": 1.0}
  ],
  "severity": "high",
  "summary": "AcmeCorp database dump posted on DeepPaste (12K records)",
  "extracted_context": "...excerpt of surrounding text...",
  "matched_rules": ["credential_leak", "pii_exposure"],
  "status": "new"
}
```

---

## 7. Metrics

| Metric | Target | Description |
|--------|--------|-------------|
| Sources monitored | > 50 | Active dark web sources |
| Crawl latency | < 10 min | Time from post to detection |
| False positive rate | < 10% | Non-relevant matches |
| Precision | > 80% | Relevant matches / total matches |
| Recall | > 60% | All relevant content detected |
| Enrichment time | < 2 min | Time to screenshot + analyze |
| Alert volume | < 100/day | Manageable alert load |

---

## 8. Legal & Risk

| Risk | Mitigation |
|------|-----------|
| Accessing illegal content | Crawler skips known CSAM/weapons markets; legal review of target list |
| Attribution to organization | Crawler exits through Tor; no identifying headers; separate infrastructure |
| Terms of service violation | Only crawls .onion sites (no ToS) and public Telegram channels |
| Data retention | Archived content deleted after 90 days; alerts retained per retention policy |
| Legal jurisdiction | Infrastructure in jurisdiction with authorized security testing exemptions |

---

## 9. Integration Points

| System | Integration |
|--------|-------------|
| Threat-intel pipeline | STIX 2.1 indicators pushed to MISP |
| SIEM | Alerts forwarded via Syslog / Kafka |
| SOAR | Playbook triggered on critical/high alerts |
| Asset management | Pulls asset list for matching |
| Case management | Alert opens case in SOC platform |

---

## 10. Open Questions

- Should we crawl clearnet paste sites too (Pastebin, Ghostbin) or just .onion?
- How to handle invite-only Telegram groups and private forums?
- LLM-based summarization of found content — worth the latency/cost tradeoff?
