# ThreatPulse Operations Strategy

**Status: ratified (2026-09-12). Teaming up in-progress; nothing here is "done".**
Companion to [ARCHITECTURE.md](./ARCHITECTURE.md), [ROADMAP.md](./ROADMAP.md), and the
live-data findings in [PLATFORM_ASSESSMENT.md](./PLATFORM_ASSESSMENT.md).

## 1. Operating doctrine

**Own the plane, rent the engine.**

- ThreatPulse is the **Tier-1 system of record** (L1 console): ingest, triage,
  alert/case lifecycle, assignment, resolution. Its state is authoritative.
- **Augur** is the **Tier-2 hub**: deep analysis, playbook execution, case
  management for anything escalated past L1. It can push lifecycle callbacks
  back to ThreatPulse.
- Everything else is an **engine**: Wazuh (telemetry source + EDR deep-dive),
  TheHive/Cortex (optional deep-IR), Grafana/Prometheus (observability),
  n8n (optional automation). Engines are replaced/upgraded/dropped freely; the
  console and its data model are not.
- Third-party apps are **backup / complementary only**. Morpheus, AlertFlow,
  EventFlow, LogSentry, playbook-builder etc. stay relevant where they earn it,
  but are never the system of record.

## 2. What we found live (2026-09-11)

Host clu5t3r (192.168.1.33, x5pyd3rx). TP = 29 containers across 13 compose
projects, shared with devops/monitoring/wazuh/augur/alertflow.

| Area | Finding | Consequence |
|---|---|---|
| `siem_logs.log_entries` | 13.3M rows / 13GB, **plain table**, ~3.2M rows/day, no retention | It *is* the telemetry spine and it is degrading |
| SIEM alerts/rules/TI | 0 rows everywhere | Detection lives nowhere reusable |
| `alerting_alerts` | 156K rows, 99.9% stuck `open` | Lifecycle never starts; triage impossible |
| `incidents` | 5, all open, `augur-playbook` | No resolution path |
| `correlation_alerts` / `registered_agents` | 0 | Warm halves |
| TP↔Augur bridge | live inbound (token auth), 3.2–6.6K events/day, 27 incidents, 20 soc investigations | Good bones; `event_webhooks` empty = no callbacks back |
| heartbeat | `Invalid port: '8000http:'`, `THREATPULSE_TOKEN` empty | Agent bootstrap drift |
| `alerting-service` Slack | channel "Rate limited" ≤ 0 deliveries, all logs `failed via: slack` | Notifications are decorative until fixed |
| LogSentry / AlertFlow / EventFlow | idle (stuck counters, zero 24h detections) | Pipeline is aspirational, not running |
| Host | 30Gi RAM, swap 7/8Gi used, loadavg 4.6, 564G free | Comfortable, but swap pressure is chronic |

## 3. Phased plan

### Phase 0 — Spine (storage + delivery)
- [x] **0.1** Telemetry discipline: `log_entries` is ephemeral telemetry (policy),
  excluded from backups.
- [x] **0.2** Hypertable migration: `prepare_timescale()` in
  `backend/siem-app/app/services/timescale.py` — promote `log_entries` to a
  Timescale hypertable (1-day chunks), reindex, compression (segmentby
  `level, source_name`), 2-day compression policy, 90-day retention. Runs
  idempotently at startup. *Deploy note: `migrate_data=TRUE` on 13GB is a
  one-time long startup; run during maintenance window.*
- [x] **0.3** Dedup + occurrence tracking in alerting-service: sha1 dedupe key,
  dedup window (default 3600s), merge on re-arrival (incr `occurrence_count`,
  roll `last_seen_at`, append notes), persisted to `alerting_alerts`.
- [x] **0.4** Converged delivery spine: Kafka-first normalized event bus
  (single event schema, one job per hop), replacing the multi-export scatter in
  LogSentry/AlertFlow/EventFlow and the redis-pubsub-only fan-out.
  Order-of-magnitude plan: schema (`timestamp, source, kind, entity, dims`,
  one-hot vectors), topic-per-source, siem-app/Kafka bridge, outbox with retry.

  *Deployed side lane* (`backend/kafka-bridge`, live 2026-09-21): a
  Kafka-first *side-bus* mirroring the Redis spine — subscribes to the four
  spine channels (`alert:new`, `correlation:alerts`, `threatintel:hits`,
  `ueba:alerts`) and publishes normalized events (`timestamp, source, kind,
  entity, dims` with severity one-hot vectors, topic-per-source `tp.sidebus.*`)
  to the existing alertflow Kafka broker (KRaft 3.9), without touching the
  spine or the TP→Augur export path. An in-process lens consumes the topics
  back (earliest) and exposes `GET /api/sidebus/coverage` with produced vs
  consumed counts + `delivered_pct` as the verification gate. Observed live:
  1,455/1,455 events delivered (100%), 0 lane errors, real Wazuh + correlation
  bursts mirrored bit-transparent. Self-healing loops (reconnect + backoff) and
  an idempotent `acks=all` producer keep the lane from mutating the spine.

### Phase 1 — Case lifecycle (Tier-1 system of record)
- [x] **1.1** Alert lifecycle: state machine in
  `backend/alerting-service/app/services/lifecycle.py`
  (`new → triaged → assigned → resolving → resolved`; lateral
  `→ escalated → in_augur → closed_by_augur`; `reopened` from terminal).
  Endpoints: `PATCH /alerts/{id}/transition`, `POST /alerts/{id}/escalate`
  (forwards via Augur channel, records `escalation_id`), `GET /alerts/{id}/transitions`,
  status filter on `GET /alerts/`. Reverse callback receiver
  `POST /webhooks/augur` (edits inbound `X-ThreatPulse-Token`, applied by Augur
  `event_webhooks`). Frontend: lifecycle badges, status filter chips,
  dedup `xN` badge, transition + escalate UI.
- [ ] **1.2** Case model: incidents move under the same lifecycle as alerts
  (case = resolve target; alert → case promotion path).
- [ ] **1.3** Triage queue: assign/sort/promote bulk ops; "my queue, open queue"
  views; SLA tags on high/critical.
- [x] **1.4** Escalation bundle to Augur: attach evidence pack (events, logs slice,
  ueba context, case timeline JSON) so Tier-2 has context in one webhook.
  *Done 2026-09-17 (integration plan Phase 8): structured `EscalationPackage`
  -> `POST /api/v1/integrations/threatpulse/escalation`, idempotent incident
  upsert keyed on `external_ref`.*
- [x] **1.5** Callback reconciliation: scheduled reconcile (Augur `event_webhooks`
  + TP reverse callback) against stale `in_augur`/`escalated` alerts.
  *Callback path fixed 2026-09-17 (payload carries `event_type`/`severity`,
  outbound webhook sends `X-ThreatPulse-Token`, `investigating` ->
  `in_progress`). Reconcile sweep landed 2026-09-18: `EscalationReconcile`
  background loop (default 300s) cross-checks every forwarded
  `escalated`/`in_augur` alert against Augur's
  `GET /api/v1/integrations/threatpulse/escalations/{id}` (added same day);
  missed accepted callbacks are healed back to `in_augur` (case refs
  backfilled), absent cases are logged/counted as orphans, transient lookup
  errors are counted. Exposed as `escalation_reconcile_*` Prometheus counters.
  Interval: `ESCALATION_RECONCILE_INTERVAL_SECONDS` (300), disabled until
  `AUGUR_ESCALATION_URL`/`AUGUR_INTEGRATION_KEY` are set.*

### Phase 2 — Wazuh as the real EDR source
- [ ] **2.1** Wazuh API adapter in TP: pull agents, alerts, syscheck, capabilities
  from `10.20.30.x`/55000. Replace the fake "EDR" page with TP-owned Wazuh data.
- [ ] **2.2** Model: Wazuh dashboard = deep-dive link only; TP = the summary and
  routing surface (per the "TP pulls API, dashboard is a link" decision).

### Phase 3 — Engines (rented)
- [x] **3.1** TheHive: keep as optionally-linked deep-IR (link in/out from TP
  incident detail); delete the internals only if unused for ~1 quarter.

  *Splunk bring-live lane (2026-09-22): the provisioned `splunk` container was
  down since 2026-08-27 (disk-recovery era) with config/data volumes intact. To
  free headroom for its 4GiB boot on a swap-exhausted host, the idle
  deep-IR engines `threatpulse-thehive-es` + `threatpulse-cortex-es` were
  stopped (reversible `docker start`; resume when Splunk lane is idle). Host
  udp:5514 (Splunk syslog input) collided with the siem-app spine receiver and
  was dropped from the Splunk compose (`5514:5514/udp` removed; syslog to HEC
  instead). Splunk back at `https://splunk.4rch3.io` (200, free license),
  +HEC on 8088 with a token in the `splunk_etc` volume. Verification: 200 live
  spine events pushed over the bridge via HEC, all indexed; `SigmaEngine`
  conversion bug found (mapping selections were dropped → empty SPL) and fixed
  with a new test suite; a real fixture rule converted to SPL
  (`Category="network" Level="ERROR"`) executed against Splunk → 150/150
  expected hits, 0 false positives on the non-matching set.*
- [ ] **3.2** Observability: verify alertmanager receivers actually deliver;
  instrument remaining services with `prometheus_client`; Grafana = read-only
  drill-down.
- [ ] **3.3** n8n: keep **only** if automation demand appears; otherwise remove.

### Phase 4 — Hardening
- [ ] **4.1** Routing: rescue orphaned console pages (System Status, Network
  Monitor, Automation, etc.) into the nav or delete them; no dead tabs.
- [ ] **4.2** Remove dead code: mash 8 undeployed backend dirs; Node 22 builder;
  FastAPI pin alignment; pg 17 upgrade.
- [ ] **4.3** Agent: fix heartbeat bug (`'8000http:'`), set `THREATPULSE_TOKEN`,
  add agent to the CI matrix.
- [ ] **4.4** Notifications: fix Slack rate-limit (fresh token + retry/backoff,
  or drop Slack, use Discord/Telegram).
- [ ] **4.5** Secrets/env: AUGUR_CALLBACK_TOKEN etc. into vault/.env config
  pipeline; confirm `augur_callback_token` never lands in code.

### Phase 5 — Deploy & observe
- [ ] Commit + push → forgejo CI/CD → clu5t3r. Watch: migration runtime on
  startup, hypertable chunk policy, dedup ratio on `alerting_alerts`
  (expect big collapse of 156K rows to deduped count), Slack delivery, callback
  round-trip on a test escalation (manually fire one alert and watch
  `new → escalated → in_augur → closed_by_augur`).

## 4. Non-negotiables

1. **TP is the source of truth.** No engine writes TP state; TP writes to Augur.
2. **Callbacks are push, reconciliation is pull.** Never poll for the other side.
3. **Dedup by design.** The pipeline that re-delivers 3.2K/day *must not* create
   N alert records.
4. **Secrets never in code.** Callback tokens, API keys → env/vault only.

## 5. Open questions

- Do we retire the legacy `POST /alerts/{id}/analyze` once the canonical
  `/transition` path is battle-tested? (Keep for now — SIEM/Vulns surfaces
  still call it.)
- Keep persisted `alerting_alerts` capped (retention) once dedup collapses it?
- Kafka vs. augmented redis-pubsub for Phase 0.4 — decision pending; default
  to Kafka-first spine.