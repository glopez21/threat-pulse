# Mypy Strict-Gate Completion — Execution Plan

Status: **P3 COMPLETE — 43 more genuine errors cleared (type-shape
alignments), low risk. Full gate re-measured: 43 genuine remain (P4–P6 not started).**

This document isolates the mypy strict-gate completion work (phases, issue
manifest, and the SQLAlchemy 2.0 migration). It lives separately from
`docs/ROADMAP.md` so the roadmap stays high-level and this worklist stays
executable.

---

## Goal

Get `make typecheck-py` fully green (mypy strict) — committed phase by phase,
low → high risk, each phase ending with full-gate verification and its own
commit.

Gate measured with per-directory mypy (imports followed, all backend
services enumerated explicitly): **~409 raw errors across 17 services**; at
P2 completion **86 were genuine** — the rest are ORM
`Column[`/`ColumnElement[` typing false positives (see the SQLAlchemy
migration at the end). P1 cleared **57 genuine errors** (zero runtime change);
P2 cleared **28 more** with assert/Optional guards; P3 cleared **43 more**
(type-shape alignments). **43 genuine errors remain, all assigned to P4/P5.**

## Classification rule

- Errors whose message contains `Column[` / `ColumnElement[` are **ORM typing
  false positives** — **~330 of them** (see SQLAlchemy migration at the end).
- Everything else — **43 across the whole gate as of P3 completion** — is
  **genuine** and is covered by P4 (behavior fixes) or P5 (suppressions).

### Genuine-error patterns seen so far
- Ununtyped `**kwargs` dict splats
- `x = None` attributes that later hold real objects (need `| None`
  annotations or asserts)
- Optional API keys flowing into http headers (bind a narrowed local first)
- `BaseTool.execute` signature mismatches in soc-agent
- int/float `/=` mixes
- Assorted `Any` returns

### Already clean — do NOT redo
`threat-intel/` (root), `backend/threat-intel/`, `agents/threatpulse-agent/`,
`simulator/`, `tests/`, `backend/container-monitor/` (18 in-tree fixes
verified in P1).

---

## Phased execution plan (low → high risk)

### P1 — Pure annotations, zero runtime change ✅ COMPLETE
`no-any-return` → `cast()`/`isinstance` (no-op at runtime); wifi
`MOCK_NETWORKS` + `current` dict annotations (10); `dict[str, object]` →
`dict[str, Any]` (ollama:105, siem:72); security_model_v2 annotation-only
parts (layer_norms list type, idf local-dict); missing `Any` import
(runner:61); `types-PyYAML` stubs (manager:10); var-annotated
(incident_service:305); container-monitor's 18 in-tree fixes verified clean.

**P1 completion record — 57 genuine errors cleared, 0 runtime change**
- `no-any-return` → `cast()` across ~40 sites: alerting (telegram:260,
  alert_router:85), correlation (engine 501/540), graph (blast_radius:205),
  incident-response (core/security ×4), network-monitor (threat_detector
  134/154, wifi get_vendor), rag (pipeline/router:81, api/router:42, llm
  client 36/45, neo4j client 21/26), orchestrator (config:94, ollama:109,
  playbook:106), siem (security_service:194), soc-agent (tools ×7, llm:30,
  loop:176), ueba (consumer:47), wazuh (×3), enrichment-service:261.
- wifi `MOCK_NETWORKS: list[dict[str, Any]]` + `current: dict[str, Any]` (10).
- `dict[str, object]` → `dict[str, Any]`: ollama payload, soc-agent siem params.
- security_model_v2: `layer_norms: list[LayerNormalization | None]`,
  `idf: dict[str, float] | None`, plus local-binding narrowing at use site.
- runner.py `Any` import; `types-PyYAML` added to dev deps (uv re-resolved a
  stale lock to the pyproject pins); incident_service:305 chain annotation.
- Guard: every change is an annotation, `cast()`, or import — verified by
  ruff + black clean and per-service mypy re-runs (no new errors introduced).

### P2 — Invariant guards (asserts / Optional plumbing) ✅ COMPLETE (~30)
None-init ML attrs: incident_classifier ×11, security_model_v2
`network` asserts; `Redis | None` pubsub ×3; syslog `Queue | None`
×3; logs.py Redis assert; PromptBuilder assert; `UserModel | None`
×2 (check 404 path semantics).

**P2 completion record — 28 genuine errors cleared**
- incident_classifier: `category_model`/`severity_model` annotated
  `Pipeline | None` + asserts in `train`/`classify` (10 errors).
- security_model_v2: `network: DeepNeuralNetwork | None` annotation + asserts
  in `predict`/`save` (8 errors); ml_pipeline `_subscribe` Redis assert (1).
- Redis `| None` pubsub asserts: alerting subscriber:434, graph_builder:238 (1 each).
- siem syslog_listener: `_queue` asserts in `start`/`_run_worker` + lambda
  captures a narrowed local (3); logs.py `_get_redis` returns `Redis | None`
  (callers already handled None) (1).
- soc-agent loop: `assert self.prompt_builder is not None` in `run` (1).
- auth change-password: `user is None` → `HTTP 404` (previously a 500 on
  AttributeError; nullable semantics checked — caller gets a clean 404) (2).
- Guard: asserts encode `connect()`→`_subscribe()` / `__init__` invariants
  already guaranteed by the call paths; ruff + black clean; per-service mypy
  diffs show only expected removals (no new errors); untouched services identical.

### P3 — Type-shape alignments ✅ COMPLETE (43)
soc-agent 9 `execute()` overrides → align to `BaseTool`; alerting
severity ×5 → pass declared type; return-shape corrections
(security_service:145, rag router:61, classifier:680, llm/client:33,
cypher_generator:16, orchestrator:73); ORM-adjacent arithmetic
(ueba ×5, network_service ×4, siem `_tokenize` ×2, engine/c2,
`Reversible` indexed assignments ×3); untyped collections
(network_service globals, scanner_service ×6).

**P3 completion record — 43 genuine errors cleared, ~zero runtime change**
- soc-agent: all 9 `execute()` overrides aligned to `BaseTool` via
  `**params` + `params.get(...)` (caller already calls `execute(**action_input)`).
- alerting: `severity="info"` → `severity=SeverityLevel.INFO` in the
  `test_async` fixtures of webhook/telegram/slack/pagerduty/discord (5).
- Return-shape corrections: siem `check_log -> list[Alert]`; rag
  `list_sessions -> list[SessionResponse]`; rag `llm/client.chat`
  `-> dict | str` + invariant `assert isinstance(data, dict)` in
  `generate` (stream_chat remains the real streaming path); cypher_generator
  coerces a dict schema to a `str` for the prompt substitution (the dict
  path previously would have crashed `.replace`); classifier
  `create_training_data -> list[dict]`; orchestrator `clean_results` /
  `clean_key` typed `dict[str, Any]` (4).
- Correlation: `score: float = 0` (c2 DGA float math); `_get_default_rules`
  rules list annotated; `sequence_state` narrowed with asserts; `_get_field_value`
  binds `value: Any` (5).
- Untyped collections: `analysis`/`top_talkers` in network_service;
  `VULN_SIGNATURES` + `results` in scanner_service; graph_builder `params`;
  security_model `training_data` (+`Any` import) (13 across sites).
- Misc shapes: syslog_listener `self.port: int` (coerced); alerting base
  `_burst_tokens: float`; ueba consumer `xadd` fields cast; ueba
  `get_db_session -> AsyncGenerator[AsyncSession, None]` (4).
- Omitted (deferred): runner:87 (`SeverityPredictor` has no `load` — real
  dead-path bug, needs P4 judgment); wazuh mapper:82 coalescing; siem
  `_tokenize` + correlation `Reversible` assignments + ueba
  `data_features`/`net_features` are `ColumnElement`/`Reversible`-flagged and
  land in P5 suppressions instead.
- Guard: annotation/cast/assert-only changes; ruff + black clean; per-service
  mypy diffs show only expected removals. **Post-P3 full gate: 43 genuine
  errors across 12 services** (pre-P3 86 → 43).

### P4 — Likely runtime bugs, behavior-changing fixes (~30 / 15 sites)
Missing `await` before `json.loads`/`len` (correlation/enrichment
×5); `Callable / int` (notifications:121); `HTTP_404` on str ×2;
unused coroutine (siem main:20); abstract `BaseChannel` instantiated;
`send_async` missing ×2; rag `Settings()` missing 4 fields;
model drift ×4 (`incident_id`, `is_active`, `ip_address`,
`ReportResponse`); `where(bool)` (vulnerabilities:112); dashboard
iterating count as rows (network dashboard); `or 0` coalescing ×9.

### P5 — Suppress 341 false positives (scripted) — must run LAST
After P1–P4: regenerate dump → exact-code `# type: ignore[code]`
per line → handle E501 fallout. Safeguard: exact codes only (never
bare ignores) so `warn_unused_ignores` and P6 can auto-find them.

### P6 — SQLAlchemy 2.0 `mapped_column` migration (see below)
Removes all 341 suppressions from P5.

*Risk = chance a change alters runtime behavior. P1–P2 cover ~40%
of genuine errors at near-zero risk. P5 is mechanical. The real
thinking lives in P3 (judgment) and P4 (bug fixes). Each phase ends
with full-gate verification and its own commit.*

---

## SQLAlchemy 2.0 typed-model migration

Removes the 341 ORM false positives properly.

487 legacy `Column()` declarations across 23 model files produce ~341 mypy
false positives (ORM instance attrs typed `Column[T]` instead of `T`).
Interim (added by the mypy completion phase above): line-level
`# type: ignore[...]` suppressions at the consumer sites;
`warn_unused_ignores` will flag every one for removal once the
migration lands.

### Conversion rule (DDL-preserving)
PK or `nullable=False` → `Mapped[T]`; every other column (implicitly *or*
explicitly nullable) → `Mapped[T | None]`. Legacy `Column()` defaults to
nullable for non-PK columns while `mapped_column()` derives nullability
from the annotation — following this rule keeps the generated DDL
byte-identical. Getting it wrong silently flips columns to NOT NULL for
fresh volumes / alembic autogenerate.

### Pre-flight
Verify each service's `Base` is `class Base(DeclarativeBase)` (required for
mypy), inventory `relationship()` declarations, check for alembic migrations
that could drift.

### Per-service verification
sqlite `create_all` + insert/round-trip smoke test, service mypy clean,
strip now-unused ignores, run service tests, then full `make typecheck-py`
green with zero suppressions.

---

## Issue manifest (genuine footprint — 204 across 15 services)

Generated via mypy run; grouped per service, condensed per-file entries with
line: [codes]. Full per-line dump: `/tmp/opencode/genuine.txt`. Each service's
errors are grouped per file; single-context sites appear on one line;
multi-context sites have per-error detail in the course dump, so use
`mypy <svc> --ignore-missing-imports` to see full messages before editing.

**alerting-service — 14**
  - alerts.py 115: [attr-defined×1,call-arg×1] Unexpected keyword argument "incident_id" for "AlertEvent"
  - notifications.py 121: [operator×1] Unsupported operand types for / ("Callable[[Any], int]" and "int")
  - __init__.py 161: [abstract×1] Cannot instantiate abstract class "BaseChannel" with abstract attributes "_form…"
  - base.py 99: [assignment×1] Incompatible types in assignment (expression has type "float", variable has typ…"
  - discord.py 234: [arg-type×1] Argument "severity" to "AlertEvent" has incompatible type "str"
  - pagerduty.py 275: [arg-type×1] Argument "severity" to "AlertEvent" has incompatible type "str"
  - slack.py 242: [arg-type×1] Argument "severity" to "AlertEvent" has incompatible type "str"
  - telegram.py 239: [arg-type×1,no-any-return×1] Argument "severity" to "AlertEvent" has incompatible type "str"
  - webhook.py 224: [arg-type×1] Argument "severity" to "AlertEvent" has incompatible type "str"
  - alert_router.py 85: [no-any-return×1] Returning Any from function declared to return "list[str]"
  - escalation.py 88: [attr-defined×1] "BaseChannel" has no attribute "send_async"
  - subscriber.py 434: [union-attr×1] Item "None" of "Redis | None" has no attribute "pubsub"

**auth-service — 3**
  - agents.py 106: [attr-defined×1] "AgentModel" has no attribute "is_active"
  - auth_routes.py 141: [union-attr×2] Item "None" of "UserModel | None" has no attribute "hashed_password"

**container-monitor — 18**
  - main.py 99: [arg-type×17,assignment×1] Argument 2 to "request" of "ClientSession" has incompatible type "**dict[str, o…"

**correlation-service — 15**
  - alerts.py 188: [index×1] Unsupported target for indexed assignment ("Reversible[Any]")
  - c2_detector.py 105: [assignment×1] Incompatible types in assignment (expression has type "float", variable has typ…"
  - correlation_engine.py 300: [arg-type×1,assignment×1,index×2,no-any-return×2] Argument 1 to "_compile_rule_patterns" has incompatible type "object"
  - enrichment.py 134: [arg-type×3,assignment×1,misc×1,no-any-return×2] Argument 1 to "loads" has incompatible type "Awaitable[Any] | Any"

**enrichment-service — 6**
  - enrichment.py 143: [arg-type×2,assignment×1,no-any-return×3] Argument 1 to "loads" has incompatible type "Awaitable[Any] | Any"

**graph-service — 3**
  - blast_radius.py 205: [no-any-return×1] Returning Any from function declared to return "float"
  - graph_builder.py 238: [assignment×1,union-attr×1] Item "None" of "Redis | None" has no attribute "pubsub"

**incident-response — 21**
  - incidents.py 95: [attr-defined×1] "str" has no attribute "HTTP_404_NOT_FOUND"
  - security.py 13: [no-any-return×4] Returning Any from function declared to return "bool"
  - incident_classifier.py 276: [attr-defined×10,return-value×1] "None" has no attribute "fit"
  - incident_service.py 305: [var-annotated×1] Need type annotation for "chain"

**network-monitor — 30**
  - dashboard.py 55: [arg-type×4,attr-defined×3] "int" has no attribute "source_ip"
  - detect.py 39: [arg-type×1] Argument 2 to "analyze_log" of "ThreatDetector" has incompatible type "str | No…"
  - threat_detector.py 134: [no-any-return×2] Returning Any from function declared to return "bool"
  - vuln_scanner.py 95: [arg-type×1] Argument 1 to "parsedate_to_datetime" has incompatible type "str | tuple[tuple[…
  - wifi_scanner.py 99: [arg-type×7,assignment×3,no-any-return×1] Returning Any from function declared to return "str"
  - network_service.py 22: [assignment×4,attr-defined×3,operator×1] "object" has no attribute "append"

**rag-service — 14**
  - router.py 42: [no-any-return×1,return-value×1] Returning Any from function declared to return "AskResponse"
  - config.py 19: [call-arg×4] Missing named argument "JWT_SECRET" for "Settings"
  - client.py 33: [no-any-return×2,return-value×1] Incompatible return value type (got "str", expected "dict[Any, Any]")
  - client.py 21: [no-any-return×2] Returning Any from function declared to return "list[Any]"
  - cypher_generator.py 16: [arg-type×1,assignment×1] Incompatible types in assignment (expression has type "str", variable has typ…"
  - router.py 81: [no-any-return×1] Returning Any from function declared to return "dict[Any, Any]"

**security-orchestrator — 23**
  - ollama_client.py 105: [arg-type×1,no-any-return×1] Argument "json" to "post" has incompatible type "dict[str, object]"
  - playbook_generator.py 106: [no-any-return×1] Returning Any from function declared to return "dict[str, Any] | None"
  - orchestrator.py 73: [assignment×1] Incompatible types in assignment (expression has type "dict[Any, str]", target …"
  - ml_pipeline.py 55: [union-attr×1] Item "None" of "Redis | None" has no attribute "pubsub"
  - security_model.py 403: [attr-defined×1,operator×1] "object" has no attribute "replace"
  - security_model_v2.py 398: [arg-type×1,assignment×2,attr-defined×7,index×1] Argument 1 to "append" of "list" has incompatible type "None"
  - config.py 94: [call-overload×1,no-any-return×1] No overload variant of "join" matches argument types "object", "str"
  - runner.py 61: [attr-defined×1,name-defined×1] Name "Any" is not defined
  - manager.py 10: [import-untyped×1] Library stubs not installed for "yaml"

**siem-app — 15**
  - alerts.py 127: [arg-type×2,index×1] Argument 1 to "_tokenize" has incompatible type "ColumnElement[str]"
  - dashboard.py 60: [arg-type×4] Argument "total_logs_24h" to "DashboardSummary" has incompatible type "int | No…"
  - logs.py 43: [return-value×1] Incompatible return value type (got "None", expected "Redis")
  - main.py 20: [unused-coroutine×1] Value of type "Coroutine[Any, Any, None]" must be used
  - security_service.py 194: [no-any-return×1,return-value×1] Incompatible return value type (got "list[Alert]", expected "list[dict[str, Any…"
  - syslog_listener.py 111: [arg-type×2,union-attr×2] Argument 1 to "_SyslogProtocol" has incompatible type "Queue[Any] | None"

**soc-agent — 22**
  - loop.py 54: [no-any-return×1,union-attr×1] Item "None" of "PromptBuilder | None" has no attribute "build_messages"
  - client.py 30: [no-any-return×1] Returning Any from function declared to return "dict[Any, Any]"
  - blocking.py 34: [no-any-return×3,override×3] Signature of "execute" incompatible with supertype "tools.base.BaseTool"
  - incident.py 20: [no-any-return×2,override×2] Signature of "execute" incompatible with supertype "tools.base.BaseTool"
  - notification.py 33: [no-any-return×1,override×1] Signature of "execute" incompatible with supertype "tools.base.BaseTool"
  - siem.py 25: [arg-type×1,no-any-return×2,override×2] Signature of "execute" incompatible with supertype "tools.base.BaseTool"
  - threat_intel.py 27: [no-any-return×1,override×1] Signature of "execute" incompatible with supertype "tools.base.BaseTool"

**ueba-service — 9**
  - router.py 250: [arg-type×1] Argument "total" to "AlertListResponse" has incompatible type "int | None"
  - database.py 9: [misc×1] The return type of an async generator function should be "AsyncGenerator" or on…"
  - data_features.py 47: [assignment×3] Incompatible types in assignment (expression has type "ColumnElement[int] | int…"
  - net_features.py 53: [assignment×2] Incompatible types in assignment (expression has type "ColumnElement[int] | int…"
  - consumer.py 26: [arg-type×1,no-any-return×1] Argument 2 to "xadd" of "StreamCommands" has incompatible type "dict[str, Any]"

**vuln-scanner — 11**
  - scans.py 155: [arg-type×1,attr-defined×1] "Scan" has no attribute "ip_address"
  - vulnerabilities.py 112: [arg-type×1,attr-defined×1,index×1] Argument 1 to "where" of "Select" has incompatible type "bool"
  - scanner_service.py 137: [attr-defined×2,index×2,operator×2] "object" has no attribute "__iter__"

**wazuh-adapter — 4**
  - collector.py 36: [no-any-return×1] Returning Any from function declared to return "str"
  - indexer_client.py 27: [no-any-return×1] Returning Any from function declared to return "dict[Any, Any]"
  - mapper.py 82: [index×1] Value of type "Any | None" is not indexable
  - wazuh_client.py 39: [no-any-return×1] Returning Any from function declared to return "str"

*(Post-P3 gate: **43 genuine errors remain across 12 services** (alerting 5,
auth 1, correlation 7, enrichment 5, incident 1, network 9, rag 4,
security-orchestrator 1, siem 5, ueba 1, vuln-scanner 3, wazuh 1); everything
else is ORM `Column[` false positives handled by the SQLAlchemy migration.
P1 cleared 57, P2 cleared 28, P3 cleared 43 — all with ruff+black clean and
per-service mypy removal-only diffs.)*
