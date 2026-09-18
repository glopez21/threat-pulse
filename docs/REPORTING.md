# Reporting — Supervisor Review Layer (SOC Reports)

> **Locked 2026-09-18.** Scope agreed: per-alert reports + a daily digest that
> aggregates **both tiers** (TP tier-1 work **and** Augur case work) into one
> doc, grouped by analyst, with a **ready-for-review** handoff so a SOC chief /
> senior engineer can audit all work. Markdown-first; no PDF in v1.

---

## 1. Why

Triage work is invisible unless someone reviews it. A daily report gives the
supervisor a single artifact answering the three questions you care about:

1. **What happened?** — which alerts fired, from what sources, at what severity.
2. **What was done?** — who triaged it, what transitions, what notes were written.
3. **What steps were taken?** — escalations sent, Augur cases opened, playbooks
   run, SLA outcomes, closures.

Bonus (interview + discipline value): the report **forces clean analyst notes**,
because notes become the narrative. It is also the "receipts" layer that ties
case rehearsals (`/home/w01f/projects/case-studies/`) to the articles index
(`/home/w01f/projects/articles/`).

## 2. Report types

| Report | Granularity | Cadence | Audience |
| --- | --- | --- | --- |
| **Per-alert report** | One alert's full lifecycle | On demand (button on alert row) | Working note / handoff |
| **Daily digest** | All triaged alerts + their Augur cases for a day | Nightly batch (configurable `date`) | Supervisor / SOC chief |

## 3. Data sources (all already exist — no new capture)

**ThreatPulse (tier-1):**
- `GET /api/v1/alerts` / `GET /api/v1/alerts/{id}` — metadata, severity,
  source, source_ip, user, techniques, occurrence count
- `GET /api/v1/alerts/{id}/transitions` — the "what was done" trail (timestamps)
- `analyst`, `analyst_notes`, `analyzed_at`, `escalation_id`, `augur_case_url`,
  status/terminal state

**Augur (tier-2) — fetched per escalated alert via `augur_case_id`/`url`:**
- Case severity/SLA tier, comments (→ `[augur]` note sync), timeline entries,
  evidence items, playbook references, terminal case status

## 4. Report content spec

### Per-alert report
- **Header**: id, title, severity, source, assets, techniques, first/last seen
- **What happened**: rule/correlation summary, occurrence count
- **What was done**: transition trail (state, timestamp, analyst, note) in order
- **Steps taken**: escalation package summary, case link/url, Augur comments,
  SLA outcome (for escalated), final closure state
- **Outcome**: disposition + one-line rationale (the five-beat in text form)

### Daily digest (Markdown)
```
# SOC Daily Report — <date>
## Summary
  - total triaged / escalated / resolved / deferred / reopened
  - volume by severity, volume by source, top techniques, top source IPs
  - repeat offenders (IoCs/alerts), SLA adherence, reconcile/orphan flag count
  - **in-flight vs closed** — ALL triaged alerts are included, regardless of
    terminal state (open/in-flight shown with their current status)
## By analyst
  ### <analyst> — <n> alerts
    - per-alert one-liners (id, title, current status, disposition, note snippet)
    - embedded per-alert report links
## Tier-2 (Augur)
  - cases opened/closed, their SLA outcomes, playbook references, comments added
## Needs attention
  - ready-for-review handoffs, deferred items with revisit dates, orphans
```
Grouping is **by analyst first** (as agreed), then by disposition. The digest
"day" boundary is computed in **UTC by default** (`report_timezone` config can
switch it); timestamps are rendered UTC + local so chief and analyst agree on
the period.

## 5. ReportRecord model + workflow

New table `report_records` in the alerting service DB (TP owns the digest; it
*queries* Augur for case enrichment):

| Field | Type | Notes |
| --- | --- | --- |
| `id` | int PK | |
| `report_type` | str | `per_alert` \| `daily` |
| `entity_id` | int? | alert id for per-alert; null for daily |
| `report_date` | date? | day the daily covers |
| `status` | str | `draft` → `ready_for_review` → `reviewed` |
| `markdown` | text | rendered artifact (served/downloadable) |
| `generated_at` / `marked_ready_at` / `reviewed_at` | timestamps | |
| `reviewer` | str? | who acknowledged it |
| `review_notes` | text? | supervisory comments |

**Workflow:** nightly batch generates `draft` digests → supervisor clicks
**"Ready for review"** on a day's digest (waiting for a high-level engineer /
SOC chief) → they review and mark `reviewed` (optionally with `review_notes`).
Only `ready_for_review`/`reviewed` digests appear in the leadership view.

## 6. Proposed endpoints (alerting service)

| Endpoint | Purpose |
| --- | --- |
| `GET /api/v1/reports/alert/{alert_id}` | per-alert markdown (on demand) |
| `GET /api/v1/reports/daily?date=YYYY-MM-DD` | generate + return digest markdown |
| `POST /api/v1/reports/daily/{id}/ready` | flip digest → `ready_for_review` |
| `POST /api/v1/reports/{id}/review` | mark `reviewed` + `review_notes`/`reviewer` |
| `GET /api/v1/reports/daily?status=ready_for_review` | supervisor queue |
| `GET /api/v1/reports/{id}/download` | raw `.md` file |

Built as a module inside the alerting service (no new microservice — RAM is
scarce on the $12 VPS).

**Access model (decided):** analysts see their own sections; the SOC
chief / senior-engineer role (`chief`/`share` scope) sees the full digest and
the supervisor queue; per-alert reports are viewable by anyone with alert
access. Endpoints honor the existing auth roles.

## 7. Sequencing (rides the UI plan, order locked 2 → 3 → 1 → 4)

| Step | What | Together with |
| --- | --- | --- |
| R1 | ReportRecord model + per-alert + daily endpoints, nightly batch, supervisor queue API | UI #2 (chain/case visibility), #3 (needs-attention filter) |
| R2 | "Generate Report" button on alert row + digest view + ready/review buttons in UI | UI #1 (inline triage queue) |
| R3 | Metrics strip pulls MTTD/MTTR + digest summary into dashboard | UI #4 (ops metrics strip) |

## 8. What it produces (portfolio receipts)

- A print-quality daily digest for your case-study rehearsals (feeds
  `_CASE_WRITEUP_TEMPLATE.md`).
- The "supervisor reviewed my work" story for interviews — real artifacts, real
  workflow, real discipline.

## 9. Future additions (parked)

- HTML rendering + PDF export (currently `ROADMAP.md`/NEXT_SESSION 7.2 stub)
- Scheduled email/Slack digest delivery
- Augur-side supervisor view (case reports per analyst)
- Compliance-style retention/period rollups
- Review audit trail history (who reviewed what, when, notes diff)

## 10. Decisions (locked 2026-09-18)

1. **In-flight alerts included.** The digest covers include open/in-flight
   triaged alerts, not just closed — each row shows its current status.
2. **Day boundary = UTC by default**, configurable via `report_timezone`;
   timestamps rendered UTC + local.
3. **Dual-access RBAC:** analysts see their own sections; SOC chief/senior
   role sees all + supervisor queue.