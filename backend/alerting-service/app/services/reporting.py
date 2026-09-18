"""SOC reporting layer (docs/REPORTING.md).

Generates two artifacts from data that already exists in the alert lifecycle:

  - per-alert reports: the full lifecycle of one alert (what happened / what
    was done / steps taken / outcome), optionally enriched with the Augur case
    summary via the escalation-lookup endpoint,
  - the daily digest: all triaged alerts for a UTC day, grouped by analyst,
    with supervisor optics (summary, tier-2 case aggregation, needs-attention
    list) and the draft -> ready_for_review -> reviewed workflow.

A nightly loop generates the previous day's digest when the day flips.

Design notes:
  - The daily aggregation reads plain column rows (never ORM instances held
    across lookups/commits) to avoid the MissingGreenlet foot-gun that bit
    the reconcile sweep.
  - Tier-2 enrichment is best-effort: a missing/unreachable Augur case must
    never break report generation.
"""

import asyncio
import logging
from datetime import UTC, date, datetime, time, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import async_session_factory
from app.models.alert import AlertRecord
from app.models.report import ReportRecord
from app.services.escalation_reconcile import _lookup_case

logger = logging.getLogger(__name__)

# States meaning an analyst took ownership (in-flight and terminal alike).
WORKED_STATUSES = frozenset(
    {
        "triaged",
        "assigned",
        "resolving",
        "resolved",
        "escalated",
        "in_augur",
        "closed_by_augur",
        "reopened",
        "deferred",
    }
)
TERMINAL_STATUSES = frozenset({"resolved", "closed_by_augur"})
DIGEST_ENRICH_CAP = 100  # bound tier-2 lookups per digest


def _day_start(day: date) -> datetime:
    return datetime.combine(day, time.min, tzinfo=UTC)


def _fmt(dt) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%SZ") if dt else "-"


def _techniques(metadata: dict | None) -> list[str]:
    md = metadata or {}
    for key in ("mitre_techniques", "techniques"):
        value = md.get(key)
        if value:
            items = value if isinstance(value, list) else [value]
            return [str(t) for t in items]
    return []


def _notes_snippet(notes: str | None, limit: int = 140) -> str:
    if not notes:
        return "-"
    notes = notes.strip().replace("\n", " ")
    return notes if len(notes) <= limit else notes[: limit - 1] + "…"


def _case_ref(escalation_id: str | None, case_url: str | None, case_id: str | None) -> str:
    token = case_id or escalation_id or "-"
    return f"[{token}]({case_url})" if case_url else token


async def _augur_case_summary(escalation_id: str | None) -> dict | None:
    """Best-effort Augur case summary; never raises for report generation."""
    if not (settings.augur_escalation_url and escalation_id):
        return None
    try:
        return await _lookup_case(escalation_id)
    except Exception:
        return None


def _status_trail(alert: dict) -> list[str]:
    trail = [f"- {_fmt(alert['created_at'])} — created (`{alert['status']}`)"]
    if alert.get("occurrence_count", 1) > 1:
        n = alert["occurrence_count"]
        last = _fmt(alert.get("last_seen_at"))
        trail.append(f"- dedupe folded {n} occurrences (last {last})")
    if alert.get("analyzed_at"):
        trail.append(
            f"- {_fmt(alert['analyzed_at'])} — analyzed by `{alert.get('analyst') or '-'}`"
        )
    if alert.get("assigned_at"):
        trail.append(
            f"- {_fmt(alert['assigned_at'])} — assigned to `{alert.get('assigned_to') or '-'}`"
        )
    if alert.get("augur_forwarded_at"):
        trail.append(
            f"- {_fmt(alert['augur_forwarded_at'])} — escalated to Augur (`{alert['status']}`)"
        )
    if alert.get("resolved_at"):
        trail.append(f"- {_fmt(alert['resolved_at'])} — resolved")
    if alert.get("closed_at"):
        trail.append(f"- {_fmt(alert['closed_at'])} — closed")
    if alert.get("deferred_at"):
        trail.append(
            f"- {_fmt(alert['deferred_at'])} — deferred (`{alert.get('deferred_to') or '-'}`)"
        )
    return trail


# --- per-alert report -------------------------------------------------------


def _per_alert_markdown(alert: dict, case: dict | None) -> str:
    esc_id = alert.get("escalation_id")
    steps: list[str] = []
    if esc_id:
        case_ref = _case_ref(esc_id, alert.get("augur_case_url"), alert.get("augur_case_id"))
        steps = [
            f"- escalation id: `{esc_id}`",
            f"- augur case: {case_ref}",
        ]
    if case:
        steps.extend(
            [
                "- tier-2 case status: " + str(case.get("status") or "-"),
                "- case severity: " + str(case.get("severity") or "-"),
                "- sla tier: " + str(case.get("sla_tier") or "-"),
                "- linked events: " + str(case.get("linked_events") or 0),
            ]
        )

    md = alert.get("alert_metadata") or {}
    rule = md.get("rule_name") or md.get("rule") or "-"
    return "\n".join(
        [
            f"# Alert Report — #{alert['id']} — {alert.get('title') or 'Untitled'}",
            "",
            "## What happened",
            f"- severity: {alert.get('severity')}",
            f"- source: {alert.get('source') or '-'} / src: {alert.get('source_ip') or '-'} / "
            f"user: {alert.get('user') or '-'}",
            f"- techniques: {', '.join(_techniques(md)) or '-'}",
            f"- rule: {rule}",
            f"- occurrences: {alert.get('occurrence_count', 1)} · "
            f"first seen {_fmt(alert.get('first_seen_at'))} · "
            f"last seen {_fmt(alert.get('last_seen_at'))}",
            "",
            "## What was done",
            *(_status_trail(alert) or ["-"]),
            "",
            "## Analyst notes",
            alert.get("analyst_notes") or "-",
            "",
            "## Steps taken (tier-2)",
            *(steps or ["- (not escalated)"]),
            "",
            "## Outcome",
            f"- status: `{alert['status']}` · analyst: `{alert.get('analyst') or '-'}`",
            "",
        ]
    )


def _serialize_alert(record: AlertRecord) -> dict:
    """Snapshot every report field off the ORM instance immediately.

    Accessing lazy attributes after a commit raises MissingGreenlet, so the
    snapshot happens up-front and nothing touches the instance afterwards.
    """
    return {
        "id": record.id,
        "title": record.title,
        "severity": record.severity,
        "source": record.source,
        "source_ip": record.source_ip,
        "user": record.user,
        "alert_metadata": record.alert_metadata,
        "status": record.status,
        "analyst": record.analyst,
        "analyst_notes": record.analyst_notes,
        "occurrence_count": record.occurrence_count,
        "created_at": record.created_at,
        "first_seen_at": record.first_seen_at,
        "last_seen_at": record.last_seen_at,
        "analyzed_at": record.analyzed_at,
        "assigned_to": record.assigned_to,
        "assigned_at": record.assigned_at,
        "resolved_at": record.resolved_at,
        "closed_at": record.closed_at,
        "deferred_at": record.deferred_at,
        "deferred_to": record.deferred_to,
        "escalation_id": record.escalation_id,
        "augur_case_id": record.augur_case_id,
        "augur_case_url": record.augur_case_url,
        "augur_forwarded_at": record.augur_forwarded_at,
    }


async def generate_alert_report(db: AsyncSession, alert_id: int) -> ReportRecord | None:
    """Build (and store/refresh) the per-alert report for an alert."""
    record = await db.get(AlertRecord, alert_id)
    if record is None:
        return None
    alert = _serialize_alert(record)
    case = await _augur_case_summary(alert["escalation_id"])
    markdown = _per_alert_markdown(alert, case)

    existing = await db.execute(
        select(ReportRecord).where(
            ReportRecord.report_type == "per_alert",
            ReportRecord.entity_id == alert_id,
        )
    )
    report = existing.scalar_one_or_none()
    if report is None:
        report = ReportRecord(
            report_type="per_alert",
            entity_id=alert_id,
            status="draft",
            markdown=markdown,
            generated_at=datetime.now(UTC),
        )
        db.add(report)
    else:
        report.markdown = markdown
        report.generated_at = datetime.now(UTC)
    await db.commit()
    await db.refresh(report)
    return report


# --- daily digest -----------------------------------------------------------

_DAY_COLUMNS = (
    AlertRecord.id,
    AlertRecord.title,
    AlertRecord.severity,
    AlertRecord.source,
    AlertRecord.source_ip,
    AlertRecord.user,
    AlertRecord.status,
    AlertRecord.analyst,
    AlertRecord.analyst_notes,
    AlertRecord.occurrence_count,
    AlertRecord.first_seen_at,
    AlertRecord.last_seen_at,
    AlertRecord.deferred_to,
    AlertRecord.escalation_id,
    AlertRecord.augur_case_id,
    AlertRecord.augur_case_url,
    AlertRecord.alert_metadata,
)


async def _load_day_rows(db: AsyncSession, day: date) -> list:
    """Triaged alerts whose analyzed_at falls inside the UTC day boundary."""
    start = _day_start(day)
    end = start + timedelta(days=1)
    result = await db.execute(
        select(*_DAY_COLUMNS)
        .where(
            AlertRecord.analyzed_at.is_not(None),
            AlertRecord.analyzed_at >= start,
            AlertRecord.analyzed_at < end,
        )
        .order_by(AlertRecord.analyzed_at)
    )
    return list(result.all())


def _render_digest(alerts: list[dict], day: date, tier2: dict) -> str:
    total = len(alerts)
    by_severity: dict[str, int] = {}
    by_source: dict[str, int] = {}
    by_status: dict[str, int] = {}
    by_analyst: dict[str, list] = {}
    techniques: dict[str, int] = {}
    by_ip: dict[str, int] = {}
    repeat_offenders: list[dict] = []
    deferred: list[dict] = []
    escalated_pending: list[dict] = []

    for a in alerts:
        by_status[a["status"]] = by_status.get(a["status"], 0) + 1
        by_severity[a["severity"] or "?"] = by_severity.get(a["severity"] or "?", 0) + 1
        by_source[a["source"] or "?"] = by_source.get(a["source"] or "?", 0) + 1
        if a["source_ip"]:
            by_ip[a["source_ip"]] = by_ip.get(a["source_ip"], 0) + 1
        for tech in _techniques(a["metadata"]):
            techniques[tech] = techniques.get(tech, 0) + 1
        if a["occurrence_count"] >= 5:
            repeat_offenders.append(a)
        if a["status"] == "deferred":
            deferred.append(a)
        if a["status"] == "escalated" and a["escalation_id"]:
            escalated_pending.append(a)
        by_analyst.setdefault(a["analyst"] or "unassigned", []).append(a)

    in_flight = sum(
        1
        for a in alerts
        if a["status"] in WORKED_STATUSES
        and a["status"] not in TERMINAL_STATUSES
        and a["status"] != "deferred"
    )
    terminal = sum(1 for a in alerts if a["status"] in TERMINAL_STATUSES)

    deferred_other = total - in_flight - terminal
    triaged_line = (
        f"- triaged: {total} · in-flight: {in_flight} · "
        f"terminal: {terminal} · deferred/other: {deferred_other}"
    )

    lines = [
        f"# SOC Daily Report — {day.isoformat()}",
        "",
        f"> Generated {_fmt(datetime.now(UTC))} · day boundary UTC · {total} triaged alert(s)",
        "",
        "## Summary",
        triaged_line,
        "- by severity: " + ", ".join(f"{k}={v}" for k, v in sorted(by_severity.items())),
        "- by source: " + ", ".join(f"{k}={v}" for k, v in sorted(by_source.items())),
        "- top techniques: "
        + (
            ", ".join(f"{k} ({v})" for k, v in sorted(techniques.items(), key=lambda x: -x[1])[:5])
            or "-"
        ),
        "- top source IPs: "
        + (
            ", ".join(f"{k} ({v})" for k, v in sorted(by_ip.items(), key=lambda x: -x[1])[:5])
            or "-"
        ),
        "- repeat offenders (occurrence>=5): " + str(len(repeat_offenders)),
        "",
    ]

    lines.append("## By analyst")
    for analyst in sorted(by_analyst, key=lambda k: -len(by_analyst[k])):
        lines.append(f"### {analyst} — {len(by_analyst[analyst])}")
        for a in by_analyst[analyst]:
            ref = _case_ref(a["escalation_id"], a["augur_case_url"], a["augur_case_id"])
            lines.append(
                f"- [#{a['id']}] {a['title']} — `{a['status']}` — {a['severity']} — "
                f"{ref} — {_notes_snippet(a['notes'])}"
            )
    lines.append("")

    lines.append("## Tier-2 (Augur)")
    case_statuses = tier2.get("case_statuses") or {}
    sla_tiers = tier2.get("sla_tiers") or {}
    lines.append("- cases seen: " + str(tier2.get("cases", 0)))
    if case_statuses:
        lines.append(
            "- case status spread: "
            + ", ".join(f"{k}={v}" for k, v in sorted(case_statuses.items()))
        )
    if sla_tiers:
        lines.append(
            "- sla tier spread: " + ", ".join(f"{k}={v}" for k, v in sorted(sla_tiers.items()))
        )
    if tier2.get("missing"):
        lines.append("- escalated alerts with no Augur case: " + str(tier2["missing"]))
    lines.append("")

    lines.append("## Needs attention")
    if deferred:
        for a in deferred:
            lines.append(f"- deferred: #{a['id']} `{a['title']}` → `{a['deferred_to'] or '-'}`")
    for a in escalated_pending:
        mark = "no acknowledge yet (possible orphan — reconcile sweep)"
        lines.append(f"- escalated, {mark}: #{a['id']} `{a['title']}`")
    if not deferred and not escalated_pending:
        lines.append("- none")
    lines.append("")

    return "\n".join(lines)


async def _enrich_tier2(alerts: list[dict]) -> dict:
    """Aggregate Augur case data for escalated/in_augur alerts (best-effort)."""
    result = {"cases": 0, "case_statuses": {}, "sla_tiers": {}, "missing": 0}
    for a in alerts:
        if not a["escalation_id"] or a["status"] not in {
            "escalated",
            "in_augur",
            "closed_by_augur",
        }:
            continue
        if result["cases"] >= DIGEST_ENRICH_CAP:
            break
        case = await _augur_case_summary(a["escalation_id"])
        if case is None:
            result["missing"] += 1
            continue
        result["cases"] += 1
        status = str(case.get("status") or "?")
        tier = str(case.get("sla_tier") or "?")
        result["case_statuses"][status] = result["case_statuses"].get(status, 0) + 1
        result["sla_tiers"][tier] = result["sla_tiers"].get(tier, 0) + 1
    return result


async def build_daily_digest(db: AsyncSession, day: date) -> tuple[str, int]:
    """Assemble the daily digest markdown for a UTC day; returns (md, count)."""
    rows = await _load_day_rows(db, day)
    if not rows:
        return "", 0
    alerts = [
        {
            "id": r[0],
            "title": r[1],
            "severity": r[2],
            "source": r[3],
            "source_ip": r[4],
            "user": r[5],
            "status": r[6],
            "analyst": r[7],
            "notes": r[8],
            "occurrence_count": r[9],
            "first_seen_at": r[10],
            "last_seen_at": r[11],
            "deferred_to": r[12],
            "escalation_id": r[13],
            "augur_case_id": r[14],
            "augur_case_url": r[15],
            "metadata": r[16],
        }
        for r in rows
    ]
    tier2 = await _enrich_tier2(alerts)
    return _render_digest(alerts, day, tier2), len(alerts)


async def generate_or_get_daily(
    db: AsyncSession, day: date, regenerate: bool = False
) -> ReportRecord:
    """Return the stored digest for a day, generating a fresh draft if absent."""
    existing = await db.execute(
        select(ReportRecord).where(
            ReportRecord.report_type == "daily",
            ReportRecord.report_date == day,
        )
    )
    report = existing.scalar_one_or_none()
    if report is not None and not regenerate:
        return report
    markdown, count = await build_daily_digest(db, day)
    if count == 0:
        return None
    if report is None:
        report = ReportRecord(
            report_type="daily",
            report_date=day,
            status="draft",
            markdown=markdown,
            generated_at=datetime.now(UTC),
        )
        db.add(report)
    else:
        report.markdown = markdown
        report.generated_at = datetime.now(UTC)
    await db.commit()
    await db.refresh(report)
    return report


# --- review workflow --------------------------------------------------------


def _transition(report: ReportRecord, target: str) -> None:
    now = datetime.now(UTC)
    report.status = target
    if target == "ready_for_review":
        report.marked_ready_at = now
    elif target == "reviewed":
        report.reviewed_at = now


# --- nightly batch ----------------------------------------------------------

_report_batch_running = False
_report_batch_task = None


async def _maybe_generate_previous_day(now: datetime) -> bool:
    prev = now.date() - timedelta(days=1)
    async with async_session_factory() as db:
        existing = await db.execute(
            select(ReportRecord.id).where(
                ReportRecord.report_type == "daily",
                ReportRecord.report_date == prev,
            )
        )
        if existing.first():
            return False
        markdown, count = await build_daily_digest(db, prev)
        if count == 0:
            return False
        db.add(
            ReportRecord(
                report_type="daily",
                report_date=prev,
                status="draft",
                markdown=markdown,
                generated_at=datetime.now(UTC),
            )
        )
        await db.commit()
        logger.info("Report batch: generated daily digest for %s (%d alerts)", prev, count)
        return True


async def _report_batch_loop() -> None:
    while True:
        try:
            await _maybe_generate_previous_day(datetime.now(UTC))
        except Exception:
            logger.exception("Report batch pass failed")
        await asyncio.sleep(max(60.0, settings.report_batch_interval_seconds))


def start_reporting_batch() -> None:
    """Start the nightly digest generation loop (idempotent)."""
    global _report_batch_running, _report_batch_task
    if _report_batch_running:
        return
    _report_batch_running = True
    _report_batch_task = asyncio.get_event_loop().create_task(_report_batch_loop())
    logger.info(
        "Reporting batch loop started (interval %ss)", settings.report_batch_interval_seconds
    )


def stop_reporting_batch() -> None:
    """Stop the nightly digest generation loop."""
    global _report_batch_running, _report_batch_task
    _report_batch_running = False
    if _report_batch_task is not None:
        _report_batch_task.cancel()
        _report_batch_task = None
    logger.info("Reporting batch loop stopped")
