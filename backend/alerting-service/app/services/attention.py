"""Needs-attention filter (UI streamlining item 3).

Flags the Tier-1 alerts that should get an analyst's eyes *right now*, all
computable from the alerting DB in one pass -- no Augur RPC:

- ``untriaged``: new/open records past the triage SLA window.
- ``orphan``:   escalated/in_augur with no Augur case ever backfilled
  (the reconcile sweep would log the drift; the console surfaces it live).
- ``reopened``: closed work that came back and needs re-triage.
- ``failed_channel``: at least one recent failed/rate_limited notification.

Each alert carries a human-readable ``reasons`` list plus the failing
channels so the row explains itself without opening anything.
"""

import logging
from datetime import UTC, datetime, timedelta

from sqlalchemy import exists, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models.alert import AlertRecord, NotificationLog
from app.services.lifecycle import ESCALATED, IN_AUGUR, NEW, OPEN, REOPENED

logger = logging.getLogger(__name__)

CRITERION_UNTRIAGED = "untriaged"
CRITERION_ORPHAN = "orphan"
CRITERION_REOPENED = "reopened"
CRITERION_FAILED_CHANNEL = "failed_channel"

CRITERION_LABELS = {
    CRITERION_UNTRIAGED: "Untriaged",
    CRITERION_ORPHAN: "No Augur case",
    CRITERION_REOPENED: "Reopened",
    CRITERION_FAILED_CHANNEL: "Notify failed",
}


def _naive_utc_now() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def _age_hours(now: datetime, ts: datetime | None) -> float:
    if not ts:
        return 0.0
    return round((now - ts).total_seconds() / 3600, 1)


def reasons_for_record(record: AlertRecord, now: datetime | None = None) -> list[str]:
    """Criterion reasons for a single ORM record (pure, testable)."""
    now = now or _naive_utc_now()
    reasons: list[str] = []
    if record.status in (NEW, OPEN) and record.created_at:
        hours = _age_hours(now, record.created_at)
        if hours >= settings.attention_untriaged_hours:
            reasons.append(f"{CRITERION_UNTRIAGED} {hours}h")
    if record.status in (ESCALATED, IN_AUGUR) and record.escalation_id and not record.augur_case_id:
        reasons.append(CRITERION_ORPHAN)
    if record.status == REOPENED:
        reasons.append(CRITERION_REOPENED)
    return reasons


async def fetch_needs_attention(
    db: AsyncSession,
    limit: int = 100,
    now: datetime | None = None,
) -> list[dict]:
    """Return alerted rows matching any needs-attention criterion.

    Each result carries the full alert fields so the console can render the
    same row as the feed, plus ``reasons`` and ``failed_channels``.
    """
    now = now or _naive_utc_now()
    untriaged_cutoff = now - timedelta(hours=settings.attention_untriaged_hours)
    failed_cutoff = now - timedelta(hours=settings.attention_failed_notification_hours)

    # A failed/rate-limited notification is itself a selection criterion: the
    # alert must appear even when its status/signature is otherwise quiet.
    recent_failed_notification = exists(
        select(NotificationLog.id).where(
            NotificationLog.alert_id == func.concat("alert-", AlertRecord.id),
            NotificationLog.status.in_(("failed", "rate_limited")),
            NotificationLog.sent_at >= failed_cutoff,
        )
    )
    rows = await db.execute(
        select(AlertRecord)
        .where(
            or_(
                # untriaged (new/open past the triage window)
                (AlertRecord.status.in_((NEW, OPEN)) & (AlertRecord.created_at < untriaged_cutoff)),
                # orphan (escalated / in_augur, escalation attempted, no case backfilled)
                (
                    AlertRecord.status.in_((ESCALATED, IN_AUGUR))
                    & AlertRecord.escalation_id.is_not(None)
                    & (AlertRecord.escalation_id != "")
                    & AlertRecord.augur_case_id.is_(None)
                ),
                # reopened
                AlertRecord.status == REOPENED,
                # recent failed / rate-limited notification
                recent_failed_notification,
            )
        )
        .order_by(AlertRecord.created_at.desc())
        .limit(limit)
    )
    records = list(rows.scalars().all())
    if not records:
        return []

    # Failed / rate-limited notifications in the recent window, keyed by the
    # external alert id string ("alert-<pk>") the notification log stores.
    alert_ids = {f"alert-{r.id}" for r in records}
    notif_rows = await db.execute(
        select(NotificationLog)
        .where(
            NotificationLog.alert_id.in_(alert_ids),
            NotificationLog.status.in_(("failed", "rate_limited")),
            NotificationLog.sent_at >= failed_cutoff,
        )
        .order_by(NotificationLog.sent_at.desc())
    )
    failed_by_alert: dict[int, list[str]] = {}
    for n in list(notif_rows.scalars().all()):
        if not n.alert_id:
            continue
        try:
            record_id = int(n.alert_id.removeprefix("alert-"))
        except ValueError:
            continue
        failed_by_alert.setdefault(record_id, []).append(
            f"{n.channel_type}:{n.status}"
            if not n.error_message
            else f"{n.channel_type}:{n.status} - {n.error_message[:60]}"
        )

    results: list[dict] = []
    for r in records:
        reasons = reasons_for_record(r, now)
        failed_channels = failed_by_alert.get(r.id, [])
        if failed_channels:
            reasons.append(f"{CRITERION_FAILED_CHANNEL} ({len(failed_channels)})")
        results.append(
            {
                "alert": r,
                "reasons": reasons,
                "failed_channels": failed_channels,
            }
        )
    return results
