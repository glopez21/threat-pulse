"""
Ops metrics for the alerting console.

A small rollup backing the UI "ops metrics strip": what the Tier-1 queue
actually did in the trailing window (triaged/assigned/escalated/closed/deferred/
reopened, false positives) plus the average time to first triage and to
resolution for alerts acted on in that window.

All lifecycle badges are computed from the record's own first-action stamps
(``triaged_at``/``assigned_at``/...), so the digest reflects when an alert
crossed each threshold -- not merely its current status.
"""

import logging
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alert import AlertRecord
from app.services.lifecycle import (
    CLOSED_BY_AUGUR,
    ESCALATED,
    IN_AUGUR,
    RESOLVED,
)

logger = logging.getLogger(__name__)

# A transition into any of these counts as the "first triage" acknowledgment.
_FIRST_TRIAGE_TARGETS = frozenset(
    {"triaged", "assigned", "resolving", "resolved", "escalated", "deferred"}
)


def counts_as_triage(target: str) -> bool:
    """Whether a lifecycle transition stamps the first-triage timestamp."""
    return target in _FIRST_TRIAGE_TARGETS


async def fetch_ops_metrics(db: AsyncSession, hours: int = 24) -> dict:
    """Aggregate the Tier-1 ops digest over the trailing ``hours`` window.

    ``created_at`` is a naive UTC column while the lifecycle stamps are
    timezone-aware, so the window baseline is computed in both flavours and
    each query uses whichever matches its column.
    """
    since_naive = datetime.utcnow() - timedelta(hours=hours)  # created_at
    since_aware = datetime.now(UTC) - timedelta(hours=hours)  # lifecycle stamps

    async def count(*where) -> int:
        result = await db.execute(select(func.count(AlertRecord.id)).where(*where))
        return result.scalar() or 0

    total = await count(AlertRecord.created_at >= since_naive)

    severity_rows = await db.execute(
        select(AlertRecord.severity, func.count(AlertRecord.id).label("count"))
        .where(AlertRecord.created_at >= since_naive)
        .group_by(AlertRecord.severity)
    )
    by_severity = {row.severity: row.count for row in severity_rows}

    digest = {
        # first transitions out of new/open within the window
        "triaged": await count(AlertRecord.triaged_at >= since_aware),
        "assigned": await count(AlertRecord.assigned_at >= since_aware),
        # escalated: forwarded to Augur, or escalated-intent stamped this window
        "escalated": await count(
            AlertRecord.status.in_((ESCALATED, IN_AUGUR)),
            func.coalesce(AlertRecord.augur_forwarded_at, AlertRecord.analyzed_at) >= since_aware,
        ),
        # closed: resolved or closed_by_augur closed within the window
        "closed": await count(
            AlertRecord.status.in_((RESOLVED, CLOSED_BY_AUGUR)),
            func.coalesce(AlertRecord.closed_at, AlertRecord.resolved_at) >= since_aware,
        ),
        "deferred": await count(AlertRecord.deferred_at >= since_aware),
        "reopened": await count(AlertRecord.reopened_at >= since_aware),
        # false-positive verdicts touched within the window
        "false_positives": await count(
            AlertRecord.false_positive.is_(True),
            AlertRecord.analyzed_at >= since_aware,
        ),
    }

    async def avg_minutes(stamp_col):
        result = await db.execute(
            select(
                func.avg(
                    func.extract("epoch", func.timezone("UTC", stamp_col) - AlertRecord.created_at)
                    / 60.0
                )
            ).where(stamp_col.is_not(None), stamp_col >= since_aware)
        )
        value = result.scalar()
        return round(value) if value is not None else None

    return {
        "period_hours": hours,
        "total_alerts": total,
        "by_severity": by_severity,
        "digest": digest,
        "time_to_triage_avg_minutes": await avg_minutes(AlertRecord.triaged_at),
        "time_to_resolution_avg_minutes": await avg_minutes(AlertRecord.resolved_at),
    }
