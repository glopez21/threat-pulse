"""Scheduled reconcile sweep between Tier-1 escalated/in_augur alerts and Augur cases.

Ops checklist 1.5: forward alert for a case that exists in Augur, an alert can
remain ``escalated`` forever when the accepted reverse callback is lost, or sit
in ``in_augur`` pointing at a case that was deleted. The sweep periodically
cross-checks every forwarded alert against Augur's escalation lookup endpoint
and:

  - moves ``escalated`` -> ``in_augur`` (and backfills case refs) when the
    case exists -- i.e. repairs the missed accepted callback,
  - logs and counts exceptional cases (``escalated``/``in_augur`` without a
    matching Augur case) for operator alerting,
  - counts transient lookup/database errors so the sweep's own health stays
    observable via Prometheus.
"""

import asyncio
import logging
import time

import httpx
from prometheus_client import Counter
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import async_session_factory
from app.models.alert import AlertRecord
from app.services.lifecycle import ESCALATED, IN_AUGUR, validate_transition

logger = logging.getLogger(__name__)


class ReconcileError(Exception):
    """A transient escalate-lookup failure (transport/HTTP/auth), not a drift."""


SWEPT = Counter(
    "escalation_reconcile_sweeps_total",
    "Escalation reconcile sweeps completed",
)
SCANNED = Counter(
    "escalation_reconcile_scanned_total",
    "Escalated/in_augur alerts evaluated by the sweep",
)
HEALED = Counter(
    "escalation_reconcile_healed_total",
    "Missed accepted callbacks repaired (escalated -> in_augur)",
)
ORPHANED = Counter(
    "escalation_reconcile_orphaned_total",
    "Escalated/in_augur alerts with no matching Augur case",
)
ERRORS = Counter(
    "escalation_reconcile_errors_total",
    "Reconcile sweep lookup/database errors",
)

_running = False
_task = None


def _lookup_url(escalation_id: str) -> str:
    """Derive the Augur escalation-lookup URL from the deliver URL."""
    base = settings.augur_escalation_url.rsplit("/escalation", 1)[0]
    return f"{base}/escalations/{escalation_id}"


async def _lookup_case(escalation_id: str) -> dict | None:
    """Resolve the Augur case for an escalation id, or None when absent."""
    headers = {"X-API-Key": settings.augur_integration_key}
    if settings.augur_tenant_id:
        headers["X-Tenant-ID"] = settings.augur_tenant_id
    try:
        async with httpx.AsyncClient(timeout=settings.augur_escalation_lookup_timeout) as client:
            resp = await client.get(_lookup_url(escalation_id), headers=headers)
    except Exception as e:
        raise ReconcileError(f"escalation lookup transport error: {e}") from e
    if resp.status_code == 404:
        return None
    if resp.status_code != 200:
        raise ReconcileError(f"escalation lookup HTTP {resp.status_code}: {resp.text[:120]}")
    return resp.json()


def _classify(status: str, found: dict | None, has_case_refs: bool) -> str:
    """Pure decision helper: which repair action applies to a record."""
    if found is None:
        return "orphan"
    if status == ESCALATED:
        return "heal"
    return "ok"


async def _heal(db: AsyncSession, record_id: int, found: dict) -> bool:
    """Reload and repair an alert whose case exists but callback was missed."""
    record = await db.get(AlertRecord, record_id)
    if record is None or record.status != ESCALATED:
        return False
    try:
        target = validate_transition(record.status, IN_AUGUR)
    except Exception as e:
        raise ReconcileError(f"unexpected transition {record.status} -> {IN_AUGUR}: {e}") from e
    record.status = target
    if not record.augur_case_id:
        record.augur_case_id = str(found.get("case_id") or "")
    if not record.augur_case_url:
        record.augur_case_url = str(found.get("case_url") or "")
    await db.commit()
    return True


_SWEEP_COLUMNS = (
    AlertRecord.id,
    AlertRecord.status,
    AlertRecord.escalation_id,
    AlertRecord.augur_case_id,
    AlertRecord.augur_case_url,
)


async def _sweep_once(db: AsyncSession) -> dict:
    """Evaluate every forwarded escalated/in_augur alert once.

    The candidate set is read as plain column rows rather than ORM instances:
    a commit/rollback expires every loaded instance, and touching an expired
    attribute outside the SQLAlchemy greenlet raises MissingGreenlet. Records
    are re-hydrated individually, immediately before a heal.
    """
    stats = {"scanned": 0, "healed": 0, "orphaned": 0, "errors": 0}
    query = select(*_SWEEP_COLUMNS).where(
        AlertRecord.forwarded_to_augur.is_(True),
        AlertRecord.status.in_((ESCALATED, IN_AUGUR)),
        AlertRecord.escalation_id.is_not(None),
        AlertRecord.escalation_id != "",
    )
    rows = list((await db.execute(query)).all())
    stats["scanned"] = len(rows)
    SCANNED.inc(len(rows))
    for record_id, status, escalation_id, case_id, case_url in rows:
        try:
            found = await _lookup_case(escalation_id)
        except ReconcileError:
            stats["errors"] += 1
            ERRORS.inc()
            continue
        action = _classify(status, found, bool(case_id))
        if action == "orphan":
            stats["orphaned"] += 1
            ORPHANED.inc()
            logger.warning(
                "Reconcile: alert #%s is %s but Augur has no case for %s",
                record_id,
                status,
                escalation_id,
            )
        elif action == "heal":
            if await _heal(db, record_id, found):
                stats["healed"] += 1
                HEALED.inc()
                logger.info(
                    "Reconcile healed alert #%s: accepted callback missed, "
                    "moved to %s (case %s)",
                    record_id,
                    IN_AUGUR,
                    found.get("case_id"),
                )
    SWEPT.inc()
    return stats


async def _loop() -> None:
    """Periodically sweep until told to stop."""
    while True:
        started = time.monotonic()
        try:
            async with async_session_factory() as db:
                stats = await _sweep_once(db)
            logger.info("Reconcile sweep: %s", stats)
        except Exception as e:
            logger.warning("Reconcile sweep failed: %s", e)
        if not _running:
            break
        elapsed = time.monotonic() - started
        await asyncio.sleep(max(5.0, settings.escalation_reconcile_interval_seconds - elapsed))


def start_escalation_reconcile() -> None:
    """Start the background sweep; no-op unless the escalation channel is set."""
    global _running, _task
    if not (settings.augur_escalation_url and settings.augur_integration_key):
        logger.warning(
            "Escalation reconcile disabled: AUGUR_ESCALATION_URL / "
            "AUGUR_INTEGRATION_KEY not configured"
        )
        return
    if _running:
        return
    _running = True
    _task = asyncio.get_event_loop().create_task(_loop())
    logger.info(
        "Escalation reconcile sweep started (interval %ss)",
        settings.escalation_reconcile_interval_seconds,
    )


def stop_escalation_reconcile() -> None:
    """Stop the background sweep, waiting for the current pass to finish."""
    global _running, _task
    _running = False
    if _task is not None:
        _task.cancel()
        _task = None
    logger.info("Escalation reconcile sweep stopped")
