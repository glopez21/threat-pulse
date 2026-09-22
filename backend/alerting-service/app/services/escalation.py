"""
Escalation service: forward a TP alert to the Augur tier-2 hub as a
structured EscalationPackage case hand-off.

Shared by the analyst escalate endpoint (POST /api/v1/alerts/{id}/escalate)
and the subscriber's automatic escalation path for high/critical detections,
so both produce identical Augur cases and lifecycle state.

The package is delivered to Augur's dedicated escalation endpoint
(POST /api/v1/integrations/threatpulse/escalation, ``X-API-Key`` auth) --
NOT through the routine 'augur' webhook channel, which already delivers
every alert as a flat event (Phase 1). Escalations therefore no longer
duplicate the routine push.
"""

import asyncio
import logging
from datetime import UTC, datetime, timedelta

import httpx
from sqlalchemy import desc, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models.alert import AlertRecord
from app.schemas.escalation import EscalationPackage
from app.services.lifecycle import ESCALATED, validate_transition

logger = logging.getLogger(__name__)

_RELATED_WINDOW_HOURS = 24
_RELATED_LIMIT = 10
_UEBA_LIMIT = 10
_UEBA_FETCH_LIMIT = 50
_UEBA_TIMEOUT = 3.0


def _iso(value) -> str | None:
    if value is None:
        return None
    return value.isoformat() if hasattr(value, "isoformat") else str(value)


def _lifecycle_timeline(record: AlertRecord, analyst: str, now: datetime) -> list[dict]:
    """Reconstruct the Tier-1 case timeline from the record's lifecycle stamps."""
    entries: list[dict] = []

    def add(ts, action: str, detail: str) -> None:
        if ts is not None:
            entries.append({"timestamp": _iso(ts), "action": action, "detail": detail})

    add(
        record.first_seen_at or record.created_at,
        "first_seen",
        f"First seen (source {record.source or 'unknown'})",
    )
    add(record.created_at, "created", "Alert record created in Tier-1")
    add(record.analyzed_at, "analyzed", f"Analyzed by {record.analyst or 'analyst'}")
    add(record.assigned_at, "assigned", f"Assigned to {record.assigned_to or 'assignee'}")
    add(record.deferred_at, "deferred", f"Deferred to {record.deferred_to or 'upper tier'}")
    add(record.reopened_at, "reopened", "Reopened by analyst")
    entries.append(
        {
            "timestamp": _iso(now),
            "action": "escalated",
            "detail": f"Escalated to Augur by {analyst or 'analyst'}",
        }
    )
    return entries


def build_escalation_package(
    record: AlertRecord,
    notes: str = "",
    analyst: str = "",
    related_alerts: list[dict] | None = None,
    ueba_context: list[dict] | None = None,
    now: datetime | None = None,
) -> EscalationPackage:
    """Assemble the escalation case package for a persisted alert record."""
    now = now or datetime.now(UTC)
    metadata = dict(record.alert_metadata or {})
    mitre = metadata.get("mitre_techniques") or []
    if not isinstance(mitre, list):
        mitre = []
    return EscalationPackage(
        escalation_id=f"tp-alert-{record.id}",
        alert_id=record.id,
        title=record.title,
        message=record.message,
        severity=record.severity,
        source=record.source or "unknown",
        source_ip=record.source_ip,
        user=record.user,
        analyst=analyst or None,
        notes=notes or None,
        occurrences=record.occurrence_count or 1,
        first_seen_at=_iso(record.first_seen_at),
        last_seen_at=_iso(record.last_seen_at),
        created_at=_iso(record.created_at),
        mitre_techniques=[str(m) for m in mitre],
        kill_chain_stage=metadata.get("kill_chain_stage"),
        lifecycle={
            "status": record.status,
            "assigned_to": record.assigned_to,
            "deferred_to": record.deferred_to,
            "occurrence_count": record.occurrence_count or 1,
            "dedupe_key": record.dedupe_key,
        },
        timeline=_lifecycle_timeline(record, analyst, now),
        metadata=metadata,
        related_alerts=related_alerts or [],
        ueba_context=ueba_context or [],
    )


def _related_cutoff() -> datetime:
    # AlertRecord.created_at is a naive DateTime column storing UTC values
    # (model default: datetime.utcnow()); an aware datetime would make the
    # asyncpg bind fail with "can't subtract offset-naive and offset-aware".
    return datetime.now(UTC).replace(tzinfo=None) - timedelta(hours=_RELATED_WINDOW_HOURS)


async def _fetch_related_alerts(db: AsyncSession, record: AlertRecord) -> list[dict]:
    """Other Tier-1 alerts hitting the same IP/user in the last day."""
    conditions = []
    if record.source_ip:
        conditions.append(AlertRecord.source_ip == record.source_ip)
    if record.user:
        conditions.append(AlertRecord.user == record.user)
    if not conditions:
        return []
    cutoff = _related_cutoff()
    query = (
        select(AlertRecord)
        .where(
            or_(*conditions),
            AlertRecord.id != record.id,
            AlertRecord.created_at >= cutoff,
        )
        .order_by(desc(AlertRecord.created_at))
        .limit(_RELATED_LIMIT)
    )
    result = await db.execute(query)
    return [
        {
            "alert_id": r.id,
            "title": r.title,
            "severity": r.severity,
            "source": r.source,
            "status": r.status,
            "occurrences": r.occurrence_count or 1,
            "created_at": _iso(r.created_at),
        }
        for r in result.scalars().all()
    ]


async def fetch_related_counts(db: AsyncSession, targets: list[AlertRecord]) -> dict[int, int]:
    """Count, per target alert, the other Tier-1 alerts sharing its IP/user in the last day.

    Shares the relation rules of ``_fetch_related_alerts`` (same source_ip OR
    same user, ``_RELATED_WINDOW_HOURS`` window, self excluded) but returns an
    exact count per target instead of a capped list -- for the alert-list UI.
    """
    if not targets:
        return {}
    ips = {t.source_ip for t in targets if t.source_ip}
    users = {t.user for t in targets if t.user}
    if not ips and not users:
        return {t.id: 0 for t in targets}
    conditions = []
    if ips:
        conditions.append(AlertRecord.source_ip.in_(ips))
    if users:
        conditions.append(AlertRecord.user.in_(users))
    cutoff = _related_cutoff()
    target_ids = {t.id for t in targets}
    result = await db.execute(
        select(AlertRecord)
        .where(or_(*conditions), AlertRecord.created_at >= cutoff)
        .order_by(desc(AlertRecord.created_at))
    )
    rows = [r for r in result.scalars().all() if r.id not in target_ids]
    counts: dict[int, int] = {}
    for t in targets:
        counts[t.id] = sum(
            1
            for r in rows
            if (t.source_ip and r.source_ip == t.source_ip) or (t.user and r.user == t.user)
        )
    return counts


async def _fetch_ueba_context(record: AlertRecord) -> list[dict]:
    """Best-effort UEBA alerts for the same user, for Tier-2 context."""
    if not settings.escalation_context_enabled or not record.user:
        return []
    try:
        async with httpx.AsyncClient(timeout=_UEBA_TIMEOUT) as client:
            resp = await client.get(
                f"{settings.ueba_service_url}/api/v1/alerts", params={"limit": _UEBA_FETCH_LIMIT}
            )
            resp.raise_for_status()
            alerts = resp.json().get("alerts", [])
    except Exception as e:  # noqa: BLE001 - context fetch is best-effort
        logger.debug("UEBA context fetch skipped for alert #%s: %s", record.id, e)
        return []
    user = str(record.user)
    matches = [a for a in alerts if str(a.get("user_id") or "") == user]
    return [
        {
            "id": a.get("id"),
            "title": a.get("title"),
            "user_id": a.get("user_id"),
            "score": a.get("score"),
            "axis": a.get("axis"),
            "rule_name": a.get("rule_name"),
            "detail": a.get("detail"),
            "timestamp": a.get("timestamp"),
        }
        for a in matches[:_UEBA_LIMIT]
    ]


def _case_refs(resp) -> tuple[str, str]:
    """Pull case_id/case_url from an accepted Augur escalation response."""
    try:
        payload = resp.json()
    except ValueError:
        payload = {}
    if not isinstance(payload, dict):
        return "", ""
    return str(payload.get("case_id") or ""), str(payload.get("case_url") or "")


async def _send_escalation_package(
    package: EscalationPackage,
) -> tuple[bool, str, str, str]:
    """POST the package to Augur's dedicated escalation endpoint.

    Returns ``(ok, message, case_id, case_url)``; the case refs are parsed
    from an accepted response (create or duplicate), empty on failure.
    """
    headers = {"X-API-Key": settings.augur_integration_key, "Content-Type": "application/json"}
    if settings.augur_tenant_id:
        headers["X-Tenant-ID"] = settings.augur_tenant_id
    body = package.model_dump_json()
    attempts = max(1, settings.augur_escalation_retries + 1)
    last_error = ""
    case_id = case_url = ""
    for attempt in range(1, attempts + 1):
        try:
            async with httpx.AsyncClient(timeout=settings.augur_escalation_timeout) as client:
                resp = await client.post(
                    settings.augur_escalation_url, content=body, headers=headers
                )
            if 200 <= resp.status_code < 300:
                case_id, case_url = _case_refs(resp)
                return True, "", case_id, case_url
            if 400 <= resp.status_code < 500:
                # Rejected by Augur (bad payload/auth) -- retrying cannot help.
                return (
                    False,
                    (f"Augur rejected escalation (HTTP {resp.status_code}): {resp.text[:200]}"),
                    "",
                    "",
                )
            last_error = f"HTTP {resp.status_code}"
        except Exception as e:  # noqa: BLE001 - transport errors are retried
            last_error = str(e)
        if attempt < attempts:
            await asyncio.sleep(min(2.0 * attempt, 5.0))
    return False, f"Failed to deliver escalation package to Augur ({last_error})", "", ""


async def forward_escalation(
    db: AsyncSession,
    record: AlertRecord,
    notes: str = "",
    analyst: str = "",
) -> tuple[bool, str, str]:
    """
    Forward a persisted alert to Augur as a structured escalation case and
    move it to ``escalated`` so Augur's accepted/resolved callbacks can drive it.

    Args:
        db: Async session owning ``record``.
        record: The alert record to escalate (must be loaded in ``db``).
        notes: Optional analyst/automation note attached to the escalation.
        analyst: Optional attribution for the escalation.

    Returns:
        ``(ok, error_code, message)`` where ``error_code`` is one of
        ``""`` (success), ``"transition"``, ``"not_configured"``,
        ``"forward_failed"``.
    """
    try:
        validate_transition(record.status, ESCALATED)
    except Exception as e:  # noqa: BLE001 - TransitionError maps to 409
        return False, "transition", str(e)

    if not settings.augur_escalation_url or not settings.augur_integration_key:
        return (
            False,
            "not_configured",
            (
                "Augur escalation endpoint not configured "
                "(AUGUR_ESCALATION_URL / AUGUR_INTEGRATION_KEY)"
            ),
        )

    related = await _fetch_related_alerts(db, record)
    ueba = await _fetch_ueba_context(record)
    package = build_escalation_package(
        record, notes=notes, analyst=analyst, related_alerts=related, ueba_context=ueba
    )

    ok, message, case_id, case_url = await _send_escalation_package(package)
    if not ok:
        return False, "forward_failed", message

    now = datetime.now(UTC)
    record.status = ESCALATED
    record.forwarded_to_augur = True
    record.augur_forwarded_at = now
    if record.triaged_at is None:
        # Escalating is also a first acknowledgment for the "time to triage" metric.
        record.triaged_at = now
    record.escalation_id = package.escalation_id
    record.augur_case_id = case_id or None
    record.augur_case_url = case_url or None
    if analyst:
        record.analyst = analyst
    if notes:
        record.analyst_notes = notes

    await db.commit()
    await db.refresh(record)
    logger.info("Escalated alert #%s to Augur (escalation_id=%s)", record.id, package.escalation_id)
    return True, "", ""
