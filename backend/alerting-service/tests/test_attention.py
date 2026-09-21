"""Tests for the needs-attention filter criteria (UI streamlining item 3)."""

from datetime import UTC, datetime, timedelta

import pytest
from app.config import settings
from app.models.alert import AlertRecord
from app.services import attention


def _record(**kw) -> AlertRecord:
    base = dict(
        id=1,
        title="flagged",
        message="msg",
        severity="high",
        source="wazuh",
        status="new",
        created_at=datetime(2026, 9, 19, 12, 0, tzinfo=UTC),
        alert_metadata={},
    )
    base.update(kw)
    return AlertRecord(**base)


NOW = datetime(2026, 9, 21, 12, 0, tzinfo=UTC)


def test_fresh_open_alert_is_not_flagged():
    fresh = _record(status="open", created_at=NOW - timedelta(minutes=10), analyzed_at=None)
    assert attention.reasons_for_record(fresh, now=NOW) == []


def test_untriaged_past_sla_window():
    stale = _record(
        status="new", created_at=NOW - timedelta(hours=settings.attention_untriaged_hours + 1)
    )
    reasons = attention.reasons_for_record(stale, now=NOW)
    assert any(r.startswith("untriaged") for r in reasons)


def test_orphan_escalated_without_case():
    orphan = _record(
        status="escalated",
        escalation_id="tp-alert-99",
        augur_case_id=None,
        created_at=NOW - timedelta(minutes=5),
    )
    assert attention.reasons_for_record(orphan, now=NOW) == ["orphan"]


def test_in_augur_with_case_is_not_orphan():
    ok = _record(
        status="in_augur",
        escalation_id="tp-alert-100",
        augur_case_id="case-x",
        created_at=NOW,
    )
    assert attention.reasons_for_record(ok, now=NOW) == []


def test_reopened_alerts_reason():
    reopened = _record(status="reopened", created_at=NOW)
    assert attention.reasons_for_record(reopened, now=NOW) == ["reopened"]


def test_resolved_is_never_flagged():
    resolved = _record(status="resolved", created_at=NOW - timedelta(days=3), resolved_at=NOW)
    assert attention.reasons_for_record(resolved, now=NOW) == []


@pytest.mark.parametrize(
    "status,created_delta",
    [
        ("open", timedelta(hours=settings.attention_untriaged_hours + 2)),
        ("new", timedelta(hours=settings.attention_untriaged_hours + 2)),
    ],
)
def test_untriaged_any_open_status(status, created_delta):
    stale = _record(status=status, created_at=NOW - created_delta)
    assert any(r.startswith("untriaged") for r in attention.reasons_for_record(stale, now=NOW))
