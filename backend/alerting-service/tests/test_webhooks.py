"""
Unit tests for the inbound Augur webhook receiver.
"""

from datetime import UTC, datetime

import pytest
from app.api.v1.webhooks import _apply_lifecycle_callback, classify_augur_payload
from app.models.alert import AlertRecord
from fastapi import HTTPException


def _record(**kw) -> AlertRecord:
    base = dict(
        id=159200,
        title="SSH brute force",
        message="30 failed logons",
        severity="high",
        source="wazuh",
        source_ip="10.9.8.7",
        user="root",
        alert_metadata={},
        status="in_augur",
        occurrence_count=1,
        augur_case_id="case-1",
        augur_case_url="http://augur/cases/case-1",
        created_at=datetime(2026, 9, 17, tzinfo=UTC),
        first_seen_at=datetime(2026, 9, 17, tzinfo=UTC),
    )
    base.update(kw)
    return AlertRecord(**base)


class _FakeResult:
    def __init__(self, record):
        self._record = record

    def scalar_one_or_none(self):
        return self._record


class _FakeSession:
    def __init__(self, record=None):
        self._record = record
        self.committed = 0

    async def execute(self, query):
        return _FakeResult(self._record)

    async def commit(self):
        self.committed += 1

    async def refresh(self, obj):
        pass


class TestClassifyAugurPayload:
    def test_lifecycle_callback(self):
        assert (
            classify_augur_payload({"alert_id": 159110, "event": "accepted", "case_id": "x"})
            == "lifecycle"
        )

    def test_event_echo(self):
        assert (
            classify_augur_payload(
                {
                    "id": "85bd3b6e-6ad5-4bf8-af8f-fe18b013a2ac",
                    "event_type": "threatpulse_alert",
                    "severity": "medium",
                    "source": "threatpulse",
                }
            )
            == "echo"
        )

    def test_unknown(self):
        assert classify_augur_payload({"foo": "bar"}) == "unknown"

    def test_missing_alert_id_is_not_lifecycle(self):
        payload = {"event": "accepted", "case_id": "x"}
        assert classify_augur_payload(payload) == "unknown"

    def test_escalation_event_echo(self):
        assert (
            classify_augur_payload({"event_type": "threatpulse_escalation", "severity": "high"})
            == "echo"
        )

    def test_case_callback_is_lifecycle_even_with_event_type(self):
        payload = {
            "alert_id": 159110,
            "event": "accepted",
            "case_id": "x",
            "event_type": "threatpulse_case_callback",
            "severity": "high",
        }
        assert classify_augur_payload(payload) == "lifecycle"


class TestApplyNoteCallback:
    async def test_note_appends_and_keeps_status(self):
        record = _record()
        session = _FakeSession(record)

        result = await _apply_lifecycle_callback(
            {
                "alert_id": 159200,
                "event": "note",
                "case_id": "case-1",
                "note": "analyst: looks like ransomware, escalating internally",
            },
            session,
        )

        assert result["ok"] is True
        assert result["status"] == "in_augur"
        assert "analyst: looks like ransomware" in record.analyst_notes
        assert record.analyst_notes.startswith("[augur] ")
        assert session.committed == 1

    async def test_note_without_content_is_422(self):
        session = _FakeSession(_record())
        with pytest.raises(HTTPException) as exc:
            await _apply_lifecycle_callback(
                {"alert_id": 159200, "event": "note", "note": ""},
                session,
            )
        assert exc.value.status_code == 422

    async def test_note_on_missing_alert_is_404(self):
        session = _FakeSession(None)
        with pytest.raises(HTTPException) as exc:
            await _apply_lifecycle_callback(
                {"alert_id": 123456, "event": "note", "note": "x"},
                session,
            )
        assert exc.value.status_code == 404

    async def test_lifecycle_still_transitions_and_appends_note(self):
        record = _record(status="escalated")
        session = _FakeSession(record)

        result = await _apply_lifecycle_callback(
            {
                "alert_id": 159200,
                "event": "in_progress",
                "case_id": "case-1",
                "note": "reproducing on test box",
            },
            session,
        )

        assert result["status"] == "in_augur"
        assert "reproducing on test box" in record.analyst_notes
