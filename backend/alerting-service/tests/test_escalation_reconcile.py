"""Tests for the Tier-1 escalation reconcile sweep (ops checklist 1.5).

Covers the pure decision logic, the Augur lookup-URL derivation, and the
sweep's repair/orphan/error paths via a fake session and monkeypatched client.
"""

from datetime import UTC, datetime

from app.config import settings
from app.models.alert import AlertRecord
from app.services import escalation_reconcile as rec
from app.services.lifecycle import ESCALATED, IN_AUGUR, NEW

CASE = {
    "case_id": "case-abc",
    "case_url": "http://augur/cases/case-abc",
    "severity": "high",
    "status": "open",
}


def _record(**kw) -> AlertRecord:
    base = dict(
        id=4242,
        title="SSH brute force",
        message="30 failed logons",
        severity="high",
        source="wazuh",
        source_ip="10.9.8.7",
        user="root",
        alert_metadata={},
        status=ESCALATED,
        occurrence_count=3,
        escalation_id="tp-escal-1",
        forwarded_to_augur=True,
        created_at=datetime(2026, 9, 17, tzinfo=UTC),
        first_seen_at=datetime(2026, 9, 17, tzinfo=UTC),
    )
    base.update(kw)
    return AlertRecord(**base)


class _FakeSession:
    def __init__(self, records):
        self.records = list(records)
        self.committed = 0
        self.rolled_back = 0

    async def execute(self, query):
        return _FakeResult(
            [
                (
                    r.id,
                    r.status,
                    r.escalation_id,
                    r.augur_case_id,
                    r.augur_case_url,
                )
                for r in self.records
            ]
        )

    async def get(self, model, ident):
        for r in self.records:
            if r.id == ident:
                return r
        return None

    async def commit(self):
        self.committed += 1

    async def rollback(self):
        self.rolled_back += 1


class _FakeResult:
    def __init__(self, records):
        self._records = records

    def scalars(self):
        return self

    def all(self):
        return self._records


async def _async(value):
    return value


class TestLookupUrl:
    def test_derives_lookup_url_from_escalation_url(self, monkeypatch):
        monkeypatch.setattr(
            settings,
            "augur_escalation_url",
            "http://augur/api/v1/integrations/threatpulse/escalation",
        )
        assert (
            rec._lookup_url("tp-escal-1") == "http://augur/api/v1/integrations/threatpulse/"
            "escalations/tp-escal-1"
        )


class TestClassify:
    def test_escalated_with_case_is_heal(self):
        assert rec._classify(ESCALATED, CASE, False) == "heal"

    def test_escalated_without_case_is_orphan(self):
        assert rec._classify(ESCALATED, None, False) == "orphan"

    def test_in_augur_with_case_is_ok(self):
        assert rec._classify(IN_AUGUR, CASE, True) == "ok"

    def test_in_augur_without_case_is_orphan(self):
        assert rec._classify(IN_AUGUR, None, True) == "orphan"


class TestSweepOnce:
    async def test_heals_missed_accepted_callback(self, monkeypatch):
        record = _record(status=ESCALATED)
        session = _FakeSession([record])
        monkeypatch.setattr(rec, "_lookup_case", lambda _id: _async(CASE))

        stats = await rec._sweep_once(session)

        assert stats == {"scanned": 1, "healed": 1, "orphaned": 0, "errors": 0}
        assert record.status == IN_AUGUR
        assert record.augur_case_id == "case-abc"
        assert record.augur_case_url == CASE["case_url"]
        assert session.committed == 1
        assert session.rolled_back == 0

    async def test_orphan_does_not_mutate(self, monkeypatch):
        record = _record(status=ESCALATED)
        session = _FakeSession([record])
        monkeypatch.setattr(rec, "_lookup_case", lambda _id: _async(None))

        stats = await rec._sweep_once(session)

        assert stats["orphaned"] == 1
        assert record.status == ESCALATED
        assert session.committed == 0
        assert session.rolled_back == 0

    async def test_in_augur_unaffected_when_case_present(self, monkeypatch):
        record = _record(status=IN_AUGUR, augur_case_id="case-abc", augur_case_url=CASE["case_url"])
        session = _FakeSession([record])
        monkeypatch.setattr(rec, "_lookup_case", lambda _id: _async(CASE))

        stats = await rec._sweep_once(session)

        assert stats == {"scanned": 1, "healed": 0, "orphaned": 0, "errors": 0}
        assert record.status == IN_AUGUR
        assert session.committed == 0

    async def test_lookup_error_counts_and_continues(self, monkeypatch):
        record = _record(status=ESCALATED)
        session = _FakeSession([record])
        monkeypatch.setattr(
            rec, "_lookup_case", lambda _id: (_ for _ in ()).throw(rec.ReconcileError("augur down"))
        )

        stats = await rec._sweep_once(session)

        assert stats["errors"] == 1
        assert record.status == ESCALATED
        assert session.committed == 0

    async def test_non_escalated_status_never_mutated(self, monkeypatch):
        new_record = _record(status=NEW, escalation_id="tp-escal-x")
        session = _FakeSession([new_record])
        monkeypatch.setattr(rec, "_lookup_case", lambda _id: _async(CASE))

        stats = await rec._sweep_once(session)

        assert stats["scanned"] == 1
        assert new_record.status == NEW
        assert session.committed == 0
