"""Tests for the structured escalation package builder and sender (Phase 7)."""

import types
from datetime import UTC, datetime

import pytest
from app.config import settings
from app.models.alert import AlertRecord
from app.services import escalation as esc


def _record(**kw) -> AlertRecord:
    base = dict(
        id=4242,
        title="SSH brute force",
        message="30 failed logons",
        severity="high",
        source="wazuh",
        source_ip="10.9.8.7",
        user="root",
        alert_metadata={"rule_name": "sshd", "mitre_techniques": ["T1110"]},
        status="triaged",
        occurrence_count=3,
        created_at=datetime(2026, 9, 17, tzinfo=UTC),
        first_seen_at=datetime(2026, 9, 17, tzinfo=UTC),
    )
    base.update(kw)
    return AlertRecord(**base)


class _FakeResponse:
    def __init__(self, status_code: int, text: str = "", payload: dict | None = None):
        self.status_code = status_code
        self.text = text
        self.payload = payload or {}

    def json(self) -> dict:
        return self.payload


class _FakeClient:
    def __init__(self, responses: list):
        self.responses = list(responses)
        self.url = None
        self.headers = None

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def post(self, url, content=None, headers=None):
        self.url = url
        self.headers = headers
        return self.responses.pop(0)


@pytest.fixture
def configured(monkeypatch):
    monkeypatch.setattr(
        settings, "augur_escalation_url", "http://augur/api/v1/integrations/threatpulse/escalation"
    )
    monkeypatch.setattr(settings, "augur_integration_key", "test-key")
    monkeypatch.setattr(settings, "augur_tenant_id", "")


class TestBuildEscalationPackage:
    def test_canonical_ids(self):
        pkg = esc.build_escalation_package(_record(), notes="n", analyst="w01f")
        assert pkg.alert_id == 4242
        assert pkg.escalation_id == "tp-alert-4242"
        assert pkg.package_type == "threatpulse_escalation"

    def test_carries_lifecycle_and_timeline(self):
        pkg = esc.build_escalation_package(_record())
        assert pkg.lifecycle["status"] == "triaged"
        assert pkg.occurrences == 3
        assert pkg.metadata["rule_name"] == "sshd"
        assert pkg.mitre_techniques == ["T1110"]
        assert pkg.timeline[-1]["action"] == "escalated"
        assert pkg.timeline[0]["action"] == "first_seen"

    def test_context_passthrough(self):
        pkg = esc.build_escalation_package(
            _record(),
            related_alerts=[{"alert_id": 1}],
            ueba_context=[{"user_id": "root"}],
        )
        assert pkg.related_alerts == [{"alert_id": 1}]
        assert pkg.ueba_context == [{"user_id": "root"}]

    def test_missing_stamps_are_tolerated(self):
        record = _record(first_seen_at=None, created_at=None, alert_metadata=None)
        pkg = esc.build_escalation_package(record)
        assert pkg.first_seen_at is None
        assert pkg.metadata == {}
        assert pkg.mitre_techniques == []


def test_related_cutoff_is_naive_to_match_created_at():
    """created_at is a naive-UTC column; an aware cutoff breaks the asyncpg bind."""
    cutoff = esc._related_cutoff()
    assert cutoff.tzinfo is None
    assert cutoff < datetime.now(UTC).replace(tzinfo=None)


class TestSendEscalationPackage:
    async def test_success_sends_api_key_header(self, configured, monkeypatch):
        fake = _FakeClient(
            [
                _FakeResponse(
                    201, payload={"case_id": "case-abc", "case_url": "http://augur/cases/case-abc"}
                )
            ]
        )
        monkeypatch.setattr(esc.httpx, "AsyncClient", lambda *a, **kw: fake)
        pkg = esc.build_escalation_package(_record())

        ok, message, case_id, case_url = await esc._send_escalation_package(pkg)

        assert ok is True
        assert message == ""
        assert case_id == "case-abc"
        assert case_url == "http://augur/cases/case-abc"
        assert fake.headers["X-API-Key"] == "test-key"
        assert fake.url == settings.augur_escalation_url

    async def test_success_still_returns_refs_for_duplicate(self, configured, monkeypatch):
        fake = _FakeClient(
            [
                _FakeResponse(
                    200,
                    payload={
                        "duplicate": True,
                        "case_id": "case-abc",
                        "case_url": "http://augur/cases/case-abc",
                    },
                )
            ]
        )
        monkeypatch.setattr(esc.httpx, "AsyncClient", lambda *a, **kw: fake)
        pkg = esc.build_escalation_package(_record())

        ok, _, case_id, case_url = await esc._send_escalation_package(pkg)

        assert ok is True
        assert case_id == "case-abc"
        assert case_url == "http://augur/cases/case-abc"

    async def test_retries_on_5xx_then_succeeds(self, configured, monkeypatch):
        fake = _FakeClient([_FakeResponse(503), _FakeResponse(500), _FakeResponse(201)])
        monkeypatch.setattr(esc.httpx, "AsyncClient", lambda *a, **kw: fake)
        sleeps = []

        async def fake_sleep(delay):
            sleeps.append(delay)

        monkeypatch.setattr(esc, "asyncio", types.SimpleNamespace(sleep=fake_sleep))

        ok, *rest = await esc._send_escalation_package(esc.build_escalation_package(_record()))

        assert ok is True
        assert rest[1:3] == ["", ""]
        assert len(sleeps) == 2  # backed off between the two failures

    async def test_4xx_is_not_retried(self, configured, monkeypatch):
        fake = _FakeClient([_FakeResponse(401, "bad key")])
        monkeypatch.setattr(esc.httpx, "AsyncClient", lambda *a, **kw: fake)
        sleeps = []

        async def fake_sleep(delay):
            sleeps.append(delay)

        monkeypatch.setattr(esc, "asyncio", types.SimpleNamespace(sleep=fake_sleep))

        ok, message, case_id, case_url = await esc._send_escalation_package(
            esc.build_escalation_package(_record())
        )

        assert ok is False
        assert "rejected" in message
        assert case_id == ""
        assert case_url == ""
        assert sleeps == []


class TestForwardEscalation:
    async def test_requires_configuration(self, monkeypatch):
        monkeypatch.setattr(settings, "augur_escalation_url", "")
        ok, error_code, _ = await esc.forward_escalation(None, _record())
        assert ok is False
        assert error_code == "not_configured"

    async def test_rejects_invalid_transition(self):
        ok, error_code, _ = await esc.forward_escalation(None, _record(status="escalated"))
        assert ok is False
        assert error_code == "transition"

    async def test_success_moves_record_to_escalated(self, configured, monkeypatch):
        fake = _FakeClient(
            [
                _FakeResponse(
                    201, payload={"case_id": "case-abc", "case_url": "http://augur/cases/case-abc"}
                )
            ]
        )
        monkeypatch.setattr(esc.httpx, "AsyncClient", lambda *a, **kw: fake)
        monkeypatch.setattr(settings, "escalation_context_enabled", False)

        class FakeSession:
            committed = False

            async def execute(self, query):
                class _Result:
                    def scalars(self):
                        return self

                    def all(self):
                        return []

                return _Result()

            async def commit(self):
                self.committed = True

            async def refresh(self, obj):
                pass

        record = _record(status="new")
        session = FakeSession()

        ok, error_code, _message = await esc.forward_escalation(
            session, record, notes="see logs", analyst="w01f"
        )

        assert ok is True and error_code == ""
        assert record.status == "escalated"
        assert record.forwarded_to_augur is True
        assert record.escalation_id == "tp-alert-4242"
        assert record.augur_case_id == "case-abc"
        assert record.augur_case_url == "http://augur/cases/case-abc"
        assert record.analyst == "w01f"
        assert session.committed is True
