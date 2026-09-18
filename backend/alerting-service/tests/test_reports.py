"""Tests for the SOC reporting layer (docs/REPORTING.md).

DB-free unit tests cover the pure markdown renderers and the service flows via
a fake async session (same pattern as the reconcile-sweep tests); a real
commit/read-back integration test exercises the report-table persistence
against PostgreSQL and is skipped unless TEST_DATABASE_URL is set.
"""

import os
from datetime import UTC, date, datetime

import pytest
from app import models  # noqa: F401  (register all models on Base)
from app.models.alert import AlertRecord
from app.models.report import ReportRecord
from app.services import reporting as rep

# --- helpers ----------------------------------------------------------------


class _FakeResult:
    def __init__(self, reports):
        self._reports = list(reports)

    def scalar_one_or_none(self):
        return self._reports[0] if self._reports else None

    def first(self):
        return self._reports[0] if self._reports else None


class _FakeSession:
    def __init__(self, alerts=None, reports=None):
        self.alerts = alerts or []
        self.reports = reports or []
        self._next_id = 1000
        self.committed = 0

    async def get(self, model, ident):
        if model is AlertRecord:
            return next((a for a in self.alerts if getattr(a, "id", None) == ident), None)
        if model is ReportRecord:
            return next((r for r in self.reports if getattr(r, "id", None) == ident), None)
        return None

    async def execute(self, query):
        return _FakeResult(self.reports)

    def add(self, obj):
        if getattr(obj, "id", None) is None:
            obj.id = self._next_id
            self._next_id += 1
        if obj not in self.reports:
            self.reports.append(obj)

    async def commit(self):
        self.committed += 1

    async def refresh(self, obj):
        return None


def _alert(**kw) -> AlertRecord:
    base = dict(
        id=7,
        title="SSH brute force",
        message="30 failed logons",
        severity="high",
        source="wazuh",
        source_ip="10.9.8.7",
        user="root",
        alert_metadata={"rule_name": "ssh-brute-force", "mitre_techniques": ["T1110"]},
        status="in_augur",
        analyst="soc01",
        analyst_notes="burst from attacker, no successful auth",
        occurrence_count=9,
        created_at=datetime(2026, 9, 17, 10, 0, tzinfo=UTC),
        analyzed_at=datetime(2026, 9, 17, 10, 2, tzinfo=UTC),
        first_seen_at=datetime(2026, 9, 17, 10, 0, tzinfo=UTC),
        last_seen_at=datetime(2026, 9, 17, 10, 2, tzinfo=UTC),
        escalation_id="tp-alert-7",
        augur_case_id="case-b",
        augur_case_url="http://augur/cases/case-b",
        augur_forwarded_at=datetime(2026, 9, 17, 10, 5, tzinfo=UTC),
    )
    base.update(kw)
    return AlertRecord(**base)


def _row(a: AlertRecord) -> tuple:
    return (
        a.id,
        a.title,
        a.severity,
        a.source,
        a.source_ip,
        a.user,
        a.status,
        a.analyst,
        a.analyst_notes,
        a.occurrence_count,
        a.first_seen_at,
        a.last_seen_at,
        a.deferred_to,
        a.escalation_id,
        a.augur_case_id,
        a.augur_case_url,
        a.alert_metadata,
    )


def _digest_alerts(*rows) -> list[dict]:
    return [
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


async def _async(value):
    return value


_ENRICH = {"status": "open", "severity": "medium", "sla_tier": "p2", "linked_events": 3}


# --- pure renderers ---------------------------------------------------------


class TestPerAlertMarkdown:
    def test_sections_and_escalation_enrichment(self):
        alert = rep._serialize_alert(_alert())
        md = rep._per_alert_markdown(alert, _ENRICH)

        assert "## What happened" in md
        assert "## What was done" in md
        assert "## Analyst notes" in md
        assert "## Steps taken (tier-2)" in md
        assert "## Outcome" in md
        assert "T1110" in md
        assert "escalation id: `tp-alert-7`" in md
        assert "sla tier: p2" in md
        assert "linked events: 3" in md
        assert "analyzed by `soc01`" in md

    def test_not_escalated_lists_dash(self):
        alert = rep._serialize_alert(
            _alert(escalation_id=None, augur_case_id=None, augur_case_url=None)
        )
        md = rep._per_alert_markdown(alert, None)
        assert "- (not escalated)" in md
        assert "tp-alert-7" not in md


class TestRenderDigest:
    def test_groups_by_analyst_and_summarises(self):
        alert_a = _alert()
        alert_b = _alert(
            id=8,
            title="Port scan",
            severity="medium",
            source_ip="10.9.8.7",
            status="deferred",
            deferred_to="no_owner",
            escalation_id=None,
            augur_case_id=None,
            augur_case_url=None,
            analyst="soc02",
            analyst_notes="scan noise",
            occurrence_count=1,
            alert_metadata={"rule_name": "port-scan", "mitre_techniques": ["T1595"]},
        )
        alerts = _digest_alerts(*[_row(alert_a), _row(alert_b)])
        day = date(2026, 9, 17)
        tier2 = {"cases": 1, "case_statuses": {"open": 1}, "sla_tiers": {"p2": 1}, "missing": 0}

        md = rep._render_digest(alerts, day, tier2)

        assert f"# SOC Daily Report — {day.isoformat()}" in md
        assert "2 triaged alert(s)" in md
        assert "### soc01 — 1" in md
        assert "### soc02 — 1" in md
        assert "T1110 (1)" in md
        assert "case status spread: open=1" in md
        assert "sla tier spread: p2=1" in md
        assert "deferred: #8 `Port scan` → `no_owner`" in md

    def test_escalated_pending_flags_possible_orphan(self):
        alert = _alert(id=9, status="escalated", augur_case_id=None, augur_case_url=None)
        alerts = _digest_alerts(_row(alert))

        md = rep._render_digest(
            alerts,
            date(2026, 9, 17),
            {"cases": 0, "case_statuses": {}, "sla_tiers": {}, "missing": 1},
        )

        assert "possible orphan" in md
        assert "missing" not in md.split("## Needs attention")[0]  # no stray literal


# --- service flows (fake session) -------------------------------------------


class TestGenerateAlertReport:
    async def test_missing_alert_returns_none(self):
        session = _FakeSession(alerts=[], reports=[])
        assert await rep.generate_alert_report(session, 999) is None

    async def test_builds_and_stores_per_alert_report(self, monkeypatch):
        monkeypatch.setattr(rep, "_augur_case_summary", lambda _id: _async(_ENRICH))
        session = _FakeSession(alerts=[_alert()], reports=[])

        report = await rep.generate_alert_report(session, 7)

        assert report.report_type == "per_alert"
        assert report.entity_id == 7
        assert report.status == "draft"
        assert "SSH brute force" in report.markdown
        assert "sla tier: p2" in report.markdown
        assert session.committed == 1

    async def test_refreshes_existing_report(self):
        existing = ReportRecord(
            id=11,
            report_type="per_alert",
            entity_id=7,
            status="draft",
            markdown="old",
            generated_at=datetime.now(UTC),
        )
        session = _FakeSession(alerts=[_alert()], reports=[existing])

        report = await rep.generate_alert_report(session, 7)

        assert report is existing
        assert "SSH brute force" in report.markdown


class TestGenerateDaily:
    async def test_returns_existing_draft_without_regenerate(self):
        existing = ReportRecord(
            id=12,
            report_type="daily",
            report_date=date(2026, 9, 16),
            status="draft",
            markdown="yesterday",
            generated_at=datetime.now(UTC),
        )
        session = _FakeSession(alerts=[], reports=[existing])

        report = await rep.generate_or_get_daily(session, date(2026, 9, 16))

        assert report is existing
        assert report.markdown == "yesterday"
        assert session.committed == 0

    async def test_generates_when_absent(self, monkeypatch):
        monkeypatch.setattr(rep, "build_daily_digest", lambda db, day: _async(("digest-md", 2)))
        session = _FakeSession(alerts=[], reports=[])

        report = await rep.generate_or_get_daily(session, date(2026, 9, 16))

        assert report.report_type == "daily"
        assert report.report_date == date(2026, 9, 16)
        assert report.markdown == "digest-md"
        assert report.status == "draft"


class TestWorkflow:
    async def test_response_serializes_report_date_as_string(self):
        """The API response_model must not 500 on the date column (regression)."""
        from app.schemas.report import ReportResponse

        report = ReportRecord(
            id=23,
            report_type="daily",
            report_date=date(2026, 9, 17),
            status="draft",
            markdown="# digest",
        )
        payload = ReportResponse.model_validate(report).model_dump(mode="json")

        assert payload["report_date"] == "2026-09-17"
        assert payload["status"] == "draft"

    async def test_mark_daily_ready(self):
        report = ReportRecord(
            id=20, report_type="daily", report_date=date(2026, 9, 16), status="draft", markdown="md"
        )
        session = _FakeSession(alerts=[], reports=[report])
        from app.api.v1 import reports as routes

        result = await routes.mark_daily_ready(20, session)

        assert result.status == "ready_for_review"
        assert result.marked_ready_at is not None

    async def test_mark_ready_rejects_per_alert(self):
        report = ReportRecord(
            id=21, report_type="per_alert", entity_id=7, status="draft", markdown="md"
        )
        session = _FakeSession(alerts=[], reports=[report])
        from app.api.v1 import reports as routes

        with pytest.raises(Exception):
            await routes.mark_daily_ready(21, session)

    async def test_review_sets_reviewer_and_notes(self):
        report = ReportRecord(
            id=22,
            report_type="daily",
            report_date=date(2026, 9, 16),
            status="ready_for_review",
            markdown="md",
        )
        session = _FakeSession(alerts=[], reports=[report])
        from app.api.v1 import reports as routes
        from app.schemas.report import ReportReviewRequest

        result = await routes.review_report(
            22, ReportReviewRequest(reviewer="soc-chief", review_notes="solid"), session
        )

        assert result.status == "reviewed"
        assert result.reviewer == "soc-chief"
        assert result.review_notes == "solid"
        assert result.reviewed_at is not None


class TestNightlyBatch:
    @pytest.fixture
    def patch_batch(self, monkeypatch):
        monkeypatch.setattr(rep, "build_daily_digest", lambda db, day: _async(("auto-digest", 2)))

        class _CtxSession(_FakeSession):
            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

        session = _CtxSession(alerts=[], reports=[])

        class _Factory:
            """Callable mirroring async_sessionmaker(): returns an async CM."""

            def __init__(self):
                self.session = session

            def __call__(self):
                return self.session

        monkeypatch.setattr(rep, "async_session_factory", _Factory())
        return session

    async def test_generates_previous_day_when_missing(self, patch_batch):
        assert (
            await rep._maybe_generate_previous_day(datetime(2026, 9, 17, 0, 1, tzinfo=UTC)) is True
        )
        assert len(patch_batch.reports) == 1
        assert patch_batch.reports[0].report_date == date(2026, 9, 16)
        assert patch_batch.reports[0].markdown == "auto-digest"

    async def test_skips_when_already_generated(self, patch_batch):
        await rep._maybe_generate_previous_day(datetime(2026, 9, 17, 0, 1, tzinfo=UTC))
        assert (
            await rep._maybe_generate_previous_day(datetime(2026, 9, 17, 0, 1, tzinfo=UTC)) is False
        )
        assert len(patch_batch.reports) == 1


# --- real-PostgreSQL integration (gated) ------------------------------------

GATED = pytest.mark.skipif(
    not os.environ.get("TEST_DATABASE_URL"),
    reason="TEST_DATABASE_URL not set",
)


@pytest.fixture
async def engine():
    from sqlalchemy.ext.asyncio import create_async_engine

    eng = create_async_engine(os.environ["TEST_DATABASE_URL"])
    yield eng
    await eng.dispose()


@pytest.fixture
async def _clean_db(engine):
    from app.database import Base

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    yield
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)


@pytest.fixture
async def session_factory(engine):
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

    return async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


@GATED
async def test_report_persistence_real_bind(session_factory, _clean_db, monkeypatch):
    """Real commit/read-back of a per-alert report + daily digest row."""

    async def _no_case(_escalation_id):
        return None

    monkeypatch.setattr(rep, "_augur_case_summary", _no_case)  # no network in tests
    now_aware = datetime.now(UTC)

    async with session_factory() as db:
        alert = _alert(created_at=now_aware.replace(tzinfo=None), analyzed_at=now_aware)
        db.add(alert)
        await db.commit()
        await db.refresh(alert)

        report = await rep.generate_alert_report(db, alert.id)

        assert report.report_type == "per_alert"
        assert report.entity_id == alert.id
        assert "SSH brute force" in report.markdown

        digest, count = await rep.build_daily_digest(db, now_aware.date())

        assert count == 1
        assert "By analyst" in digest
        assert "soc01" in digest
        assert "## Tier-2 (Augur)" in digest
