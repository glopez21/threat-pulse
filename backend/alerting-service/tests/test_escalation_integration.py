"""Real-PostgreSQL integration tests for the escalation path.

These exercise real asyncpg type binds (offset-naive/-aware datetimes and
column-timezone mismatches) and a real commit/read-back against a live
database -- coverage the unit tests (fake async sessions) cannot provide.

Skipped unless TEST_DATABASE_URL is set (the CI checks job provisions a
throwaway postgres), so plain `pytest` runs stay database-free.
"""

import os
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from app import models  # noqa: F401  (registers declarative models on Base)
from app.config import settings
from app.database import Base
from app.models.alert import AlertRecord
from app.services import escalation as esc
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

pytestmark = pytest.mark.skipif(
    not os.environ.get("TEST_DATABASE_URL"),
    reason="TEST_DATABASE_URL not set",
)


def _naive_utc() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def _record(**kw) -> AlertRecord:
    tail = uuid.uuid4().hex[:8]
    base = dict(
        title=f"integration-{tail}",
        message="integration message",
        severity="high",
        source="wazuh",
        source_ip="10.40.1.2",
        user="root",
        alert_metadata={"rule_name": "integration"},
        status="new",
        occurrence_count=1,
        created_at=_naive_utc(),
    )
    base.update(kw)
    return AlertRecord(**base)


@pytest.fixture(autouse=True)
async def _clean_db(engine):
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    yield
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)


@pytest.fixture
async def engine():
    eng = create_async_engine(os.environ["TEST_DATABASE_URL"])
    yield eng
    await eng.dispose()


@pytest.fixture
async def session_factory(engine):
    return async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


async def test_fetch_related_alerts_real_bind(session_factory):
    """The naive-cutoff / naive-column regression: binds against real asyncpg."""
    now = _naive_utc()
    async with session_factory() as db:
        target = _record(created_at=now)
        within = _record(source_ip="10.40.1.2", user="root", created_at=now - timedelta(hours=1))
        stale = _record(source_ip="10.40.1.2", user="root", created_at=now - timedelta(days=30))
        other_ip = _record(source_ip="10.99.1.1", user="nobody", created_at=now)
        db.add_all([target, within, stale, other_ip])
        await db.commit()

        related = await esc._fetch_related_alerts(db, target)

    assert [r["alert_id"] for r in related] == [within.id]


async def test_fetch_related_counts_batch(session_factory):
    """Counts follow the same IP-or-user OR rule as the per-alert related list."""
    now = _naive_utc()
    async with session_factory() as db:
        t_ip = _record(source_ip="10.40.1.2", user="root", created_at=now)
        t_user = _record(source_ip="10.40.1.9", user="svc", created_at=now)
        t_nothing = _record(source_ip=None, user=None, created_at=now)
        same_ip = _record(source_ip="10.40.1.2", user="nobody", created_at=now - timedelta(hours=1))
        same_user = _record(
            source_ip="10.40.1.77", user="root", created_at=now - timedelta(hours=2)
        )
        stale = _record(source_ip="10.40.1.2", user="root", created_at=now - timedelta(days=30))
        db.add_all([t_ip, t_user, t_nothing, same_ip, same_user, stale])
        await db.commit()

        counts = await esc.fetch_related_counts(db, [t_ip, t_user, t_nothing])

    assert counts[t_ip.id] == 2  # same_ip + same_user (OR rule, self excluded)
    assert counts[t_user.id] == 0  # no alert shares its ip or user
    assert counts[t_nothing.id] == 0


async def test_forward_escalation_persists_case_refs(session_factory, monkeypatch):
    """Full flow with a real commit/read-back: status + case refs survive reload."""

    async def fake_send(package):
        return True, "", "case-xyz", "http://augur/cases/case-xyz"

    monkeypatch.setattr(esc, "_send_escalation_package", fake_send)
    monkeypatch.setattr(settings, "escalation_context_enabled", False)
    monkeypatch.setattr(
        settings, "augur_escalation_url", "http://augur/api/v1/integrations/threatpulse/escalation"
    )
    monkeypatch.setattr(settings, "augur_integration_key", "test-key")

    async with session_factory() as db:
        record = _record()
        db.add(record)
        await db.commit()
        await db.refresh(record)

        ok, error_code, message = await esc.forward_escalation(
            db, record, notes="integration", analyst="tester"
        )

    assert ok is True and error_code == ""
    assert message == ""
    assert record.status == "escalated"
    assert record.escalation_id == f"tp-alert-{record.id}"
    assert record.augur_case_id == "case-xyz"
    assert record.augur_case_url == "http://augur/cases/case-xyz"
    assert record.augur_forwarded_at is not None
    assert record.forwarded_to_augur is True

    async with session_factory() as db:
        stmt = select(AlertRecord).where(AlertRecord.id == record.id)
        reloaded = (await db.execute(stmt)).scalar_one()
        assert reloaded.status == "escalated"
        assert reloaded.escalation_id == f"tp-alert-{record.id}"
        assert reloaded.augur_case_id == "case-xyz"
        assert reloaded.augur_case_url == "http://augur/cases/case-xyz"
        assert reloaded.analyst == "tester"
        assert reloaded.analyst_notes == "integration"


async def test_sweep_heals_and_isolates_orphans(session_factory, monkeypatch):
    """Real-DB regression: the reconcile sweep must survive commit/rollback
    expiry (no MissingGreenlet) and persist its repairs."""
    from app.services import escalation_reconcile as rec

    async with session_factory() as db:
        orphan = _record(
            status="escalated",
            escalation_id="tp-escal-orphan",
            forwarded_to_augur=True,
        )
        heal = _record(
            status="escalated",
            escalation_id="tp-escal-heal",
            forwarded_to_augur=True,
        )
        settled = _record(
            status="in_augur",
            escalation_id="tp-escal-settled",
            forwarded_to_augur=True,
            augur_case_id="case-settled",
            augur_case_url="http://augur/cases/case-settled",
        )
        db.add_all([orphan, heal, settled])
        await db.commit()

    async def fake_lookup(escalation_id: str):
        if escalation_id.endswith("-orphan"):
            return None
        return {
            "case_id": f"case-{escalation_id}",
            "case_url": f"http://augur/cases/{escalation_id}",
        }

    monkeypatch.setattr(rec, "_lookup_case", fake_lookup)

    async with session_factory() as db:
        stats = await rec._sweep_once(db)

    assert stats == {"scanned": 3, "healed": 1, "orphaned": 1, "errors": 0}

    async with session_factory() as db:
        rows = {r.escalation_id: r for r in (await db.execute(select(AlertRecord))).scalars().all()}
        assert rows["tp-escal-orphan"].status == "escalated"
        assert rows["tp-escal-orphan"].augur_case_id is None
        assert rows["tp-escal-heal"].status == "in_augur"
        assert rows["tp-escal-heal"].augur_case_id == "case-tp-escal-heal"
        assert rows["tp-escal-heal"].augur_case_url == "http://augur/cases/tp-escal-heal"
        assert rows["tp-escal-settled"].status == "in_augur"


async def test_needs_attention_real_db(session_factory):
    """The attention filter queries real asyncpg binds and joins notifications."""
    from app.services import attention

    now = _naive_utc()
    async with session_factory() as db:
        stale = _record(
            status="new", created_at=now - timedelta(hours=3), source_ip=None, user=None
        )
        orphan = _record(
            status="escalated",
            escalation_id="tp-alert-orphan",
            forwarded_to_augur=True,
            created_at=now - timedelta(minutes=8),
            source_ip=None,
            user=None,
        )
        reopened = _record(status="reopened", created_at=now, source_ip=None, user=None)
        quiet = _record(
            status="resolved", created_at=now - timedelta(days=2), source_ip=None, user=None
        )
        failed = _record(status="open", created_at=now, source_ip=None, user=None)
        db.add_all([stale, orphan, reopened, quiet, failed])
        await db.commit()

        from app.models.alert import NotificationLog

        db.add_all(
            [
                NotificationLog(
                    alert_id=f"alert-{failed.id}",
                    channel_type="slack",
                    status="failed",
                    error_message="webhook 404",
                    sent_at=now - timedelta(minutes=30),
                ),
                NotificationLog(
                    alert_id=f"alert-{quiet.id}",
                    channel_type="email",
                    status="sent",
                    sent_at=now - timedelta(hours=1),
                ),
            ]
        )
        await db.commit()

        items = await attention.fetch_needs_attention(db, now=now)

    by_id = {i["alert"].id: i for i in items}
    assert stale.id in by_id and any(r.startswith("untriaged") for r in by_id[stale.id]["reasons"])
    assert by_id[orphan.id]["reasons"] == ["orphan"]
    assert "reopened" in by_id[reopened.id]["reasons"]
    assert failed.id in by_id
    reason = by_id[failed.id]["reasons"]
    assert any(r.startswith("failed_channel") for r in reason)
    assert any("slack" in c for c in by_id[failed.id]["failed_channels"])
    assert quiet.id not in by_id
