"""Coverage tracker tests: counters and delivered-pct math."""

from app.services.coverage import Coverage


def test_coverage_tracks_produced_and_consumed():
    c = Coverage()
    t0 = {"timestamp": "2026-09-21T00:00:00.000Z", "kind": "alert"}
    t1 = {"timestamp": "2026-09-21T00:00:01.000Z", "kind": "alert"}
    t2 = {"timestamp": "2026-09-21T00:00:02.000Z", "kind": "correlation"}
    c.record_produced("tp.sidebus.alert", t0)
    c.record_produced("tp.sidebus.alert", t1)
    c.record_produced("tp.sidebus.correlation", t2)
    c.record_consumed("tp.sidebus.alert")
    c.record_consumed("tp.sidebus.alert")

    snap = c.snapshot()
    assert snap["produced"]["total"] == 3
    assert snap["consumed"]["total"] == 2
    assert snap["delivered_pct"] == round(2 / 3 * 100, 2)
    assert snap["produced"]["per_topic"]["tp.sidebus.alert"]["message_count"] == 2
    assert snap["consumed"]["per_topic"]["tp.sidebus.alert"]["message_count"] == 2
    assert "tp.sidebus.ueba" in snap["topics"]


def test_coverage_empty_delivered_pct_is_none():
    c = Coverage()
    assert c.snapshot()["delivered_pct"] is None
    assert c.errors == 0


def test_coverage_error_counter():
    c = Coverage()
    c.record_error()
    c.record_error()
    assert c.snapshot()["errors"] == 2
