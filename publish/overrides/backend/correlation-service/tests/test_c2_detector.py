"""Tests for the Community Edition C2 detector."""

from datetime import UTC, datetime, timedelta

from app.services.c2_detector import (
    BEACONING_MIN_EVENTS,
    SUSPICIOUS_PORTS,
    C2Detector,
)


class TestSuspiciousPorts:
    def test_suspicious_port_detected(self):
        detector = C2Detector()
        result = detector.analyze_event(
            {"source_ip": "10.0.0.5", "message": "outbound connection", "dst_port": 4444}
        )
        assert result is not None
        assert "suspicious_port:4444" in result["indicators"]
        assert result["ioc_type"] == "c2_infrastructure"
        assert result["auto_escalate"] is False

    def test_common_port_not_flagged(self):
        detector = C2Detector()
        result = detector.analyze_event(
            {"source_ip": "10.0.0.5", "message": "outbound connection", "dst_port": 443}
        )
        assert result is None

    def test_all_suspicious_ports_flagged(self):
        detector = C2Detector()
        for port in SUSPICIOUS_PORTS:
            result = detector.analyze_event({"source_ip": "10.0.0.5", "dst_port": port})
            assert result is not None, f"port {port} should be flagged"


class TestDGAPattern:
    def test_dga_style_domain_flagged(self):
        detector = C2Detector()
        result = detector.analyze_event(
            {"source_ip": "10.0.0.5", "message": "dns lookup for xkf3q.net"}
        )
        assert result is not None
        assert any(ind.startswith("dga_pattern:") for ind in result["indicators"])

    def test_normal_domain_not_flagged(self):
        detector = C2Detector()
        result = detector.analyze_event(
            {"source_ip": "10.0.0.5", "message": "dns lookup for github.com"}
        )
        assert result is None


class TestBeaconTracking:
    def test_record_event_tracks_source(self):
        detector = C2Detector()
        detector.record_event("10.0.0.9")
        assert detector._count_recent_events("10.0.0.9") == 1

    def test_events_pruned_after_window(self):
        detector = C2Detector()
        detector._beacon_tracker["10.0.0.9"] = [
            datetime.now(UTC) - timedelta(hours=25)
        ]
        detector.record_event("10.0.0.9")
        assert detector._count_recent_events("10.0.0.9") == 1

    def test_beacon_count_in_result(self):
        detector = C2Detector()
        for _ in range(BEACONING_MIN_EVENTS):
            detector.record_event("10.0.0.9")
        result = detector.analyze_event({"source_ip": "10.0.0.9", "dst_port": 31337})
        assert result is not None
        assert result["beacon_count"] >= BEACONING_MIN_EVENTS


class TestDomainExtraction:
    def test_extracts_domain_from_url(self):
        detector = C2Detector()
        # note: extraction returns the registrable last-two-labels
        assert detector._extract_domain("connect to http://updates.badstuff.top/payload") == (
            "badstuff.top"
        )

    def test_no_domain_returns_none(self):
        detector = C2Detector()
        assert detector._extract_domain("plain message no domain") is None


class TestStats:
    def test_stats_shape(self):
        detector = C2Detector()
        detector.record_event("10.0.0.9")
        stats = detector.get_stats()
        assert stats["tracked_ips"] == 1
        assert stats["active_beacons"] == 0
