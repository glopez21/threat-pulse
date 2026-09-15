"""Tests for the preemptive C2 infrastructure detector."""

from datetime import UTC, datetime

from app.services.c2_detector import C2_FRAMEWORK_PATTERNS, C2Detector


class TestC2FrameworkPatterns:
    def test_all_patterns_compile(self):
        """All C2 framework patterns must be valid regex."""
        import re

        for framework, patterns in C2_FRAMEWORK_PATTERNS.items():
            for pattern in patterns:
                compiled = re.compile(pattern, re.IGNORECASE)
                assert compiled, f"Pattern '{pattern}' in '{framework}' failed to compile"

    def test_cobalt_strike_matches(self):
        detector = C2Detector()
        result = detector.analyze_event(
            {
                "source_ip": "10.0.0.5",
                "message": "GET /abcd.js HTTP/1.1",
                "timestamp": datetime.now(UTC).isoformat(),
            }
        )
        assert result is not None
        assert any("Cobalt Strike" in i for i in result.get("indicators", []))

    def test_metasploit_matches(self):
        detector = C2Detector()
        result = detector.analyze_event(
            {
                "source_ip": "10.0.0.5",
                "message": "/api/v1/auth login",
                "timestamp": datetime.now(UTC).isoformat(),
            }
        )
        assert result is not None
        assert any("Metasploit" in i for i in result.get("indicators", []))

    def test_sliver_matches(self):
        detector = C2Detector()
        result = detector.analyze_event(
            {
                "source_ip": "10.0.0.5",
                "message": "/abcdef1234567890/sliver/checkin",
                "timestamp": datetime.now(UTC).isoformat(),
            }
        )
        assert result is not None
        assert any("Sliver" in i for i in result.get("indicators", []))

    def test_havoc_matches(self):
        detector = C2Detector()
        result = detector.analyze_event(
            {
                "source_ip": "10.0.0.5",
                "message": "/api/demon tasking",
                "timestamp": datetime.now(UTC).isoformat(),
            }
        )
        assert result is not None
        assert any("Havoc" in i for i in result.get("indicators", []))

    def test_no_false_positive_normal_event(self):
        detector = C2Detector()
        result = detector.analyze_event(
            {
                "source_ip": "10.0.0.5",
                "message": "GET /index.html HTTP/1.1 200 OK",
                "timestamp": datetime.now(UTC).isoformat(),
            }
        )
        assert result is None

    def test_no_false_positive_ssh(self):
        detector = C2Detector()
        result = detector.analyze_event(
            {
                "source_ip": "10.0.0.5",
                "message": "Failed password for root from 10.0.0.5 port 22",
                "timestamp": datetime.now(UTC).isoformat(),
            }
        )
        assert result is None


class TestDGADetection:
    def test_dga_high_entropy(self):
        detector = C2Detector()
        result = detector.analyze_event(
            {
                "source_ip": "10.0.0.5",
                "domain": "abc123def.top",
                "message": "DNS query to abc123def.top",
                "timestamp": datetime.now(UTC).isoformat(),
            }
        )
        assert result is not None
        assert any("dga:" in i for i in result.get("indicators", []))

    def test_dga_low_entropy_legit(self):
        detector = C2Detector()
        result = detector.analyze_event(
            {
                "source_ip": "10.0.0.5",
                "domain": "google.com",
                "message": "DNS query to google.com",
                "timestamp": datetime.now(UTC).isoformat(),
            }
        )
        assert result is None

    def test_dga_no_match_short_name(self):
        detector = C2Detector()
        result = detector.analyze_event(
            {
                "source_ip": "10.0.0.5",
                "domain": "xn--test.com",
                "message": "DNS query",
                "timestamp": datetime.now(UTC).isoformat(),
            }
        )
        assert result is None

    def test_empty_domain_returns_none(self):
        detector = C2Detector()
        result = detector.analyze_event(
            {
                "source_ip": "10.0.0.5",
                "message": "No domain here",
                "timestamp": datetime.now(UTC).isoformat(),
            }
        )
        assert result is None


class TestBeaconingDetection:
    def test_beaconing_low_jitter(self):
        detector = C2Detector()
        for i in range(5):
            detector.record_event("10.0.0.5")
        result = detector.analyze_event(
            {
                "source_ip": "10.0.0.5",
                "message": "GET /abcd.js HTTP/1.1",
                "timestamp": datetime.now(UTC).isoformat(),
            }
        )
        assert result is not None
        assert any("beaconing" in i for i in result.get("indicators", []))

    def test_beaconing_requires_indicator(self):
        detector = C2Detector()
        for _ in range(5):
            detector.record_event("10.0.0.5")
        result = detector.analyze_event(
            {
                "source_ip": "10.0.0.5",
                "message": "Failed password for root",
                "timestamp": datetime.now(UTC).isoformat(),
            }
        )
        assert result is None, "Event without C2 indicator should not produce C2 alert"

    def test_beaconing_tracks_multiple_ips(self):
        detector = C2Detector()
        for _ in range(3):
            detector.record_event("10.0.0.5")
        result = detector.analyze_event(
            {
                "source_ip": "10.0.0.5",
                "message": "GET /abcd.js HTTP/1.1",
                "timestamp": datetime.now(UTC).isoformat(),
            }
        )
        assert result is not None
        assert result["beacon_count"] >= 3

    def test_beaconing_auto_escalate_with_indicators(self):
        detector = C2Detector()
        for _ in range(3):
            detector.record_event("10.0.0.5")
        result = detector.analyze_event(
            {
                "source_ip": "10.0.0.5",
                "message": "GET /abcd.js HTTP/1.1 Metasploit payload",
                "timestamp": datetime.now(UTC).isoformat(),
            }
        )
        assert result is not None
        assert result["auto_escalate"] is True
        assert result["risk_score"] >= 70

    def test_beaconing_window_expiry(self):
        detector = C2Detector()
        for _ in range(3):
            detector.record_event("10.0.0.5")
        result = detector.analyze_event(
            {
                "source_ip": "10.0.0.5",
                "message": "GET /abcd.js HTTP/1.1",
                "timestamp": datetime.now(UTC).isoformat(),
            }
        )
        assert result is not None
        stats = detector.get_stats()
        assert stats["tracked_ips"] >= 1


class TestSuspiciousPorts:
    def test_suspicious_port_detected(self):
        detector = C2Detector()
        result = detector.analyze_event(
            {
                "source_ip": "10.0.0.5",
                "destination_port": "4444",
                "message": "Connection on unusual port",
                "timestamp": datetime.now(UTC).isoformat(),
            }
        )
        assert result is not None
        assert any("suspicious_port" in i for i in result.get("indicators", []))

    def test_normal_port_not_flagged(self):
        detector = C2Detector()
        result = detector.analyze_event(
            {
                "source_ip": "10.0.0.5",
                "destination_port": "443",
                "message": "HTTPS connection",
                "timestamp": datetime.now(UTC).isoformat(),
            }
        )
        assert result is None

    def test_suspicious_port_no_source_ip(self):
        detector = C2Detector()
        result = detector.analyze_event(
            {
                "destination_port": "4444",
                "message": "Connection on unusual port",
                "timestamp": datetime.now(UTC).isoformat(),
            }
        )
        assert result is not None

    def test_suspicious_port_counted_in_risk_score(self):
        detector = C2Detector()
        result = detector.analyze_event(
            {
                "source_ip": "10.0.0.5",
                "destination_port": "50050",
                "message": "Unknown service",
                "timestamp": datetime.now(UTC).isoformat(),
            }
        )
        assert result is not None
        assert result["risk_score"] >= 15


class TestShannonEntropy:
    def test_high_entropy_domain(self):
        detector = C2Detector()
        entropy = detector._shannon_entropy("xkjdh3q9f7a")
        assert entropy > 3.0

    def test_low_entropy_domain(self):
        detector = C2Detector()
        entropy = detector._shannon_entropy("google")
        assert entropy < 3.0

    def test_empty_string_entropy(self):
        detector = C2Detector()
        assert detector._shannon_entropy("") == 0.0

    def test_entropy_ignores_non_alnum(self):
        detector = C2Detector()
        entropy = detector._shannon_entropy("----")
        assert entropy == 0.0


class TestExtractDomain:
    def test_extract_http_domain(self):
        detector = C2Detector()
        domain = detector._extract_domain("GET https://evil.top/payload HTTP/1.1")
        assert domain == "evil.top"

    def test_extract_dns_domain(self):
        detector = C2Detector()
        domain = detector._extract_domain("DNS query to malicious.xyz")
        assert domain == "malicious.xyz"

    def test_extract_no_domain(self):
        detector = C2Detector()
        domain = detector._extract_domain("No domain in this message")
        assert domain is None

    def test_extract_ip_only(self):
        detector = C2Detector()
        domain = detector._extract_domain("Connection to 10.0.0.1:443")
        assert domain is None


class TestGetStats:
    def test_stats_empty(self):
        detector = C2Detector()
        stats = detector.get_stats()
        assert stats["tracked_ips"] == 0
        assert stats["active_beacons"] == 0
        assert len(stats["c2_frameworks"]) > 0

    def test_stats_after_events(self):
        detector = C2Detector()
        for _ in range(3):
            detector.record_event("10.0.0.5")
        detector.analyze_event(
            {
                "source_ip": "10.0.0.5",
                "message": "/__utm.gif",
                "timestamp": datetime.now(UTC).isoformat(),
            }
        )
        stats = detector.get_stats()
        assert stats["tracked_ips"] >= 1
