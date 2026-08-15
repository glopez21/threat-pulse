"""Tests for threat-intel Pydantic schemas."""

from datetime import datetime

from app.main import ThreatIntelEntry, ThreatType


class TestThreatIntelEntry:
    def test_ip_entry(self):
        entry = ThreatIntelEntry(
            id="test-1",
            type=ThreatType.ip,
            value="8.8.8.8",
            threat_type="DNS C2",
            confidence=75,
            source="Test",
            first_seen=datetime.now(),
            last_seen=datetime.now(),
            tags=["dns", "c2"],
            details={"asn": "AS15169"},
        )
        assert entry.type == ThreatType.ip
        assert entry.value == "8.8.8.8"
        assert entry.confidence == 75
        assert entry.details["asn"] == "AS15169"

    def test_domain_entry(self):
        entry = ThreatIntelEntry(
            id="test-2",
            type=ThreatType.domain,
            value="evil.example.com",
            threat_type="Phishing",
            confidence=60,
            source="Manual",
            first_seen=datetime.now(),
            last_seen=datetime.now(),
        )
        assert entry.type == ThreatType.domain
        assert entry.source == "Manual"

    def test_hash_entry(self):
        entry = ThreatIntelEntry(
            id="test-3",
            type=ThreatType.hash,
            value="a" * 64,
            threat_type="Malware",
            confidence=99,
            source="VirusTotal",
            first_seen=datetime.now(),
            last_seen=datetime.now(),
        )
        assert entry.type == ThreatType.hash

    def test_url_entry(self):
        entry = ThreatIntelEntry(
            id="test-4",
            type=ThreatType.url,
            value="http://evil.com/payload",
            threat_type="Malware Download",
            confidence=80,
            source="URLhaus",
            first_seen=datetime.now(),
            last_seen=datetime.now(),
        )
        assert entry.type == ThreatType.url

    def test_confidence_bounds(self):
        entry = ThreatIntelEntry(
            id="test-5",
            type=ThreatType.ip,
            value="1.2.3.4",
            threat_type="Scanner",
            confidence=0,
            source="Test",
            first_seen=datetime.now(),
            last_seen=datetime.now(),
        )
        assert entry.confidence == 0

    def test_tags_default_empty(self):
        entry = ThreatIntelEntry(
            id="test-6",
            type=ThreatType.ip,
            value="5.6.7.8",
            threat_type="Unknown",
            confidence=50,
            source="Test",
            first_seen=datetime.now(),
            last_seen=datetime.now(),
        )
        assert entry.tags == []
