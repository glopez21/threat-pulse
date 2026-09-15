"""Tests for enrichment engine (folded into correlation service)."""

from unittest.mock import MagicMock

from app.services.enrichment import SUSPICIOUS_TLDS, THREAT_KEYWORDS, DataEnricher, is_private_ip


class TestIsPrivateIp:
    def test_private_ipv4(self):
        assert is_private_ip("10.0.0.1") is True
        assert is_private_ip("192.168.1.1") is True
        assert is_private_ip("172.16.0.1") is True
        assert is_private_ip("127.0.0.1") is True

    def test_public_ip(self):
        assert is_private_ip("8.8.8.8") is False
        assert is_private_ip("1.1.1.1") is False

    def test_empty_or_none(self):
        assert is_private_ip("") is True
        assert is_private_ip(None) is True

    def test_ipv6_private(self):
        assert is_private_ip("::1") is True
        assert is_private_ip("fe80::1") is True
        assert is_private_ip("fc00::1") is True


class TestSuspiciousTLDs:
    def test_suspicious_tld_set(self):
        assert "xyz" in SUSPICIOUS_TLDS
        assert "top" in SUSPICIOUS_TLDS
        assert "com" not in SUSPICIOUS_TLDS
        assert "org" not in SUSPICIOUS_TLDS


class TestThreatKeywords:
    def test_threat_keywords_list(self):
        assert "ransomware" in THREAT_KEYWORDS
        assert "malware" in THREAT_KEYWORDS
        assert "phishing" in THREAT_KEYWORDS


class TestDataEnricher:
    def test_enrich_private_ip_returns_unchanged(self):
        enricher = DataEnricher()
        enricher._redis_client = MagicMock()
        entry = {"source_ip": "10.0.0.1", "message": "test"}
        result = enricher.enrich(entry)
        assert "enrichment" not in result

    def test_enrich_no_ip_returns_unchanged(self):
        enricher = DataEnricher()
        enricher._redis_client = MagicMock()
        entry = {"message": "test"}
        result = enricher.enrich(entry)
        assert "enrichment" not in result

    def test_enrich_batch(self):
        enricher = DataEnricher()
        enricher._redis_client = MagicMock()
        entries = [
            {"source_ip": "10.0.0.1", "message": "test"},
            {"source_ip": "10.0.0.2", "message": "test2"},
        ]
        results = enricher.enrich_batch(entries)
        assert len(results) == 2

    def test_check_threat_no_indicators(self):
        enricher = DataEnricher()
        enricher._redis_client = MagicMock()
        result = enricher._check_threat({"source_ip": "8.8.8.8", "message": "normal login"})
        assert result is None

    def test_check_threat_keyword_match(self):
        enricher = DataEnricher()
        enricher._redis_client = MagicMock()
        result = enricher._check_threat(
            {"source_ip": "8.8.8.8", "message": "ransomware detected on host"}
        )
        assert result is not None
        assert result["score"] >= 30
        assert "ransomware" in result["indicators"]
