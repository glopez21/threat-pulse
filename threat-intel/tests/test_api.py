"""Tests for threat-intel FastAPI app."""

from datetime import datetime

from fastapi.testclient import TestClient

from app.main import app, ThreatIntelEntry, PaginatedResponse, ThreatType

client = TestClient(app)


class TestHealth:
    def test_health_endpoint(self):
        resp = client.get("/health")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "healthy"
        assert data["service"] == "threat-intel"


class TestListEntries:
    def test_list_all(self):
        resp = client.get("/api/threatintel/entries")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total"] == 3
        assert len(data["data"]) == 3
        assert data["page"] == 1
        assert data["total_pages"] == 1

    def test_pagination(self):
        resp = client.get("/api/threatintel/entries?per_page=1")
        assert resp.status_code == 200
        data = resp.json()
        assert len(data["data"]) == 1
        assert data["total_pages"] == 3

    def test_filter_by_type(self):
        resp = client.get("/api/threatintel/entries?type=ip")
        assert resp.status_code == 200
        data = resp.json()
        assert all(e["type"] == "ip" for e in data["data"])

    def test_filter_by_domain(self):
        resp = client.get("/api/threatintel/entries?type=domain")
        assert resp.status_code == 200
        data = resp.json()
        assert all(e["type"] == "domain" for e in data["data"])

    def test_filter_by_hash(self):
        resp = client.get("/api/threatintel/entries?type=hash")
        assert resp.status_code == 200
        data = resp.json()
        assert all(e["type"] == "hash" for e in data["data"])

    def test_search(self):
        resp = client.get("/api/threatintel/entries?search=malicious")
        assert resp.status_code == 200
        data = resp.json()
        assert len(data["data"]) == 1
        assert data["data"][0]["value"] == "malicious-example.com"

    def test_search_no_results(self):
        resp = client.get("/api/threatintel/entries?search=nonexistent")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total"] == 0


class TestLookup:
    def test_lookup_ip_found(self):
        resp = client.get("/api/threatintel/lookup/192.168.1.100")
        assert resp.status_code == 200
        data = resp.json()
        assert data["value"] == "192.168.1.100"
        assert data["type"] == "ip"

    def test_lookup_domain_found(self):
        resp = client.get("/api/threatintel/lookup/malicious-example.com")
        assert resp.status_code == 200
        data = resp.json()
        assert data["type"] == "domain"

    def test_lookup_hash_found(self):
        resp = client.get("/api/threatintel/lookup/a1b2c3d4e5f67890abcdef")
        assert resp.status_code == 200
        data = resp.json()
        assert data["type"] == "hash"

    def test_lookup_not_found(self):
        resp = client.get("/api/threatintel/lookup/1.2.3.4")
        assert resp.status_code == 404


class TestEnrich:
    def test_enrich_endpoint(self):
        resp = client.get("/api/threatintel/enrich/8.8.8.8")
        assert resp.status_code == 200
        data = resp.json()
        assert data["value"] == "8.8.8.8"

    def test_enrich_familiar(self):
        resp = client.get("/api/threatintel/enrich/192.168.1.100")
        assert resp.status_code == 200


class TestNotify:
    def test_notify_adds_entry(self):
        resp = client.post(
            "/api/threatintel/notify",
            json={
                "type": "ip",
                "value": "5.6.7.8",
                "threat_type": "Scanner",
                "confidence": 50,
                "source": "Test",
                "last_seen": datetime.now().isoformat(),
            },
        )
        assert resp.status_code == 200
        assert resp.json()["status"] == "registered"

    def test_verify_newly_registered(self):
        resp = client.get("/api/threatintel/lookup/5.6.7.8")
        assert resp.status_code == 200
        assert resp.json()["value"] == "5.6.7.8"

    def test_notify_missing_fields(self):
        resp = client.post("/api/threatintel/notify", json={"value": "incomplete"})
        assert resp.status_code == 200


class TestStats:
    def test_stats_structure(self):
        resp = client.get("/api/threatintel/stats")
        assert resp.status_code == 200
        data = resp.json()
        assert "total_entries" in data
        assert "by_type" in data
        assert "by_source" in data

    def test_stats_counts(self):
        resp = client.get("/api/threatintel/stats")
        data = resp.json()
        assert data["total_entries"] >= 3
        assert "ip" in data["by_type"]


class TestWebhooks:
    def test_register_webhook(self):
        resp = client.post(
            "/api/threatintel/webhooks",
            json={
                "name": "test-webhook",
                "url": "http://example.com/hook",
                "events": ["threat_detected"],
            },
        )
        assert resp.status_code == 200

    def test_list_webhooks(self):
        resp = client.get("/api/threatintel/webhooks")
        assert resp.status_code == 200
        assert "webhooks" in resp.json()

    def test_delete_webhook(self):
        resp = client.delete("/api/threatintel/webhooks/test-webhook")
        assert resp.status_code == 200

    def test_delete_unknown_webhook(self):
        resp = client.delete("/api/threatintel/webhooks/nonexistent")
        assert resp.status_code == 404


class TestPaginationSchema:
    def test_paginated_response(self):
        entry = ThreatIntelEntry(
            id="1",
            type=ThreatType.ip,
            value="10.0.0.1",
            threat_type="C2",
            confidence=90,
            source="MISP",
            first_seen=datetime.now(),
            last_seen=datetime.now(),
            tags=["malware"],
        )
        resp = PaginatedResponse(
            data=[entry],
            total=1,
            page=1,
            per_page=10,
            total_pages=1,
        )
        assert len(resp.data) == 1
        assert resp.total == 1
