import hashlib
import hmac
import json
from datetime import datetime
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.core.config import settings


@pytest.fixture
def client():
    return TestClient(app)


@pytest.fixture
def db_session():
    return MagicMock()


def _make_signature(body: bytes, secret: str) -> str:
    return hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


class TestVerifySignature:
    @patch.object(settings, "WEBHOOK_SECRET", "test-secret")
    def test_valid_signature(self):
        body = b'{"message":"test"}'
        sig = _make_signature(body, "test-secret")
        from app.api.v1.webhooks import _verify_signature
        assert _verify_signature(body, sig) is True

    @patch.object(settings, "WEBHOOK_SECRET", "test-secret")
    def test_invalid_signature(self):
        body = b'{"message":"test"}'
        from app.api.v1.webhooks import _verify_signature
        assert _verify_signature(body, "bad-signature") is False

    @patch.object(settings, "WEBHOOK_SECRET", "test-secret")
    def test_missing_signature(self):
        body = b'{"message":"test"}'
        from app.api.v1.webhooks import _verify_signature
        assert _verify_signature(body, "") is False


class TestParseTimestamp:
    def test_iso_format(self):
        from app.api.v1.webhooks import _parse_timestamp
        result = _parse_timestamp("2026-04-22T10:30:00Z")
        assert result is not None
        assert result.year == 2026 and result.month == 4 and result.day == 22

    def test_iso_format_with_offset(self):
        from app.api.v1.webhooks import _parse_timestamp
        result = _parse_timestamp("2026-04-22T10:30:00+00:00")
        assert result is not None

    def test_invalid_format(self):
        from app.api.v1.webhooks import _parse_timestamp
        result = _parse_timestamp("not-a-date")
        assert result is None

    def test_none(self):
        from app.api.v1.webhooks import _parse_timestamp
        result = _parse_timestamp(None)
        assert result is None


class TestReceiveWebhook:
    @patch("app.api.v1.webhooks._process_log_entry")
    @patch("app.api.v1.webhooks.get_db")
    def test_valid_webhook(self, mock_get_db, mock_process, client):
        mock_db = MagicMock()
        mock_get_db.return_value = MagicMock(return_value=mock_db)
        mock_log = MagicMock()
        mock_log.id = 123
        mock_process.return_value = mock_log

        payload = {"message": "Test event", "level": "warning", "source": "test"}
        body = json.dumps(payload).encode()

        response = client.post(
            "/api/v1/webhooks",
            content=body,
            headers={
                "Content-Type": "application/json",
                "X-Webhook-Source": "test-connector",
                "X-Webhook-Event": "alert",
            },
        )

        assert response.status_code == 202
        data = response.json()
        assert data["status"] == "accepted"
        assert data["log_id"] == 123
        assert data["source"] == "test-connector"

    @patch("app.api.v1.webhooks._process_log_entry")
    @patch("app.api.v1.webhooks.get_db")
    def test_invalid_json(self, mock_get_db, mock_process, client):
        mock_get_db.return_value = MagicMock()

        response = client.post(
            "/api/v1/webhooks",
            content=b"not valid json",
            headers={
                "Content-Type": "application/json",
                "X-Webhook-Source": "test",
                "X-Webhook-Event": "log",
            },
        )

        assert response.status_code == 400

    @patch("app.api.v1.webhooks._verify_signature")
    @patch("app.api.v1.webhooks.get_db")
    def test_invalid_signature_rejected(self, mock_get_db, mock_verify, client):
        mock_verify.return_value = False
        mock_get_db.return_value = MagicMock()

        response = client.post(
            "/api/v1/webhooks",
            content=b'{"message":"test"}',
            headers={
                "Content-Type": "application/json",
                "X-Webhook-Source": "test",
                "X-Webhook-Event": "log",
                "X-Webhook-Signature": "bad",
            },
        )

        assert response.status_code == 401