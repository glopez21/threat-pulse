"""
Unit tests for the inbound Augur webhook receiver.
"""

from app.api.v1.webhooks import classify_augur_payload


class TestClassifyAugurPayload:
    def test_lifecycle_callback(self):
        assert (
            classify_augur_payload({"alert_id": 159110, "event": "accepted", "case_id": "x"})
            == "lifecycle"
        )

    def test_event_echo(self):
        assert (
            classify_augur_payload(
                {
                    "id": "85bd3b6e-6ad5-4bf8-af8f-fe18b013a2ac",
                    "event_type": "threatpulse_alert",
                    "severity": "medium",
                    "source": "threatpulse",
                }
            )
            == "echo"
        )

    def test_unknown(self):
        assert classify_augur_payload({"foo": "bar"}) == "unknown"

    def test_missing_alert_id_is_not_lifecycle(self):
        payload = {"event": "accepted", "case_id": "x"}
        assert classify_augur_payload(payload) == "unknown"

    def test_escalation_event_echo(self):
        assert (
            classify_augur_payload({"event_type": "threatpulse_escalation", "severity": "high"})
            == "echo"
        )

    def test_case_callback_is_lifecycle_even_with_event_type(self):
        payload = {
            "alert_id": 159110,
            "event": "accepted",
            "case_id": "x",
            "event_type": "threatpulse_case_callback",
            "severity": "high",
        }
        assert classify_augur_payload(payload) == "lifecycle"
