"""Normalizer tests: schema shape, topic-per-source, dims, entity fallback."""

from app.services.normalizer import KIND_BY_CHANNEL, _dims, _first, normalize, topic_for


def test_topic_for_maps_every_channel():
    assert topic_for("alert:new") == "tp.sidebus.alert"
    assert topic_for("correlation:alerts") == "tp.sidebus.correlation"
    assert topic_for("threatintel:hits") == "tp.sidebus.threatintel"
    assert topic_for("ueba:alerts") == "tp.sidebus.ueba"
    assert topic_for("unknown:channel") == "tp.sidebus.misc"


def test_topic_for_respects_prefix():
    assert topic_for("alert:new", prefix="bus") == "bus.alert"


def test_normalize_alert_payload(wazuh_payload):
    event = normalize("alert:new", wazuh_payload)
    assert set(event) >= {"timestamp", "source", "kind", "entity", "dims", "channel", "payload"}
    assert event["source"] == "wazuh"
    assert event["kind"] == "alert"
    assert event["entity"] == "victim3"
    assert event["timestamp"].endswith("Z") or "+00:00" in event["timestamp"]


def test_normalize_dims_onehot(wazuh_payload):
    dims = normalize("alert:new", wazuh_payload)["dims"]
    assert dims["sev_high"] == 1
    assert dims["sev_critical"] == 0
    assert dims["severity"] == "high"
    assert dims["rule_level"] == 10
    assert dims["event_count"] == 5
    assert dims["has_srcip"] == 1


def test_normalize_correlation_event():
    payload = {"title": "burst", "severity": "critical", "source_ip": "10.0.0.9"}
    event = normalize("correlation:alerts", payload)
    assert event["kind"] == "correlation"
    assert event["source"] == "correlation"
    assert event["entity"] == "10.0.0.9"
    assert event["dims"]["sev_critical"] == 1
    assert event["dims"]["has_srcip"] == 1


def test_normalize_from_bytes_json():
    raw = b'{"title":"x","severity":5,"user":"agent-006"}'
    event = normalize("alert:new", raw)
    assert event["kind"] == "alert"
    assert event["entity"] == "agent-006"
    assert event["dims"]["severity"] == "5"


def test_normalize_malformed_json_stays_on_lane():
    event = normalize("alert:new", "not-json{{{")
    assert event["kind"] == "alert"
    assert event["entity"] is None
    assert event["dims"]["sev_info"] == 1
    assert "payload" not in event


def test_entity_fallback_order():
    payload = {"agent_name": "a", "user": "b", "source_ip": "1.2.3.4", "title": "t"}
    assert _first(None, "", payload.get("user"), payload.get("source_ip")) == "b"
    assert _dims(payload)["has_user"] == 1
    assert KIND_BY_CHANNEL["threatintel:hits"] == "threatintel"
    assert KIND_BY_CHANNEL["ueba:alerts"] == "ueba"
