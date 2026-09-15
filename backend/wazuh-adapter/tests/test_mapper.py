from app.services.mapper import aggregate_hits, build_alert, severity_for_level


def _hit(level, rule_id="1002", desc="my rule", agent="victim2", srcip="10.0.0.5"):
    return {
        "_id": f"doc-{level}-{rule_id}",
        "_source": {
            "timestamp": "2026-09-12T12:00:00.000Z",
            "agent": {"id": "003", "name": agent},
            "rule": {
                "id": rule_id,
                "level": level,
                "description": desc,
                "groups": ["linux", "mygroup"],
            },
            "data": {"srcip": srcip},
        },
    }


def test_severity_mapping():
    assert severity_for_level(15) == "critical"
    assert severity_for_level(13) == "critical"
    assert severity_for_level(10) == "high"
    assert severity_for_level(9) == "medium"
    assert severity_for_level(7) == "medium"
    assert severity_for_level(4) == "low"
    assert severity_for_level(2) == "info"


def test_aggregate_groups_by_rule_and_agent_and_filters_level():
    hits = [
        _hit(12, rule_id="a", agent="victim2"),
        _hit(12, rule_id="a", agent="victim2"),
        _hit(3, rule_id="b", agent="victim2"),
        _hit(12, rule_id="a", agent="attacker2"),
    ]
    groups = aggregate_hits(hits, min_level=7)
    assert len(groups) == 2
    by_agent = {g["agent_name"]: g for g in groups}
    assert by_agent["victim2"]["count"] == 2
    assert by_agent["attacker2"]["count"] == 1
    assert all(max(g["levels"]) >= 7 for g in groups)


def test_build_alert_payload_shape():
    g = aggregate_hits(
        [_hit(13, rule_id="x", desc="shellshock attempt", agent="victim2")], min_level=0
    )[0]
    payload = build_alert(g, window_seconds=60)
    assert payload["source"] == "wazuh"
    assert payload["severity"] == "critical"
    assert payload["user"] == "victim2"
    assert payload["source_ip"] == "10.0.0.5"
    assert payload["title"] == "shellshock attempt"
    assert payload["metadata"]["event_count"] == 1
    assert payload["metadata"]["rule_level"] == 13
    assert payload["event_count"] == 1
    assert "60s" in payload["message"]


def test_build_alert_no_srcip():
    hit = _hit(7, rule_id="y", desc="local event")
    hit["_source"]["data"] = {}
    g = aggregate_hits([hit], min_level=0)[0]
    payload = build_alert(g, window_seconds=60)
    assert payload["source_ip"] is None
    assert payload["severity"] == "medium"
