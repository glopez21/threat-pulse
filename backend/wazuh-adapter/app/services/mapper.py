"""Wazuh rule level -> ThreatPulse severity mapping and alert payload builder."""

__all__ = ["severity_for_level", "build_alert", "aggregate_hits"]


def severity_for_level(level: int) -> str:
    """Map a Wazuh rule.level (0-15) onto ThreatPulse severities."""
    if level >= 13:
        return "critical"
    if level >= 10:
        return "high"
    if level >= 7:
        return "medium"
    if level >= 4:
        return "low"
    return "info"


def aggregate_hits(hits, min_level: int = 0):
    """
    Collapse raw indexer hits into per-(rule, agent) groups.

    Each emitted group carries the counts/context that the collector feeds into
    a single ThreatPulse alert, letting the alerting-service dedupe repeatedly
    firing rules within its dedupe window.
    """
    groups: dict[tuple[str, str], dict] = {}
    order: list[tuple[str, str]] = []
    for hit in hits:
        src = hit.get("_source") or {}
        rule = src.get("rule") or {}
        agent = src.get("agent") or {}
        data = src.get("data") or {}

        rule_id = rule.get("id")
        desc = rule.get("description") or "wazuh detection"
        level = int(rule.get("level") or 0)
        agent_name = agent.get("name") or "unknown"

        key = (str(rule_id or "unknown"), agent_name)
        if key not in groups:
            groups[key] = {
                "rule_id": rule_id,
                "title": desc,
                "rule_groups": list(rule.get("groups") or []),
                "mitre": list(rule.get("mitre") or []),
                "agent_id": agent.get("id"),
                "agent_name": agent_name,
                "count": 0,
                "levels": [],
                "srcips": [],
                "alert_ids": [],
                "last_timestamp": None,
            }
            order.append(key)
        g = groups[key]
        g["count"] += 1
        g["levels"].append(level)
        srcip = data.get("srcip")
        if srcip:
            g["srcips"].append(srcip)
        g["alert_ids"].append(hit.get("_id"))
        ts = src.get("timestamp")
        if ts and (g["last_timestamp"] is None or ts > g["last_timestamp"]):
            g["last_timestamp"] = ts
    return [groups[k] for k in order if max(groups[k]["levels"]) >= min_level]


def build_alert(group: dict, window_seconds: int) -> dict:
    """Build the Redis alert:new payload ThreatPulse's subscriber understands."""
    max_level = max(group["levels"])
    srcips = [s for s in group["srcips"]]

    metadata = {
        "rule_id": group.get("rule_id"),
        "rule_level": max_level,
        "rule_groups": group.get("rule_groups"),
        "mitre": group.get("mitre"),
        "agent_id": group.get("agent_id"),
        "agent_name": group.get("agent_name"),
        "event_count": group["count"],
        "wazuh_alert_ids": group.get("alert_ids")[:50],
        "collection_window_seconds": window_seconds,
    }

    message = (
        f"{group['title']} | {group['count']}x in {window_seconds}s"
        f" | wazuh level {max_level} on {group['agent_name']}"
    )

    return {
        "title": group["title"][:120],
        "message": message,
        "severity": severity_for_level(max_level),
        "source": "wazuh",
        "source_ip": srcips[0] if srcips else None,
        "user": group.get("agent_name"),
        "metadata": metadata,
        "event_count": group["count"],
    }
