import json
import logging
import re
import threading
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import redis

from app.core.config import settings
from app.services.c2_detector import C2Detector
from app.services.enforcer import Enforcer

logger = logging.getLogger(__name__)

SEVERITY_POINTS = {
    "critical": 100,
    "high": 75,
    "medium": 50,
    "low": 25,
    "info": 10,
}

KILL_CHAIN_STAGES = {
    "reconnaissance": 1,
    "weaponization": 2,
    "delivery": 3,
    "exploitation": 4,
    "installation": 5,
    "command_and_control": 6,
    "actions_on_objectives": 7,
    "execution": 4.5,
}

MITRE_TECHNIQUE_NAMES = {
    "T1110": "Brute Force",
    "T1071": "Application Layer Protocol",
    "T1046": "Network Service Discovery",
    "T1059.001": "PowerShell",
    "T1566": "Phishing",
    "T1486": "Data Encrypted for Impact",
    "T1021": "Remote Services",
    "T1078": "Valid Accounts",
    "T1055": "Process Injection",
    "T1048": "Exfiltration Over Alternative Protocol",
    "T1087": "Account Discovery",
    "T1489": "Service Stop",
    "T1053": "Scheduled Task/Job",
    "T1059": "Command and Scripting Interpreter",
    "T1070": "Indicator Removal",
}


def _compile_rule_patterns(rule: dict[str, Any]) -> dict[str, Any]:
    rule = dict(rule)
    conditions = []
    for c in rule.get("conditions", []):
        c = dict(c)
        if "pattern" in c:
            c["_pattern_re"] = re.compile(c["pattern"], re.IGNORECASE)
        conditions.append(c)
    rule["conditions"] = conditions
    return rule


def _get_default_rules() -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = [
        {
            "name": "brute_force_ssh",
            "description": "Multiple SSH authentication failures from same source IP indicates brute force attempt",  # noqa: E501
            "severity": "high",
            "correlation_type": "threshold",
            "conditions": [
                {
                    "field": "message",
                    "pattern": ".*(failed|failure|invalid|denied).*(ssh|login|auth).*",
                },
                {"field": "level", "pattern": "(error|warning|critical)"},
            ],
            "time_window": 300,
            "threshold": 5,
            "required_fields": ["source_ip"],
            "kill_chain_stage": "exploitation",
            "mitre_techniques": ["T1110"],
            "tags": ["brute-force", "ssh", "authentication"],
        },
        {
            "name": "port_scan",
            "description": "Multiple connection attempts to different ports from same source indicates port scanning",  # noqa: E501
            "severity": "medium",
            "correlation_type": "threshold",
            "conditions": [
                {"field": "category", "pattern": "network"},
                {"field": "message", "pattern": ".*(connection|connect|syn|port).*"},
            ],
            "time_window": 60,
            "threshold": 10,
            "required_fields": ["source_ip"],
            "kill_chain_stage": "reconnaissance",
            "mitre_techniques": ["T1046"],
            "tags": ["reconnaissance", "port-scan", "network"],
        },
        {
            "name": "privilege_escalation",
            "description": "Privilege escalation indicators: sudo failures, setuid execution, root access attempts",  # noqa: E501
            "severity": "critical",
            "correlation_type": "sequence",
            "conditions": [
                {
                    "field": "message",
                    "pattern": ".*(sudo|setuid|privilege|escalat|root).*",
                    "order": 1,
                },
                {"field": "message", "pattern": ".*(fail|denied|error|unauthorized).*", "order": 2},
            ],
            "time_window": 600,
            "threshold": 3,
            "required_fields": ["user"],
            "kill_chain_stage": "exploitation",
            "mitre_techniques": ["T1055", "T1078"],
            "tags": ["privilege-escalation", "access"],
        },
        {
            "name": "data_exfiltration",
            "description": "Large data transfers or unusual outbound connections suggesting data exfiltration",  # noqa: E501
            "severity": "critical",
            "correlation_type": "aggregation",
            "conditions": [
                {"field": "message", "pattern": ".*(transfer|upload|send|outbound|egress).*"},
                {"field": "category", "pattern": "network"},
            ],
            "time_window": 3600,
            "threshold": 5,
            "required_fields": ["source_ip"],
            "kill_chain_stage": "actions_on_objectives",
            "mitre_techniques": ["T1048"],
            "tags": ["exfiltration", "data-loss", "network"],
        },
        {
            "name": "web_attack_chain",
            "description": "Sequence of web attacks: reconnaissance followed by exploitation attempts",  # noqa: E501
            "severity": "high",
            "correlation_type": "sequence",
            "conditions": [
                {"field": "message", "pattern": ".*(scan|probe|enumerat|discover).*", "order": 1},
                {"field": "message", "pattern": ".*(inject|xss|exploit|shell|exec).*", "order": 2},
            ],
            "time_window": 1800,
            "threshold": 2,
            "required_fields": ["source_ip"],
            "kill_chain_stage": "delivery",
            "mitre_techniques": ["T1071", "T1059.001"],
            "tags": ["web-attack", "injection", "exploitation"],
        },
        {
            "name": "malware_indicators",
            "description": "Malware behavior indicators: suspicious processes, registry changes, file downloads",  # noqa: E501
            "severity": "critical",
            "correlation_type": "threshold",
            "conditions": [
                {
                    "field": "message",
                    "pattern": ".*(malware|virus|trojan|ransomware|backdoor|keylog|rootkit).*",
                },
                {"field": "level", "pattern": "(critical|error|warning)"},
            ],
            "time_window": 300,
            "threshold": 2,
            "required_fields": [],
            "kill_chain_stage": "installation",
            "mitre_techniques": ["T1059", "T1070", "T1053"],
            "tags": ["malware", "infection"],
        },
        {
            "name": "account_compromise",
            "description": "Account compromise indicators: login from unusual location, privilege changes, lateral movement",  # noqa: E501
            "severity": "high",
            "correlation_type": "sequence",
            "conditions": [
                {"field": "message", "pattern": ".*(login|auth|session).*", "order": 1},
                {
                    "field": "message",
                    "pattern": ".*(privilege|role|permission|escalat).*",
                    "order": 2,
                },
            ],
            "time_window": 1800,
            "threshold": 3,
            "required_fields": ["user"],
            "kill_chain_stage": "exploitation",
            "mitre_techniques": ["T1078"],
            "tags": ["account-compromise", "lateral-movement"],
        },
        {
            "name": "lateral_movement",
            "description": "Lateral movement indicators: multiple internal connections, remote execution, credential reuse",  # noqa: E501
            "severity": "high",
            "correlation_type": "threshold",
            "conditions": [
                {"field": "message", "pattern": ".*(rdp|ssh|winrm|psremoting|wmi|psexec).*"},
                {"field": "category", "pattern": "(network|authentication)"},
            ],
            "time_window": 600,
            "threshold": 5,
            "required_fields": ["source_ip"],
            "kill_chain_stage": "command_and_control",
            "mitre_techniques": ["T1021"],
            "tags": ["lateral-movement", "network"],
        },
        {
            "name": "service_disruption",
            "description": "Service disruption indicators: service crashes, restarts, resource exhaustion",  # noqa: E501
            "severity": "medium",
            "correlation_type": "aggregation",
            "conditions": [
                {
                    "field": "message",
                    "pattern": ".*(crash|restart|timeout|unavailable|exhaust|overload).*",
                },
                {"field": "level", "pattern": "(critical|error|warning)"},
            ],
            "time_window": 600,
            "threshold": 5,
            "required_fields": [],
            "kill_chain_stage": "actions_on_objectives",
            "mitre_techniques": ["T1489"],
            "tags": ["availability", "dos", "disruption"],
        },
        {
            "name": "suspicious_process",
            "description": "Suspicious process execution: encoded commands, temporary directories, unusual parents",  # noqa: E501
            "severity": "medium",
            "correlation_type": "threshold",
            "conditions": [
                {
                    "field": "message",
                    "pattern": ".*(powershell|cmd|wscript|cscript|mshta|rundll32).*",
                },
                {"field": "message", "pattern": ".*(encoded|base64|temp|tmp|appdata).*"},
            ],
            "time_window": 300,
            "threshold": 3,
            "required_fields": [],
            "kill_chain_stage": "execution",
            "mitre_techniques": ["T1059"],
            "tags": ["suspicious-process", "execution"],
        },
        {
            "name": "c2_beaconing",
            "description": "C2 beaconing detected: periodic check-ins to external endpoint with low-jitter intervals",  # noqa: E501
            "severity": "critical",
            "correlation_type": "threshold",
            "conditions": [
                {
                    "field": "message",
                    "pattern": ".*(beaconing|c2_infrastructure|low_jitter|moderate_jitter).*",
                },
            ],
            "time_window": 3600,
            "threshold": 1,
            "required_fields": ["source_ip"],
            "kill_chain_stage": "command_and_control",
            "mitre_techniques": ["T1071", "T1572"],
            "tags": ["c2", "beaconing", "command-and-control", "preemptive"],
        },
        {
            "name": "dga_detection",
            "description": "Domain Generation Algorithm (DGA) detected: algorithmically generated domain name suggesting C2 communication",  # noqa: E501
            "severity": "high",
            "correlation_type": "pattern",
            "conditions": [
                {
                    "field": "message",
                    "pattern": ".*(dga|algorithmically.generated|domain_generation).*",
                },
            ],
            "required_fields": [],
            "kill_chain_stage": "command_and_control",
            "mitre_techniques": ["T1568", "T1071"],
            "tags": ["dga", "c2", "command-and-control", "preemptive"],
        },
        {
            "name": "c2_framework_signature",
            "description": "Known C2 framework signature matched: Cobalt Strike, Metasploit, Sliver, Havoc, or similar",  # noqa: E501
            "severity": "critical",
            "correlation_type": "pattern",
            "conditions": [
                {
                    "field": "message",
                    "pattern": ".*(cobalt.strike|metasploit|sliver|havoc|bruteratel|nighthawk).*",
                },
            ],
            "required_fields": [],
            "kill_chain_stage": "command_and_control",
            "mitre_techniques": ["T1587", "T1588"],
            "tags": ["c2", "framework", "preemptive"],
        },
    ]
    return [_compile_rule_patterns(r) for r in rules]


class StateTracker:
    def __init__(self):
        self._sessions: dict[str, dict[str, Any]] = {}
        self._lock = threading.RLock()

    def start_session(self, session_id: str, metadata: dict | None = None):
        with self._lock:
            self._sessions[session_id] = {
                "events": [],
                "start_time": datetime.now(UTC),
                "metadata": metadata or {},
            }

    def add_event(self, session_id: str, event: dict[str, Any]):
        with self._lock:
            if session_id not in self._sessions:
                self.start_session(session_id)
            self._sessions[session_id]["events"].append(
                {
                    **event,
                    "timestamp": event.get("timestamp", datetime.now(UTC).isoformat()),
                }
            )

    def get_session(self, session_id: str) -> dict[str, Any] | None:
        with self._lock:
            return self._sessions.get(session_id)

    def close_session(self, session_id: str) -> dict[str, Any] | None:
        with self._lock:
            return self._sessions.pop(session_id, None)

    def cleanup_old_sessions(self, max_age_hours: int = 24):
        cutoff = datetime.now(UTC) - timedelta(hours=max_age_hours)
        with self._lock:
            expired = [
                sid for sid, session in self._sessions.items() if session["start_time"] < cutoff
            ]
            for sid in expired:
                del self._sessions[sid]


class CorrelationEngine:
    def __init__(self, config: dict | None = None):
        self.config = config or {}
        self.rules: list[dict[str, Any]] = []
        self._event_buffer: dict[str, list] = defaultdict(list)
        self._lock = threading.RLock()
        self._cleanup_counter = 0
        self.state_tracker = StateTracker()
        self._redis_client: redis.Redis | None = None
        self._pubsub_thread: threading.Thread | None = None
        self._running = False
        self._enricher = None
        self._c2_detector = C2Detector()
        self._enforcer = Enforcer()
        self._load_default_rules()
        if self.config.get("custom_rules"):
            self.rules.extend(self.config["custom_rules"])

    def _load_default_rules(self):
        for rule_data in _get_default_rules():
            self.rules.append(rule_data)

    def _get_redis(self) -> redis.Redis:
        if self._redis_client is None:
            self._redis_client = redis.from_url(settings.REDIS_URL, decode_responses=True)
        return self._redis_client

    def start_redis_listener(self, enricher=None):
        self._running = True
        self._enricher = enricher
        self._pubsub_thread = threading.Thread(target=self._listen_events, daemon=True)
        self._pubsub_thread.start()
        logger.info(
            "Correlation engine started - listening for events on Redis channel: %s",
            settings.CORRELATION_CHANNEL,
        )

    def stop_redis_listener(self):
        self._running = False
        if self._pubsub_thread:
            self._pubsub_thread.join(timeout=5)
        logger.info("Correlation engine stopped")

    def _listen_events(self):
        r = self._get_redis()
        pubsub = r.pubsub()
        pubsub.subscribe(settings.CORRELATION_CHANNEL)
        for message in pubsub.listen():
            if not self._running:
                break
            if message["type"] == "message":
                try:
                    event_data = json.loads(message["data"])
                    self.process_event(event_data)
                except Exception as e:
                    logger.error("Error processing event from Redis: %s", e)

    def process_event(self, event: dict[str, Any]) -> list[dict[str, Any]]:
        if self._enricher and settings.ENABLE_ENRICHMENT:
            try:
                event = self._enricher.enrich(event)
            except Exception as e:
                logger.warning("Enrichment failed: %s", e)
        alerts = self.analyze([event])
        if alerts:
            redis_client = self._get_redis()
            for alert in alerts:
                redis_client.publish(settings.ALERT_CHANNEL, json.dumps(alert))
        return alerts

    def analyze(self, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        all_alerts = []
        for event in events:
            event_ts = self._parse_timestamp(event.get("timestamp"))

            self._c2_detector.record_event(event.get("source_ip") or event.get("src_ip"))
            c2_result = self._c2_detector.analyze_event(event)
            if c2_result:
                c2_alert = {
                    "rule_name": (
                        "c2_beaconing"
                        if c2_result.get("beacon_count", 0) >= 3
                        else "c2_infrastructure"
                    ),
                    "rule_description": "Preemptive C2 infrastructure detection",
                    "title": (
                        "C2 Beaconing"
                        if c2_result.get("beacon_count", 0) >= 3
                        else "C2 Infrastructure"
                    ),
                    "severity": "critical" if c2_result.get("auto_escalate") else "high",
                    "message": "C2 infrastructure detected: "
                    + "; ".join(c2_result.get("indicators", [])),
                    "attack_phase": "Command And Control",
                    "kill_chain_stage": "command_and_control",
                    "source": "correlation",
                    "source_ip": event.get("source_ip") or event.get("src_ip"),
                    "risk_score": c2_result.get("risk_score", 50),
                    "confidence": c2_result.get("confidence", 0.5),
                    "matched_events": [event],
                    "mitre_techniques": ["T1071", "T1572"],
                    "tags": ["c2", "preemptive", "command-and-control"],
                    "timestamp": datetime.now(UTC).isoformat(),
                    "c2_details": c2_result,
                }
                all_alerts.append(c2_alert)

            with self._lock:
                for rule in self.rules:
                    if not rule.get("is_enabled", True):
                        continue
                    matched = self._check_rule(rule, event, event_ts)
                    if matched:
                        alert = self._create_alert(rule, [event])
                        all_alerts.append(alert)

        for alert in all_alerts:
            try:
                self._enforcer.evaluate_alert(alert)
            except Exception:
                logger.exception("Enforcement failed for alert")

        return all_alerts

    def _check_rule(self, rule: dict[str, Any], event: dict[str, Any], event_ts: datetime) -> bool:
        corr_type = rule.get("correlation_type", "threshold")
        if corr_type == "threshold":
            return self._check_threshold_rule(rule, event, event_ts)
        elif corr_type == "sequence":
            return self._check_sequence_rule(rule, event, event_ts)
        elif corr_type == "aggregation":
            return self._check_aggregation_rule(rule, event, event_ts)
        elif corr_type == "pattern":
            return self._match_conditions(rule.get("conditions", []), event)
        return False

    def _prune_buffer(self, rule_key: str, cutoff: datetime):
        buf = self._event_buffer[rule_key]
        while buf and self._parse_timestamp(buf[0].get("timestamp")) <= cutoff:
            buf.pop(0)

    def _check_threshold_rule(self, rule: dict, event: dict, event_ts: datetime) -> bool:
        conditions = rule.get("conditions", [])
        if not self._match_conditions(conditions, event):
            return False
        rule_key = f"{rule['name']}:{event.get('source_ip', 'global')}"
        time_window = rule.get("time_window", settings.DEFAULT_TIME_WINDOW)
        threshold = rule.get("threshold", settings.DEFAULT_THRESHOLD)
        with self._lock:
            cutoff = event_ts - timedelta(seconds=time_window)
            self._prune_buffer(rule_key, cutoff)
            self._event_buffer[rule_key].append(event)
            self._cleanup_counter += 1
            if self._cleanup_counter >= 100:
                self._cleanup_counter = 0
                self._prune_all_buffers()
            return len(self._event_buffer[rule_key]) >= cast(int, threshold)

    def _prune_all_buffers(self):
        now = datetime.now(UTC)
        for key in list(self._event_buffer.keys()):
            self._prune_buffer(key, now - timedelta(hours=1))

    def _check_sequence_rule(self, rule: dict, event: dict, event_ts: datetime) -> bool:
        conditions = rule.get("conditions", [])
        ordered = sorted(conditions, key=lambda c: c.get("order", 0))
        rule_key = f"seq:{rule['name']}:{event.get('source_ip', 'global')}"
        with self._lock:
            sequence_state = self.state_tracker.get_session(rule_key)
            if sequence_state is None:
                self.state_tracker.start_session(rule_key, {"rule": rule["name"]})
                sequence_state = self.state_tracker.get_session(rule_key)
            assert sequence_state is not None
            current_step = len(sequence_state["events"])
            if current_step < len(ordered):
                next_condition = ordered[current_step]
                if self._match_condition(next_condition, event):
                    self.state_tracker.add_event(rule_key, event)
                    session = self.state_tracker.get_session(rule_key)
                    assert session is not None
                    if len(session["events"]) >= len(ordered):
                        self.state_tracker.close_session(rule_key)
                        return True
            else:
                self.state_tracker.close_session(rule_key)
        return False

    def _check_aggregation_rule(self, rule: dict, event: dict, event_ts: datetime) -> bool:
        conditions = rule.get("conditions", [])
        if not self._match_conditions(conditions, event):
            return False
        rule_key = f"agg:{rule['name']}:{event.get('source_ip', 'global')}"
        time_window = rule.get("time_window", settings.DEFAULT_TIME_WINDOW)
        threshold = rule.get("threshold", settings.DEFAULT_THRESHOLD)
        with self._lock:
            cutoff = event_ts - timedelta(seconds=time_window)
            self._prune_buffer(rule_key, cutoff)
            self._event_buffer[rule_key].append(event)
            return len(self._event_buffer[rule_key]) >= cast(int, threshold)

    def _match_conditions(self, conditions: list[dict], event: dict) -> bool:
        return any(self._match_condition(c, event) for c in conditions)

    def _match_condition(self, condition: dict, event: dict) -> bool:
        field = condition.get("field", "message")
        value = self._get_field_value(field, event)
        if value is None:
            return False
        pattern_re = condition.get("_pattern_re")
        if pattern_re:
            return bool(pattern_re.search(str(value)))
        return False

    def _get_field_value(self, field: str, event: dict) -> Any:
        if "." in field:
            parts = field.split(".")
            value: Any = event
            for part in parts:
                if isinstance(value, dict):
                    value = value.get(part)
                else:
                    return None
            return value
        return event.get(field)

    def _create_alert(self, rule: dict, matched_events: list[dict]) -> dict[str, Any]:
        severity = rule.get("severity", "medium")
        risk_score = self._calculate_risk_score(severity, len(matched_events))
        confidence = min(len(matched_events) / max(rule.get("threshold", 1), 1), 1.0)
        kill_chain = rule.get("kill_chain_stage", "unknown")
        latest = matched_events[-1] if matched_events else {}
        return {
            "rule_name": rule["name"],
            "rule_description": rule.get("description", ""),
            "title": rule["name"].replace("_", " ").title(),
            "severity": severity,
            "message": f"Correlation rule '{rule['name']}' triggered: {rule.get('description', '')}",  # noqa: E501
            "attack_phase": kill_chain.replace("_", " ").title(),
            "kill_chain_stage": kill_chain,
            "source": "correlation",
            "source_ip": latest.get("source_ip") or latest.get("src_ip"),
            "risk_score": risk_score,
            "confidence": round(confidence, 2),
            "matched_events": matched_events,
            "mitre_techniques": rule.get("mitre_techniques", []),
            "tags": rule.get("tags", []),
            "timestamp": datetime.now(UTC).isoformat(),
        }

    def _calculate_risk_score(self, severity: str, event_count: int) -> float:
        base_score = SEVERITY_POINTS.get(severity, 50)
        multiplier = min(1.0 + (event_count - 1) * 0.1, 2.0)
        return round(base_score * multiplier, 1)

    @staticmethod
    def _parse_timestamp(ts) -> datetime:
        if isinstance(ts, datetime):
            return ts
        if isinstance(ts, str):
            try:
                return datetime.fromisoformat(ts)
            except (ValueError, TypeError):
                pass
        return datetime.now(UTC)

    def get_statistics(self) -> dict[str, Any]:
        return {
            "total_rules": len(self.rules),
            "enabled_rules": sum(1 for r in self.rules if r.get("is_enabled", True)),
            "rules_by_type": defaultdict(
                int, {r.get("correlation_type", "threshold"): 1 for r in self.rules}
            ),
            "rules_by_severity": defaultdict(
                int, {r.get("severity", "medium"): 1 for r in self.rules}
            ),
            "buffered_events": sum(len(v) for v in self._event_buffer.values()),
            "active_sessions": len(self.state_tracker._sessions),
        }

    def enable_rule(self, rule_name: str) -> bool:
        for rule in self.rules:
            if rule["name"] == rule_name:
                rule["is_enabled"] = True
                return True
        return False

    def disable_rule(self, rule_name: str) -> bool:
        for rule in self.rules:
            if rule["name"] == rule_name:
                rule["is_enabled"] = False
                return True
        return False

    def clear_buffer(self):
        with self._lock:
            self._event_buffer.clear()


engine = CorrelationEngine()
