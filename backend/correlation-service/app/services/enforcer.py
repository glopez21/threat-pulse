"""Automated enforcement triggers for correlation alerts.

Maps high-severity and critical alerts to SOAR actions:
  - IP block (iptables / API)
  - Container isolation (Docker network disconnect)
  - Session termination (kill process by PID)
  - Webhook dispatch (Slack, Teams, generic)
"""

import logging
import subprocess
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from app.core.config import settings

logger = logging.getLogger(__name__)


@dataclass
class EnforcementAction:
    action_type: str
    target: str
    reason: str
    severity: str
    source_alert_id: str | None = None
    executed_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    success: bool = False
    error: str | None = None


ACTION_BLOCK_IP = "block_ip"
ACTION_ISOLATE_CONTAINER = "isolate_container"
ACTION_KILL_PROCESS = "kill_process"
ACTION_SEND_WEBHOOK = "send_webhook"
ACTION_DISABLE_USER = "disable_user"

ENFORCEMENT_RULES: list[dict[str, Any]] = [
    {
        "alert_rule_names": ["c2_beaconing", "c2_framework_signature"],
        "actions": [ACTION_BLOCK_IP, ACTION_SEND_WEBHOOK],
        "min_severity": "high",
        "cooldown_seconds": 300,
    },
    {
        "alert_rule_names": ["dga_detection"],
        "actions": [ACTION_BLOCK_IP, ACTION_SEND_WEBHOOK],
        "min_severity": "medium",
        "cooldown_seconds": 600,
    },
    {
        "alert_rule_names": ["brute_force_ssh", "port_scan"],
        "actions": [ACTION_BLOCK_IP],
        "min_severity": "medium",
        "cooldown_seconds": 900,
    },
    {
        "alert_rule_names": ["malware_detected"],
        "actions": [ACTION_ISOLATE_CONTAINER, ACTION_SEND_WEBHOOK],
        "min_severity": "high",
        "cooldown_seconds": 120,
    },
    {
        "alert_rule_names": ["suspicious_process"],
        "actions": [ACTION_KILL_PROCESS, ACTION_SEND_WEBHOOK],
        "min_severity": "high",
        "cooldown_seconds": 120,
    },
]


class ActionExecutor(ABC):
    @abstractmethod
    def execute(self, target: str, reason: str) -> EnforcementAction: ...


class BlockIpExecutor(ActionExecutor):
    def execute(self, target: str, reason: str) -> EnforcementAction:
        action = EnforcementAction(
            action_type=ACTION_BLOCK_IP,
            target=target,
            reason=reason,
            severity="high",
        )
        try:
            result = subprocess.run(
                [
                    "iptables",
                    "-A",
                    "INPUT",
                    "-s",
                    target,
                    "-j",
                    "DROP",
                    "-m",
                    "comment",
                    "--comment",
                    f"ThreatPulse: {reason[:50]}",
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            action.success = result.returncode == 0
            if not action.success:
                action.error = result.stderr.strip()
        except FileNotFoundError:
            action.error = "iptables not available"
        except subprocess.TimeoutExpired:
            action.error = "iptables timeout"
        return action


class IsolateContainerExecutor(ActionExecutor):
    def execute(self, target: str, reason: str) -> EnforcementAction:
        action = EnforcementAction(
            action_type=ACTION_ISOLATE_CONTAINER,
            target=target,
            reason=reason,
            severity="critical",
        )
        try:
            result = subprocess.run(
                ["docker", "network", "disconnect", "threatpulse-net", target],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if result.returncode != 0:
                result = subprocess.run(
                    ["docker", "network", "disconnect", "bridge", target],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
            action.success = result.returncode == 0
            if not action.success:
                action.error = result.stderr.strip()
        except FileNotFoundError:
            action.error = "docker not available"
        except subprocess.TimeoutExpired:
            action.error = "docker timeout"
        return action


class KillProcessExecutor(ActionExecutor):
    def execute(self, target: str, reason: str) -> EnforcementAction:
        action = EnforcementAction(
            action_type=ACTION_KILL_PROCESS,
            target=target,
            reason=reason,
            severity="high",
        )
        try:
            result = subprocess.run(
                ["kill", "-9", target],
                capture_output=True,
                text=True,
                timeout=5,
            )
            action.success = result.returncode == 0
            if not action.success:
                action.error = result.stderr.strip()
        except FileNotFoundError:
            action.error = "kill not available"
        except subprocess.TimeoutExpired:
            action.error = "kill timeout"
        return action


class WebhookExecutor(ActionExecutor):
    def __init__(self):
        self._session = None

    def _get_session(self):
        if self._session is None:
            import requests

            self._session = requests.Session()
        return self._session

    def execute(self, target: str, reason: str) -> EnforcementAction:
        action = EnforcementAction(
            action_type=ACTION_SEND_WEBHOOK,
            target=target,
            reason=reason,
            severity="info",
        )
        payload = {
            "text": f"[ThreatPulse] Enforcement: {reason}",
            "blocks": [
                {
                    "type": "header",
                    "text": {"type": "plain_text", "text": "ThreatPulse Automated Enforcement"},
                },
                {
                    "type": "section",
                    "fields": [
                        {"type": "mrkdwn", "text": f"*Action:* {target}"},
                        {"type": "mrkdwn", "text": f"*Reason:* {reason}"},
                    ],
                },
            ],
        }
        try:
            session = self._get_session()
            resp = session.post(target, json=payload, timeout=10)
            action.success = 200 <= resp.status_code < 300
            if not action.success:
                action.error = f"HTTP {resp.status_code}"
        except Exception as e:
            action.error = str(e)
        return action


SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
EXECUTORS: dict[str, ActionExecutor] = {
    ACTION_BLOCK_IP: BlockIpExecutor(),
    ACTION_ISOLATE_CONTAINER: IsolateContainerExecutor(),
    ACTION_KILL_PROCESS: KillProcessExecutor(),
    ACTION_SEND_WEBHOOK: WebhookExecutor(),
}


class Enforcer:
    """Evaluates alerts against enforcement rules and executes actions."""

    def __init__(self, webhook_url: str | None = None):
        self._webhook_url = (
            webhook_url or settings.ENFORCEMENT_WEBHOOK_URL
            if hasattr(settings, "ENFORCEMENT_WEBHOOK_URL")
            else None
        )
        self._cooldowns: dict[str, float] = {}
        self._lock = threading.Lock()
        self._action_log: list[EnforcementAction] = []

    def evaluate_alert(self, alert: dict[str, Any]) -> list[EnforcementAction]:
        actions: list[EnforcementAction] = []
        rule_name = alert.get("rule_name", "")
        severity = alert.get("severity", "low")
        alert.get("id") or alert.get("timestamp", "")

        for rule in ENFORCEMENT_RULES:
            if rule_name not in rule["alert_rule_names"]:
                continue
            if SEVERITY_ORDER.get(severity, 0) < SEVERITY_ORDER.get(rule["min_severity"], 0):
                continue
            for action_type in rule["actions"]:
                target = self._resolve_target(action_type, alert)
                if not target:
                    continue
                if self._is_on_cooldown(rule_name, action_type, target, rule["cooldown_seconds"]):
                    continue
                executor = EXECUTORS.get(action_type)
                if not executor:
                    continue
                reason = f"{rule_name}: {alert.get('message', 'No details')[:100]}"
                enforcement_action = executor.execute(target, reason)
                self._record_action(enforcement_action)
                actions.append(enforcement_action)
                self._set_cooldown(rule_name, action_type, target)

        return actions

    def _resolve_target(self, action_type: str, alert: dict[str, Any]) -> str | None:
        if action_type == ACTION_BLOCK_IP:
            return alert.get("source_ip") or alert.get("src_ip")
        if action_type == ACTION_ISOLATE_CONTAINER:
            return alert.get("container_id") or alert.get("hostname")
        if action_type == ACTION_KILL_PROCESS:
            pid = alert.get("pid")
            return str(pid) if pid else None
        if action_type == ACTION_SEND_WEBHOOK:
            return self._webhook_url
        if action_type == ACTION_DISABLE_USER:
            return alert.get("username")
        return None

    def _is_on_cooldown(self, rule_name: str, action_type: str, target: str, cooldown: int) -> bool:
        key = f"{rule_name}:{action_type}:{target}"
        with self._lock:
            last = self._cooldowns.get(key, 0.0)
            elapsed = datetime.now(UTC).timestamp() - last
            return elapsed < cooldown

    def _set_cooldown(self, rule_name: str, action_type: str, target: str):
        key = f"{rule_name}:{action_type}:{target}"
        with self._lock:
            self._cooldowns[key] = datetime.now(UTC).timestamp()

    def _record_action(self, action: EnforcementAction):
        with self._lock:
            self._action_log.append(action)
            if len(self._action_log) > 1000:
                self._action_log = self._action_log[-500:]

    def get_action_log(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            recent = self._action_log[-limit:]
            return [
                {
                    "action_type": a.action_type,
                    "target": a.target,
                    "reason": a.reason,
                    "severity": a.severity,
                    "success": a.success,
                    "error": a.error,
                    "executed_at": a.executed_at,
                }
                for a in recent
            ]

    def get_stats(self) -> dict[str, Any]:
        with self._lock:
            total = len(self._action_log)
            by_type: dict[str, int] = {}
            successes = 0
            failures = 0
            for a in self._action_log:
                by_type[a.action_type] = by_type.get(a.action_type, 0) + 1
                if a.success:
                    successes += 1
                else:
                    failures += 1
            return {
                "total_actions": total,
                "by_type": by_type,
                "successes": successes,
                "failures": failures,
                "active_cooldowns": len(self._cooldowns),
            }
