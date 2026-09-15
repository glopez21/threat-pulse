"""Automation engine for response actions and SOAR hooks."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any
from urllib import request as urllib_request
from urllib.error import URLError


class AutomationEngine:
    """Provides common response actions used by workflows and APIs."""

    def __init__(self, data_dir: Path):
        self.data_dir = data_dir
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.blocklist_path = self.data_dir / "blocklist.json"
        self.action_log = self.data_dir / "actions.log"

        if not self.blocklist_path.exists():
            self.blocklist_path.write_text(json.dumps({"ips": [], "hosts": []}, indent=2))

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def block_ip(self, ip_address: str, reason: str, source: str = "manual") -> dict[str, Any]:
        blocklist = json.loads(self.blocklist_path.read_text())
        if ip_address not in blocklist["ips"]:
            blocklist["ips"].append(ip_address)
            self.blocklist_path.write_text(json.dumps(blocklist, indent=2))

        payload = {
            "action": "block_ip",
            "ip": ip_address,
            "reason": reason,
            "source": source,
            "timestamp": _now(),
        }
        self._append_log(payload)
        return payload

    def quarantine_host(self, hostname: str, reason: str, source: str = "manual") -> dict[str, Any]:
        blocklist = json.loads(self.blocklist_path.read_text())
        if hostname not in blocklist["hosts"]:
            blocklist["hosts"].append(hostname)
            self.blocklist_path.write_text(json.dumps(blocklist, indent=2))

        payload = {
            "action": "quarantine_host",
            "host": hostname,
            "reason": reason,
            "source": source,
            "timestamp": _now(),
        }
        self._append_log(payload)
        return payload

    def disable_user(self, username: str, reason: str, source: str = "manual") -> dict[str, Any]:
        payload = {
            "action": "disable_user",
            "user": username,
            "reason": reason,
            "source": source,
            "timestamp": _now(),
        }
        self._append_log(payload)
        return payload

    def notify(
        self, channel: str, message: str, metadata: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        payload = {
            "action": "notify",
            "channel": channel,
            "message": message,
            "metadata": metadata or {},
            "timestamp": _now(),
        }
        self._append_log(payload)
        return payload

    def soar_webhook(self, url: str, payload: dict[str, Any]) -> dict[str, Any]:
        payload = {
            "action": "soar_webhook",
            "url": url,
            "payload": payload,
            "timestamp": _now(),
        }

        req = urllib_request.Request(
            url,
            data=json.dumps(payload["payload"]).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib_request.urlopen(req, timeout=10) as resp:
                payload["response_status"] = resp.getcode()
        except URLError as exc:  # pragma: no cover - network optional
            payload["response_status"] = f"error:{exc}"  # noqa: B950

        self._append_log(payload)
        return payload

    def execute_action(self, action_type: str, data: dict[str, Any]) -> dict[str, Any]:
        action_type = action_type.lower()
        if action_type == "block_ip":
            return self.block_ip(data["ip"], data.get("reason", ""), data.get("source", "api"))
        if action_type == "quarantine_host":
            return self.quarantine_host(
                data["host"], data.get("reason", ""), data.get("source", "api")
            )
        if action_type == "disable_user":
            return self.disable_user(
                data["user"], data.get("reason", ""), data.get("source", "api")
            )
        if action_type == "notify":
            return self.notify(
                data.get("channel", "alerts"), data.get("message", ""), data.get("metadata")
            )
        if action_type == "soar_webhook":
            return self.soar_webhook(data["url"], data.get("payload", {}))

        raise ValueError(f"Unsupported action: {action_type}")

    def recent_actions(self, limit: int = 50) -> Any:
        if not self.action_log.exists():
            return []
        with self.action_log.open("r") as handle:
            lines = handle.readlines()[-limit:]
        return [json.loads(line) for line in lines]

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------
    def _append_log(self, payload: dict[str, Any]) -> None:
        with self.action_log.open("a") as handle:
            handle.write(json.dumps(payload) + "\n")


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
