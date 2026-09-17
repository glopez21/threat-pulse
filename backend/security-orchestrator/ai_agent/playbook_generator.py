import json
import logging
from typing import Any, cast

from ai_agent.ollama_client import OllamaClient

logger = logging.getLogger(__name__)

PLAYBOOK_GENERATION_PROMPT = (  # noqa: E501
    """You are a SOAR playbook generator for a security orchestration platform.
Given a description of a security scenario, generate a complete playbook in JSON format.

Available actions:
- block_ip: Block an IP at the firewall
- disable_user: Disable a user account
- quarantine_host: Isolate a host from the network
- notify_slack: Send a Slack notification
- notify_email: Send an email notification
- notify_pagerduty: Send a PagerDuty alert
- enrich_ioc: Enrich an IOC via threat intelligence
- scan_host: Run a vulnerability scan on a host
- collect_evidence: Collect forensic evidence from a host
- create_ticket: Create a ticket in the incident response system
- run_sigma: Run a Sigma rule against SIEM logs
- run_yara: Run a YARA scan on endpoints
- update_firewall: Update firewall rules
- add_to_blocklist: Add indicator to blocklist

Respond with ONLY valid JSON. No markdown, no explanation.
The JSON must match this structure:
{{
  "name": "Playbook Name",
  "description": "Description of what this playbook does",
  "trigger_type": "manual|automatic|scheduled",
  "tags": ["tag1", "tag2"],
  "steps": [
    {{
      "step_order": 1,
      "name": "Step name",
      "description": "What this step does",
      "action": "action_name",
      "parameters": {{}},
      "conditions": {{}},
      "on_success": null,
      "on_failure": null,
      "auto_approve": true,
      "timeout_seconds": 300
    }}
  ]
}}"""
)


class PlaybookGenerator:
    def __init__(self, ollama_host: str = "http://localhost:11434"):
        self.client = OllamaClient(host=ollama_host)

    def is_available(self) -> bool:
        return self.client.is_available()

    def generate(self, description: str) -> dict[str, Any] | None:
        prompt = f"Security scenario: {description}\n\nGenerate a playbook for this scenario."
        try:
            response = self.client.generate(
                prompt=prompt,
                system=PLAYBOOK_GENERATION_PROMPT,
                temperature=0.3,
                max_tokens=2000,
            )
            return self._parse_response(response)
        except Exception as e:
            logger.error("Playbook generation failed: %s", e)
            return None

    def generate_from_template(
        self, incident_type: str, context: dict[str, Any] | None = None
    ) -> dict[str, Any] | None:
        ctx = json.dumps(context) if context else "No additional context"
        prompt = (
            f"Incident type: {incident_type}\n"
            f"Context: {ctx}\n\n"
            f"Generate a playbook to respond to this type of incident."
        )
        try:
            response = self.client.generate(
                prompt=prompt,
                system=PLAYBOOK_GENERATION_PROMPT,
                temperature=0.3,
                max_tokens=2000,
            )
            return self._parse_response(response)
        except Exception as e:
            logger.error("Template-based generation failed: %s", e)
            return None

    def _parse_response(self, response: str) -> dict[str, Any] | None:
        cleaned = response.strip()
        if cleaned.startswith("```json"):
            cleaned = cleaned[7:]
        if cleaned.startswith("```"):
            cleaned = cleaned[3:]
        if cleaned.endswith("```"):
            cleaned = cleaned[:-3]
        cleaned = cleaned.strip()
        try:
            return cast("dict[str, Any] | None", json.loads(cleaned))
        except json.JSONDecodeError:
            logger.warning("Failed to parse LLM response as JSON: %s", cleaned[:200])
            return None

    def fallback_playbook(self, description: str) -> dict[str, Any]:
        return {
            "name": f"Auto-generated: {description[:50]}",
            "description": description,
            "trigger_type": "manual",
            "tags": ["auto-generated", "llm"],
            "steps": [
                {
                    "step_order": 1,
                    "name": "Initial triage",
                    "description": "Collect initial information about the incident",
                    "action": "create_ticket",
                    "parameters": {"priority": "high"},
                    "conditions": {},
                    "on_success": None,
                    "on_failure": None,
                    "auto_approve": True,
                    "timeout_seconds": 60,
                },
                {
                    "step_order": 2,
                    "name": "Enrich indicators",
                    "description": "Enrich all observable IOCs",
                    "action": "enrich_ioc",
                    "parameters": {},
                    "conditions": {},
                    "on_success": None,
                    "on_failure": None,
                    "auto_approve": True,
                    "timeout_seconds": 120,
                },
                {
                    "step_order": 3,
                    "name": "Block malicious sources",
                    "description": "Block identified malicious IPs and domains",
                    "action": "block_ip",
                    "parameters": {},
                    "conditions": {},
                    "on_success": None,
                    "on_failure": None,
                    "auto_approve": False,
                    "timeout_seconds": 60,
                },
                {
                    "step_order": 4,
                    "name": "Notify SOC team",
                    "description": "Notify the SOC team about the incident",
                    "action": "notify_slack",
                    "parameters": {"severity": "high"},
                    "conditions": {},
                    "on_success": None,
                    "on_failure": None,
                    "auto_approve": True,
                    "timeout_seconds": 30,
                },
                {
                    "step_order": 5,
                    "name": "Document findings",
                    "description": "Document all findings in the incident report",
                    "action": "create_ticket",
                    "parameters": {"status": "resolved"},
                    "conditions": {},
                    "on_success": None,
                    "on_failure": None,
                    "auto_approve": True,
                    "timeout_seconds": 60,
                },
            ],
        }
