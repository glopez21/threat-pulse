"""Sigma rule conversion engine — converts Sigma rules to SIEM queries."""

import logging
from typing import Any

logger = logging.getLogger(__name__)

# Minimal Sigma-to-query conversion for supported backends
BACKEND_MAP = {
    "splunk": "splunk",
    "elasticsearch": "es",
    "kql": "kql",
    "sql": "sql",
}


class SigmaEngine:
    """Converts Sigma rules to SIEM-specific queries."""

    @staticmethod
    def convert(rule_content: str, backend: str = "splunk") -> str:
        """Convert a Sigma rule to a SIEM query string."""
        detection = SigmaEngine._parse_detection(rule_content)
        if not detection:
            return ""

        if backend == "splunk":
            return SigmaEngine._to_splunk(detection)
        elif backend == "elasticsearch":
            return SigmaEngine._to_elasticsearch(detection)
        elif backend == "kql":
            return SigmaEngine._to_kql(detection)
        elif backend == "sql":
            return SigmaEngine._to_sql(detection)
        return rule_content

    @staticmethod
    def _parse_detection(rule_content: str) -> dict[str, Any]:
        """Extract detection section from Sigma rule YAML."""
        detection: dict[str, Any] = {}
        in_detection = False
        current_key = ""
        lines = rule_content.split("\n")

        for line in lines:
            stripped = line.strip()
            if stripped.startswith("detection:"):
                in_detection = True
                continue
            if in_detection:
                if stripped.startswith("condition:"):
                    detection["condition"] = stripped.split(":", 1)[1].strip()
                    break
                if ":" in stripped and not stripped.startswith("-"):
                    current_key = stripped.split(":", 1)[0].strip()
                    value = stripped.split(":", 1)[1].strip()
                    if value:
                        detection[current_key] = value
                    continue
                if stripped.startswith("- ") and current_key:
                    if current_key not in detection:
                        detection[current_key] = []
                    detection[current_key].append(stripped[2:].strip())
        return detection

    @staticmethod
    def _to_splunk(detection: dict[str, Any]) -> str:
        parts = []
        for key, value in detection.items():
            if key == "condition":
                continue
            if isinstance(value, list):
                for v in value:
                    if ":" in str(v):
                        field, val = str(v).split(":", 1)
                        parts.append(f'{field.strip()}="{val.strip()}"')
                    else:
                        parts.append(str(v))
            elif isinstance(value, str) and ":" in value:
                field, val = value.split(":", 1)
                parts.append(f'{field.strip()}="{val.strip()}"')
            elif isinstance(value, str):
                parts.append(f'{key.strip()}="{value.strip()}"')
        return " ".join(parts) if parts else ""

    @staticmethod
    def _to_elasticsearch(detection: dict[str, Any]) -> str:
        must = []
        for key, value in detection.items():
            if key == "condition":
                continue
            if isinstance(value, list):
                for v in value:
                    if ":" in str(v):
                        field, val = str(v).split(":", 1)
                        must.append(f'{{"match": {{"{field.strip()}": "{val.strip()}"}}}}')
                    else:
                        must.append(f'{{"match": {{"{key.strip()}": "{str(v).strip()}"}}}}')
            elif isinstance(value, str) and ":" in value:
                field, val = value.split(":", 1)
                must.append(f'{{"match": {{"{field.strip()}": "{val.strip()}"}}}}')
            elif isinstance(value, str):
                must.append(f'{{"match": {{"{key.strip()}": "{value.strip()}"}}}}')
        return f'{{"query": {{"bool": {{"must": [{",".join(must)}]}}}}}}'

    @staticmethod
    def _to_kql(detection: dict[str, Any]) -> str:
        parts = []
        for key, value in detection.items():
            if key == "condition":
                continue
            if isinstance(value, list):
                for v in value:
                    if ":" in str(v):
                        field, val = str(v).split(":", 1)
                        parts.append(f'{field.strip()} == "{val.strip()}"')
                    else:
                        parts.append(f'{key.strip()} == "{str(v).strip()}"')
            elif isinstance(value, str) and ":" in value:
                field, val = value.split(":", 1)
                parts.append(f'{field.strip()} == "{val.strip()}"')
            elif isinstance(value, str):
                parts.append(f'{key.strip()} == "{value.strip()}"')
        return " | where " + " and ".join(parts) if parts else ""

    @staticmethod
    def _to_sql(detection: dict[str, Any]) -> str:
        parts = []
        for key, value in detection.items():
            if key == "condition":
                continue
            if isinstance(value, list):
                for v in value:
                    if ":" in str(v):
                        field, val = str(v).split(":", 1)
                        parts.append(f"{field.strip()} = '{val.strip()}'")
                    else:
                        parts.append(f"{key.strip()} = '{str(v).strip()}'")
            elif isinstance(value, str) and ":" in value:
                field, val = value.split(":", 1)
                parts.append(f"{field.strip()} = '{val.strip()}'")
            elif isinstance(value, str):
                parts.append(f"{key.strip()} = '{value.strip()}'")
        return "SELECT * FROM events WHERE " + " AND ".join(parts) if parts else ""
