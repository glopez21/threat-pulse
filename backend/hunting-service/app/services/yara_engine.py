"""YARA rule matching engine."""

import logging
import re
from typing import Any

logger = logging.getLogger(__name__)


class YaraEngine:
    """Simple YARA pattern matcher for rule evaluation."""

    @staticmethod
    def match(rule_content: str, data: str) -> list[dict[str, Any]]:
        """Match a YARA rule against string data and return findings."""
        results = []
        strings_section = YaraEngine._extract_strings(rule_content)
        condition = YaraEngine._extract_condition(rule_content)

        matches = {}
        for name, pattern, modifiers in strings_section:
            if "nocase" in modifiers:
                found = re.findall(pattern, data, re.IGNORECASE)
            else:
                found = re.findall(pattern, data)
            if found:
                matches[name] = {"pattern": pattern, "count": len(found), "modifiers": modifiers}

        if YaraEngine._evaluate_condition(condition, matches):
            results.append(
                {
                    "matched": True,
                    "strings": {k: v["count"] for k, v in matches.items()},
                    "condition": condition,
                }
            )

        return results

    @staticmethod
    def _extract_strings(rule_content: str) -> list[tuple[str, str, list[str]]]:
        strings = []
        in_strings = False
        for line in rule_content.split("\n"):
            stripped = line.strip()
            if stripped.startswith("strings:"):
                in_strings = True
                continue
            if in_strings:
                if not stripped or stripped.startswith("condition:") or stripped.startswith("#"):
                    break
                if "=" in stripped:
                    parts = stripped.split("=", 1)
                    name = parts[0].strip()
                    rest = parts[1].strip()
                    if rest.startswith('"') and rest.endswith('"'):
                        pattern = rest[1:-1]
                        modifiers = []
                    elif rest.startswith("/") and "/" in rest[1:]:
                        _, rest_inner = rest.split("/", 1)
                        pattern = rest_inner.rsplit("/", 1)[0] if "/" in rest_inner else rest
                        mod_part = rest.rsplit("/", 1)[-1] if "/" in rest else ""
                        modifiers = list(mod_part)
                    else:
                        continue
                    strings.append((name, pattern, modifiers))
        return strings

    @staticmethod
    def _extract_condition(rule_content: str) -> str:
        for line in rule_content.split("\n"):
            stripped = line.strip()
            if stripped.startswith("condition:"):
                return stripped.split(":", 1)[1].strip()
        return ""

    @staticmethod
    def _evaluate_condition(condition: str, matches: dict) -> bool:
        if not condition:
            return bool(matches)
        if "any of them" in condition:
            return len(matches) > 0
        if "all of them" in condition:
            if not matches:
                return False
            expected = set()
            for line in condition.split():
                if line.startswith("$"):
                    expected.add(line.strip().rstrip(","))
            return expected.issubset(matches.keys()) if expected else bool(matches)
        if condition.startswith("$"):
            name = condition.split()[0].strip()
            return name in matches
        return bool(matches)
