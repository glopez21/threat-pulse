from __future__ import annotations

import re
from typing import cast


class QueryRouter:
    QUERY_TYPES = {
        "graph_query": 0.95,
        "factual_lookup": 0.90,
        "historical": 0.85,
        "metric": 0.80,
        "open_ended": 0.50,
    }

    def __init__(self, llm_client=None):
        self._llm = llm_client

    async def classify(self, question: str) -> dict:
        cve_pattern = r"\bCVE-\d{4}-\d{4,7}\b"
        if re.search(cve_pattern, question, re.IGNORECASE):
            return {
                "query_type": "factual_lookup",
                "confidence": 0.95,
                "reason": "CVE identifier detected",
            }

        entity_patterns = [
            r"\b(APT|group|actor|gang|threat[\s-]?group)\b",
            r"\b(malware|ransomware|trojan|backdoor|dropper|worm)\b",
            r"\b(infrastructure|C2|server|domain|IP|hash|indicator)\b",
            r"\b(attack|campaign|operation|intrusion)\b",
            r"\b(mitre|tactic|technique|procedure|T\d{4})\b",
        ]
        if any(re.search(p, question, re.IGNORECASE) for p in entity_patterns):
            return {
                "query_type": "graph_query",
                "confidence": 0.90,
                "reason": "Entity/relationship keywords detected",
            }

        metric_patterns = [
            r"\b(MTTR|MTTD|MTBF|KPI|SLA|metric|average|mean|median)\b",
            r"\b(how many|how much|count|total|number of)\b",
            r"\b(incident|alert|case|ticket)\s+(rate|volume|frequency)\b",
        ]
        if any(re.search(p, question, re.IGNORECASE) for p in metric_patterns):
            return {
                "query_type": "metric",
                "confidence": 0.85,
                "reason": "Metric/KPI keywords detected",
            }

        historical_patterns = [
            r"\b(history|historical|past|last|previous|trend)\b",
            r"\b(timeline|sequence|chronolog|when did|how long)\b",
        ]
        if any(re.search(p, question, re.IGNORECASE) for p in historical_patterns):
            return {
                "query_type": "historical",
                "confidence": 0.80,
                "reason": "Historical/time-based keywords detected",
            }

        if self._llm:
            try:
                prompt = f"""Classify this question into one of these types:
- graph_query: asks about entities, relationships, paths in the threat graph
- factual_lookup: asks for specific facts like CVE details
- historical: asks about past incidents or trends over time
- metric: asks for KPIs, counts, statistics
- open_ended: general discussion, opinion, or explanation

Question: {question}

Respond with JSON only: {{"query_type": "...", "confidence": 0.0-1.0, "reason": "..."}}
"""
                result = await self._llm.generate(prompt)
                import json

                parsed = json.loads(result)
                return cast(dict, parsed)
            except Exception:
                pass

        return {
            "query_type": "open_ended",
            "confidence": 0.50,
            "reason": "Default classification - no specific patterns matched",
        }
