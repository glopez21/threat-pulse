"""Tests for detection rule catalog."""

import re

from app.services.rule_catalog import THREAT_RULES


class TestRuleCatalog:
    def test_rules_count(self):
        assert len(THREAT_RULES) == 35

    def test_all_rules_have_required_fields(self):
        for rule in THREAT_RULES:
            assert "name" in rule
            assert "description" in rule
            assert "severity" in rule
            assert "pattern" in rule
            assert "rule_type" in rule
            assert rule["rule_type"] == "pattern"

    def test_all_severities_valid(self):
        valid = {"critical", "high", "medium", "low"}
        for rule in THREAT_RULES:
            assert rule["severity"] in valid, f"{rule['name']}: invalid severity {rule['severity']}"

    def test_all_rules_have_metadata(self):
        for rule in THREAT_RULES:
            assert "metadata" in rule
            assert "recommended_action" in rule["metadata"]

    def test_patterns_are_valid_regex(self):
        invalid = []
        for rule in THREAT_RULES:
            try:
                re.compile(rule["pattern"])
            except re.error as e:
                invalid.append((rule["name"], str(e)))
        assert not invalid, f"Invalid regex patterns: {invalid}"

    def test_sql_injection_pattern(self):
        rule = next(r for r in THREAT_RULES if r["name"] == "SQL Injection Attempt")
        assert re.search(rule["pattern"], "SELECT * FROM users", re.IGNORECASE)
        assert not re.search(rule["pattern"], "normal query", re.IGNORECASE)

    def test_xss_pattern(self):
        rule = next(r for r in THREAT_RULES if r["name"] == "Cross-Site Scripting Attempt")
        assert re.search(rule["pattern"], "<script>alert(1)</script>", re.IGNORECASE)
        assert not re.search(rule["pattern"], "hello world", re.IGNORECASE)

    def test_brute_force_pattern(self):
        rule = next(r for r in THREAT_RULES if r["name"] == "Brute Force Indicator")
        assert re.search(rule["pattern"], "Failed password attempt", re.IGNORECASE)
        assert not re.search(rule["pattern"], "normal login", re.IGNORECASE)

    def test_rce_pattern(self):
        rule = next(r for r in THREAT_RULES if r["name"] == "Command Injection")
        assert re.search(rule["pattern"], "; /bin/sh", re.IGNORECASE)

    def test_credential_dumping_pattern(self):
        rule = next(r for r in THREAT_RULES if r["name"] == "Credential Dumping")
        assert re.search(rule["pattern"], "mimikatz", re.IGNORECASE)
        assert not re.search(rule["pattern"], "normal process", re.IGNORECASE)

    def test_ransomware_pattern(self):
        rule = next(r for r in THREAT_RULES if r["name"] == "Ransomware Indicator")
        assert re.search(rule["pattern"], "your files have been encrypted", re.IGNORECASE)

    def test_path_traversal_pattern(self):
        rule = next(r for r in THREAT_RULES if r["name"] == "Path Traversal")
        assert re.search(rule["pattern"], "../../etc/passwd", re.IGNORECASE)

    def test_port_scanning_pattern(self):
        rule = next(r for r in THREAT_RULES if r["name"] == "Port Scanning")
        assert re.search(rule["pattern"], "nmap scan", re.IGNORECASE)

    def test_exfiltration_pattern(self):
        rule = next(r for r in THREAT_RULES if r["name"] == "Data Exfiltration")
        assert re.search(rule["pattern"], "exfiltrat", re.IGNORECASE)

    def test_rules_have_mitre_mappings(self):
        has_mitre = sum(1 for r in THREAT_RULES if r["metadata"].get("mitre_id"))
        assert has_mitre >= 20

    def test_severity_distribution(self):
        critical = sum(1 for r in THREAT_RULES if r["severity"] == "critical")
        high = sum(1 for r in THREAT_RULES if r["severity"] == "high")
        medium = sum(1 for r in THREAT_RULES if r["severity"] == "medium")
        low = sum(1 for r in THREAT_RULES if r["severity"] == "low")
        assert critical >= 12
        assert high >= 8
        assert medium >= 4
        assert low >= 1
