#!/usr/bin/env python3
"""
================================================================================
SECURITY ANALYZER (FALLBACK)
================================================================================
Rule-based security analysis when AI is not available.

This module provides basic security analysis using:
- Pattern matching for common vulnerabilities
- Severity scoring
- Basic recommendations

This serves as a fallback when Ollama is not available.

================================================================================
"""

import re
from typing import Dict, List, Any, Tuple


class SecurityAnalyzer:
    """Rule-based security analysis engine."""

    # Vulnerability patterns and their severity
    VULN_PATTERNS = {
        "critical": [
            (r"remote\s+code\s+execution", "Remote Code Execution"),
            (r"sql\s+injection", "SQL Injection"),
            (r"command\s+injection", "Command Injection"),
            (r"buffer\s+overflow", "Buffer Overflow"),
            (r"privilege\s+escalation", "Privilege Escalation"),
        ],
        "high": [
            (r"cross[-\s]site\s+scripting", "XSS"),
            (r"csrf", "CSRF"),
            (r"path\s+traversal", "Path Traversal"),
            (r"xml\s+injection|xxe", "XML Injection"),
            (r"weak\s+crypto", "Weak Cryptography"),
        ],
        "medium": [
            (r"information\s+disclosure", "Information Disclosure"),
            (r"missing\s+httponly", "Missing HttpOnly Flag"),
            (r"insecure\s+cookie", "Insecure Cookie"),
            (r"clickjacking", "Clickjacking"),
        ],
        "low": [
            (r"verbose\s+error", "Verbose Error Messages"),
            (r"banner\s+disclosure", "Banner Disclosure"),
            (r" TRACE\s+method", "TRACE Method Enabled"),
        ],
    }

    def __init__(self):
        """Initialize the security analyzer."""
        self.findings = []

    def analyze_scan_output(self, output: str) -> Dict[str, Any]:
        """
        Analyze scan output for vulnerabilities.

        Args:
            output: Raw scan output string

        Returns:
            Analysis results
        """
        findings = []

        # Check each severity level
        for severity in ["critical", "high", "medium", "low"]:
            patterns = self.VULN_PATTERNS.get(severity, [])

            for pattern, vuln_type in patterns:
                matches = re.finditer(pattern, output, re.IGNORECASE)
                for match in matches:
                    # Get context around the match
                    start = max(0, match.start() - 50)
                    end = min(len(output), match.end() + 50)
                    context = output[start:end]

                    findings.append(
                        {
                            "type": vuln_type,
                            "severity": severity,
                            "location": context,
                            "pattern": match.group(),
                        }
                    )

        # Calculate risk score
        risk_score = self._calculate_risk_score(findings)

        # Generate recommendations
        recommendations = self._generate_recommendations(findings)

        return {
            "findings": findings,
            "risk_score": risk_score,
            "recommendations": recommendations,
            "summary": self._generate_summary(findings, risk_score),
        }

    def _calculate_risk_score(self, findings: List[Dict]) -> float:
        """Calculate overall risk score (0-100)."""
        if not findings:
            return 0.0

        weights = {"critical": 25, "high": 15, "medium": 10, "low": 5}

        score = sum(weights.get(f["severity"], 0) for f in findings)
        return min(score, 100)

    def _generate_recommendations(self, findings: List[Dict]) -> List[str]:
        """Generate remediation recommendations."""
        recommendations = []

        for finding in findings:
            vuln_type = finding["type"]
            severity = finding["severity"]

            if vuln_type == "SQL Injection":
                recommendations.append(
                    f"[{severity.upper()}] Use parameterized queries or ORM. "
                    "Implement input validation and use WAF."
                )
            elif vuln_type == "XSS":
                recommendations.append(
                    f"[{severity.upper()}] Sanitize user input. "
                    "Use Content Security Policy headers."
                )
            elif vuln_type == "Remote Code Execution":
                recommendations.append(
                    f"[{severity.upper()}] CRITICAL: Disable dangerous functions. "
                    "Implement proper input validation. Patch immediately."
                )
            elif vuln_type == "Weak Cryptography":
                recommendations.append(
                    f"[{severity.upper()}] Upgrade to TLS 1.2+. "
                    "Use strong cipher suites. Disable weak protocols."
                )

        # Remove duplicates while preserving order
        seen = set()
        unique = []
        for r in recommendations:
            if r not in seen:
                seen.add(r)
                unique.append(r)

        return unique[:10]  # Limit to top 10

    def _generate_summary(self, findings: List[Dict], risk_score: float) -> str:
        """Generate human-readable summary."""
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}

        for f in findings:
            severity = f["severity"]
            if severity in counts:
                counts[severity] += 1

        summary = f"Found {len(findings)} potential issues: "
        summary += f"{counts['critical']} critical, {counts['high']} high, "
        summary += f"{counts['medium']} medium, {counts['low']} low. "

        if risk_score > 75:
            summary += "Risk level: CRITICAL - Immediate action required."
        elif risk_score > 50:
            summary += "Risk level: HIGH - Address within 24-48 hours."
        elif risk_score > 25:
            summary += "Risk level: MEDIUM - Address within one week."
        else:
            summary += "Risk level: LOW - Schedule remediation."

        return summary

    def explain_finding(self, finding: Dict) -> str:
        """Explain a single finding in detail."""
        vuln_type = finding["type"]
        severity = finding["severity"]

        explanations = {
            "SQL Injection": """
SQL Injection allows attackers to interfere with database queries.
Impact: Complete data breach, data loss, or system compromise.
Remediation: Use parameterized queries, input validation, least privilege.""",
            "XSS": """
Cross-Site Scripting (XSS) allows injecting malicious scripts.
Impact: Session hijacking, defacement, redirecting users.
Remediation: Sanitize input, use output encoding, CSP headers.""",
            "Remote Code Execution": """
Remote Code Execution allows attackers to run commands.
Impact: Complete system compromise, data theft, lateral movement.
Remediation: Patch immediately, restrict system functions, validate input.""",
        }

        return explanations.get(
            vuln_type, f"Found {vuln_type} issue. Review and remediate."
        )


# Demo
def demo():
    """Demo the security analyzer."""
    print("=" * 60)
    print("Security Analyzer (Fallback) Demo")
    print("=" * 60)

    analyzer = SecurityAnalyzer()

    # Sample scan output
    sample_output = """
Port scan results: 22 open, 80 open, 443 open
Vulnerability scan found:
- SQL injection in login form
- XSS in search parameter
- Information disclosure in server headers
- Missing HttpOnly flag on session cookie
    """

    results = analyzer.analyze_scan_output(sample_output)

    print(f"\nRisk Score: {results['risk_score']}/100")
    print(f"\nSummary: {results['summary']}")
    print(f"\nFindings: {len(results['findings'])}")

    print("\nRecommendations:")
    for rec in results["recommendations"]:
        print(f"  - {rec}")


if __name__ == "__main__":
    demo()
