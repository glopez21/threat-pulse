#!/usr/bin/env python3
"""
Simple predictor for security vulnerability severity.
Based on keywords and CVSS score - no ML model needed for inference.
"""

import re
import numpy as np


class SeverityPredictor:
    """
    Simple rule-based severity predictor.

    Uses:
    - CVSS score from input or extracted
    - Keywords in description
    - Known vulnerability patterns
    """

    # Keywords for each severity level
    CRITICAL_KEYWORDS = [
        "remote code execution",
        "rce",
        "arbitrary code",
        "sql injection",
        "unauthenticated",
        "privilege escalation",
        "root access",
        "admin access",
        "buffer overflow",
        "deserialization",
        "command injection",
        "eval",
        "upload",
        "execute",
        "file inclusion",
        "xml injection",
        "xp_cmdshell",
    ]

    HIGH_KEYWORDS = [
        "cross-site scripting",
        "xss",
        "csrf",
        "clickjacking",
        "forgery",
        "information disclosure",
        "data breach",
        "sensitive",
        "credentials",
        "bypass authentication",
        "weak cryptography",
        "insecure",
        "certificate",
        "session hijacking",
        "cookie theft",
        "man-in-the-middle",
        "mitm",
    ]

    MEDIUM_KEYWORDS = [
        "denial of service",
        "dos",
        "path traversal",
        "redirect",
        "open redirect",
        "missing encryption",
        "weak password",
        "brute force",
        "timing attack",
        "race condition",
        "symlink",
        "race",
        "memory leak",
        "null byte",
    ]

    LOW_KEYWORDS = [
        "information leakage",
        "debug",
        "verbose",
        "timestamp",
        "banner",
        "weak hashing",
        "small key size",
        "version",
        "disclosure",
    ]

    def __init__(self):
        """Initialize predictor."""
        self.critical_keywords = set(k.lower() for k in self.CRITICAL_KEYWORDS)
        self.high_keywords = set(k.lower() for k in self.HIGH_KEYWORDS)
        self.medium_keywords = set(k.lower() for k in self.MEDIUM_KEYWORDS)
        self.low_keywords = set(k.lower() for k in self.LOW_KEYWORDS)

    def extract_cvss_from_description(self, desc: str) -> float:
        """Try to extract CVSS score from description text."""
        patterns = [
            r"cvss[:\s]*([0-9.]+)",
            r"base score[:\s]*([0-9.]+)",
            r"([0-9]\.[0-9])\s*(?:base score)?",
        ]

        for pattern in patterns:
            match = re.search(pattern, desc.lower())
            if match:
                try:
                    score = float(match.group(1))
                    if 0 <= score <= 10:
                        return score
                except:
                    pass

        return 0

    def predict(self, description: str, cvss: float = None, cwe: str = None) -> dict:
        """
        Predict severity from vulnerability description.

        Args:
            description: Vulnerability description text
            cvss: CVSS score (optional)
            cwe: CWE identifier (optional)

        Returns:
            Dictionary with severity prediction
        """
        desc_lower = description.lower()

        # Use provided CVSS or try to extract
        if cvss is None:
            cvss = self.extract_cvss_from_description(description)

        # Count keyword matches
        critical_count = sum(1 for kw in self.critical_keywords if kw in desc_lower)
        high_count = sum(1 for kw in self.high_keywords if kw in desc_lower)
        medium_count = sum(1 for kw in self.medium_keywords if kw in desc_lower)
        low_count = sum(1 for kw in self.low_keywords if kw in desc_lower)

        # Calculate severity from CVSS if available
        if cvss and cvss > 0:
            if cvss >= 9.0:
                cvss_severity = "CRITICAL"
                cvss_score = 0.9
            elif cvss >= 7.0:
                cvss_severity = "HIGH"
                cvss_score = 0.7
            elif cvss >= 4.0:
                cvss_severity = "MEDIUM"
                cvss_score = 0.4
            else:
                cvss_severity = "LOW"
                cvss_score = 0.2
        else:
            cvss_severity = None
            cvss_score = 0

        # Keyword-based scoring
        keyword_scores = {
            "CRITICAL": critical_count * 0.25,
            "HIGH": high_count * 0.2,
            "MEDIUM": medium_count * 0.15,
            "LOW": low_count * 0.1,
        }

        # Determine final severity
        if cvss_severity and cvss >= 7.0:
            # High CVSS overrides keywords
            severity = cvss_severity
            confidence = cvss_score
        elif critical_count > 0:
            severity = "CRITICAL"
            confidence = min(critical_count * 0.3, 0.95)
        elif cvss_severity:
            severity = cvss_severity
            confidence = cvss_score
        elif high_count >= 2:
            severity = "HIGH"
            confidence = min(high_count * 0.25, 0.8)
        elif medium_count >= 2:
            severity = "MEDIUM"
            confidence = min(medium_count * 0.2, 0.7)
        elif low_count >= 1:
            severity = "LOW"
            confidence = min(low_count * 0.2, 0.5)
        else:
            # Default based on CVSS
            if cvss and cvss > 0:
                if cvss >= 7.0:
                    severity = "HIGH"
                    confidence = cvss_score - 0.2
                elif cvss >= 4.0:
                    severity = "MEDIUM"
                    confidence = cvss_score
                else:
                    severity = "LOW"
                    confidence = 0.5
            else:
                severity = "MEDIUM"
                confidence = 0.4

        return {
            "risk": severity,
            "confidence": confidence,
            "cvss": cvss,
            "cwe": cwe,
            "counts": {
                "critical": critical_count,
                "high": high_count,
                "medium": medium_count,
                "low": low_count,
            },
        }


# Demo / CLI
def main():
    """Demo CLI."""
    import json

    predictor = SeverityPredictor()

    test_cases = [
        "SQL injection in login form allows attacker to execute arbitrary SQL commands",
        "Cross-site scripting in comment field allows injection of malicious scripts",
        "Server returns version number in HTTP Server header",
        "Remote code execution through unsanitized user input in web form",
        "Information disclosure through verbose error messages in production",
    ]

    print("=" * 60)
    print("Severity Predictor Demo")
    print("=" * 60)

    for desc in test_cases:
        result = predictor.predict(desc)
        print(f"\n[{result['risk']}] {desc[:50]}...")
        print(f"  Confidence: {result['confidence']:.2f}")
        print(f"  Keywords: {result['counts']}")


if __name__ == "__main__":
    main()
