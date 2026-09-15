"""
================================================================================
THREAT DETECTION MODULE
================================================================================
Contains threat pattern matching and alert creation functions.
================================================================================
"""

import re

from config import SEVERITY_LEVELS, THREAT_PATTERNS

# =============================================================================
# THREAT DETECTION
# =============================================================================


def check_threats(message):
    """
    Analyze a log message for known threat patterns.

    Args:
        message: Log message string to analyze

    Returns:
        List of detected threats with details
    """
    detected = []
    for threat_name, threat_info in THREAT_PATTERNS.items():
        # Use regex to search for pattern (case-insensitive)
        if re.search(threat_info["pattern"], message, re.IGNORECASE):
            detected.append(
                {
                    "name": threat_name,
                    "severity": threat_info["severity"],
                    "description": threat_info["description"],
                    "action": threat_info.get("action", "Investigate"),
                }
            )
    return detected


def get_severity_config(severity):
    """
    Get configuration for a severity level.
    """
    return SEVERITY_LEVELS.get(severity, SEVERITY_LEVELS["low"])


def should_auto_alert(severity):
    """
    Check if alerts of this severity should trigger automatic notifications.
    """
    config = get_severity_config(severity)
    return config.get("auto_alert", False)


def get_all_threat_patterns():
    """
    Get all threat detection patterns.
    """
    return THREAT_PATTERNS
