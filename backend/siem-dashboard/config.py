"""
================================================================================
CONFIGURATION MODULE
================================================================================
Contains all configuration settings, threat patterns, and constants.
================================================================================
"""

import secrets
import hashlib

# =============================================================================
# APPLICATION CONFIGURATION
# =============================================================================

# Flask configuration
SECRET_KEY = secrets.token_hex(32)  # Secret key for sessions
DATABASE_PATH = 'siem.db'

# =============================================================================
# THREAT DETECTION PATTERNS
# =============================================================================

THREAT_PATTERNS = {
    # Injection Attacks
    'sql_injection': {
        'pattern': r"(\b(SELECT|INSERT|UPDATE|DELETE|DROP|UNION)\b|'|(--|#))",
        'severity': 'critical',
        'description': 'SQL Injection attempt detected',
        'action': 'Investigate source IP, review application logs'
    },
    'xss_attempt': {
        'pattern': r"(<script|javascript:|on\w+\s*=|<img|<svg|<iframe)",
        'severity': 'critical',
        'description': 'Cross-Site Scripting (XSS) attempt',
        'action': 'Check WAF logs, review input validation'
    },
    'command_injection': {
        'pattern': r"(;|\||`|\$\(|&&|\|\||>.*\s(/bin/|cmd\.exe))",
        'severity': 'critical',
        'description': 'Command injection attempt detected',
        'action': 'Immediate investigation required'
    },
    'ldap_injection': {
        'pattern': r"(\*\)|\)\(|\(|\|\||\bmod\b)",
        'severity': 'high',
        'description': 'LDAP injection attempt',
        'action': 'Review LDAP authentication logs'
    },
    'xml_injection': {
        'pattern': r"(<!DOCTYPE|<!ENTITY|XXE|external\s+entity)",
        'severity': 'high',
        'description': 'XML Injection/XXE attempt',
        'action': 'Check XML parser configuration'
    },
    'nosql_injection': {
        'pattern': r"(\$where|\$regex|\$ne|\$gt|\$lt|\$in)",
        'severity': 'high',
        'description': 'NoSQL injection attempt',
        'action': 'Review NoSQL database queries'
    },

    # Authentication & Authorization
    'brute_force': {
        'pattern': r"(failed|invalid|incorrect).*(password|login|auth)",
        'severity': 'high',
        'description': 'Possible brute force attack',
        'action': 'Check for multiple failed attempts from same IP'
    },
    'failed_auth': {
        'pattern': r"(authentication\s+fail|login\s+fail|invalid\s+user|access\s+denied)",
        'severity': 'medium',
        'description': 'Failed authentication attempt',
        'action': 'Monitor for patterns'
    },
    'privilege_escalation': {
        'pattern': r"(sudo|su\s|admin\s|root\s|privilege)",
        'severity': 'high',
        'description': 'Privilege escalation attempt',
        'action': 'Investigate user permissions'
    },
    'session_hijacking': {
        'pattern': r"(session\s+expired|cookie\s+stolen|invalid\s+session)",
        'severity': 'high',
        'description': 'Possible session hijacking attempt',
        'action': 'Review session management'
    },

    # Network Attacks
    'port_scan': {
        'pattern': r"(port\s+\d+|scanning|probe|nmap|masscan)",
        'severity': 'medium',
        'description': 'Port scanning activity detected',
        'action': 'Check firewall logs'
    },
    'ddos_attempt': {
        'pattern': r"(flood|ddos|amplification|reflect|botnet)",
        'severity': 'critical',
        'description': 'Possible DDoS attack',
        'action': 'Enable rate limiting, contact ISP'
    },
    'suspicious_connection': {
        'pattern': r"(tor\s|proxy|vpn|anonymizer)",
        'severity': 'low',
        'description': 'Connection from anonymization service',
        'action': 'Log for audit purposes'
    },

    # File System Threats
    'path_traversal': {
        'pattern': r"(\.\./|\.\.\\|%2e%2e|/etc/passwd|/windows/system32)",
        'severity': 'critical',
        'description': 'Path traversal attack detected',
        'action': 'Review file access controls'
    },
    'suspicious_file': {
        'pattern': r"(\.exe|\.bat|\.cmd|\.ps1|\.sh|\.conf|\.env|\.pem|\.key)",
        'severity': 'medium',
        'description': 'Access to sensitive file detected',
        'action': 'Verify file access is authorized'
    },
    'file_upload': {
        'pattern': r"(upload\.php|file_upload|multipart/form-data)",
        'severity': 'medium',
        'description': 'File upload attempt',
        'action': 'Review upload validation'
    },
    'malware_indicator': {
        'pattern': r"(\.pdb|\.dll\s+injection|backdoor|trojan|keylogger)",
        'severity': 'critical',
        'description': 'Malware indicator detected',
        'action': 'ISOLATE SYSTEM IMMEDIATELY'
    },

    # Data Exfiltration
    'data_theft': {
        'pattern': r"(大量数据|exfiltrat|unauthorized\s+export|massive\s+download)",
        'severity': 'critical',
        'description': 'Possible data exfiltration',
        'action': 'Investigate data transfer'
    },
    'sensitive_data': {
        'pattern': r"(password|secret|token|api[_-]?key|credential)",
        'severity': 'medium',
        'description': 'Sensitive data in logs',
        'action': 'Review data handling procedures'
    },

    # Web Attacks
    'csrf_attempt': {
        'pattern': r"(csrf\s+token|invalid\s+csrf|anti-csrf)",
        'severity': 'medium',
        'description': 'CSRF token validation failed',
        'action': 'Review CSRF protection'
    },
    'ssrf_attempt': {
        'pattern': r"(http[s]?://(localhost|127\.0\.0\.1|metadata\.aws)|file://)",
        'severity': 'high',
        'description': 'Server-Side Request Forgery attempt',
        'action': 'Review URL validation'
    },
    'api_abuse': {
        'pattern': r"(api\s+rate\s+limit|too\s+many\s+requests|429\s)",
        'severity': 'low',
        'description': 'API rate limit exceeded',
        'action': 'Review API usage patterns'
    },
}

# =============================================================================
# SEVERITY CONFIGURATION
# =============================================================================

SEVERITY_LEVELS = {
    'critical': {'priority': 1, 'color': '#ff0000', 'auto_alert': True},
    'high': {'priority': 2, 'color': '#ff6600', 'auto_alert': True},
    'medium': {'priority': 3, 'color': '#ffcc00', 'auto_alert': False},
    'low': {'priority': 4, 'color': '#00cc00', 'auto_alert': False},
    'info': {'priority': 5, 'color': '#0099ff', 'auto_alert': False},
}

# =============================================================================
# USER ACCOUNTS
# =============================================================================

# Demo users - in production, store in database
# Passwords stored as SHA256 hashes (demo only - use bcrypt in production!)
USERS = {
    'admin': {
        'password_hash': hashlib.sha256('admin123'.encode()).hexdigest(),
        'role': 'admin',
        'email': 'admin@example.com'
    },
    'analyst': {
        'password_hash': hashlib.sha256('analyst123'.encode()).hexdigest(),
        'role': 'analyst',
        'email': 'analyst@example.com'
    },
    'readonly': {
        'password_hash': hashlib.sha256('readonly123'.encode()).hexdigest(),
        'role': 'readonly',
        'email': 'readonly@example.com'
    }
}

# API tokens for programmatic access
API_TOKENS = {
    'docker-collector': secrets.token_hex(32)
}

# =============================================================================
# ALERTING CONFIGURATION
# =============================================================================

# Email configuration (configure for your SMTP server)
EMAIL_CONFIG = {
    'enabled': False,
    'smtp_server': 'smtp.gmail.com',
    'smtp_port': 587,
    'smtp_user': 'your-email@gmail.com',
    'smtp_password': 'your-app-password',
    'from_email': 'siem@example.com',
    'recipients': ['security@example.com']
}

# Slack configuration
SLACK_CONFIG = {
    'enabled': False,
    'webhook_url': 'https://hooks.slack.com/services/YOUR/WEBHOOK/URL',
    'channel': '#security-alerts',
    'username': 'SIEM Alert Bot'
}
