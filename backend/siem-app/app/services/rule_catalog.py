"""Default detection rule catalog for the SIEM."""

from __future__ import annotations

from typing import Dict, List

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import async_session_factory
from app.models.security import DetectionRule


THREAT_RULES: List[Dict] = [
    {
        "name": "SQL Injection Attempt",
        "description": "SQL Injection attempt detected",
        "severity": "critical",
        "pattern": r"(\b(SELECT|INSERT|UPDATE|DELETE|DROP|UNION)\b|'|(--|#))",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "T1190",
            "mitre_name": "Exploit Public-Facing Application",
            "recommended_action": "Investigate source IP, review application logs",
        },
    },
    {
        "name": "Cross-Site Scripting Attempt",
        "description": "Cross-Site Scripting (XSS) attempt",
        "severity": "critical",
        "pattern": r"(<script|javascript:|on\\w+\\s*=|<img|<svg|<iframe)",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "T1189",
            "mitre_name": "Drive-by Compromise",
            "recommended_action": "Check WAF logs, review input validation",
        },
    },
    {
        "name": "Phishing Attachment",
        "description": "Phishing with malicious attachment",
        "severity": "critical",
        "pattern": r"(\\.exe|\\.scr|\\.vbs|\\.bat|\\.cmd|\\.js|\\.jar)\\s.*(attachment|email|mail)",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "T1566",
            "mitre_name": "Phishing",
            "recommended_action": "Analyze attachment, notify user",
        },
    },
    {
        "name": "Command Injection",
        "description": "Command injection attempt detected",
        "severity": "critical",
        "pattern": r"(;|\\||`|\\$\(|&&|\\|\\||>.*\\s(/bin/|cmd\\.exe))",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "T1059",
            "mitre_name": "Command and Scripting Interpreter",
            "recommended_action": "Immediate investigation required",
        },
    },
    {
        "name": "Encoded PowerShell Command",
        "description": "Encoded PowerShell command detected",
        "severity": "critical",
        "pattern": r"(-enc|-encodedcommand|\\$PSExecutionPolicy)",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "T1059.001",
            "mitre_name": "PowerShell",
            "recommended_action": "Analyze PowerShell script, check parent process",
        },
    },
    {
        "name": "Command Shell Child Process",
        "description": "Command shell spawned as child process",
        "severity": "high",
        "pattern": r"(cmd\\.exe|powershell\\.exe).*\\(child\\)",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "T1059.003",
            "mitre_name": "Windows Command Shell",
            "recommended_action": "Check parent process, analyze command",
        },
    },
    {
        "name": "Registry Run Key Modification",
        "description": "Registry Run key modification",
        "severity": "high",
        "pattern": r"Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "T1547.001",
            "mitre_name": "Registry Run Keys",
            "recommended_action": "Review autorun entries",
        },
    },
    {
        "name": "Scheduled Task Created",
        "description": "Scheduled task created",
        "severity": "high",
        "pattern": r"(schtasks\\.exe|at\\.exe).*create",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "T1053.005",
            "mitre_name": "Scheduled Task",
            "recommended_action": "Review scheduled tasks",
        },
    },
    {
        "name": "Service Installation",
        "description": "Service installed",
        "severity": "high",
        "pattern": r"(sc\\.exe\\s+create|New-Service|Install-Service)",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "T1543.003",
            "mitre_name": "Windows Service",
            "recommended_action": "Review installed services",
        },
    },
    {
        "name": "Privilege Escalation Attempt",
        "description": "Privilege escalation attempt",
        "severity": "high",
        "pattern": r"(sudo|su\\s|admin\\s|root\\s|privilege|SeDebugPrivilege)",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "T1068",
            "mitre_name": "Exploitation for Privilege Escalation",
            "recommended_action": "Investigate user permissions",
        },
    },
    {
        "name": "Brute Force Indicator",
        "description": "Possible brute force attack",
        "severity": "high",
        "pattern": r"(failed|invalid|incorrect).*(password|login|auth)",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "T1110",
            "mitre_name": "Brute Force",
            "recommended_action": "Check for multiple failed attempts from same IP",
        },
    },
    {
        "name": "Credential Dumping",
        "description": "Possible credential dumping",
        "severity": "critical",
        "pattern": r"(mimikatz|lsass\\.exe|procdump| credential| SAM)",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "T1003",
            "mitre_name": "OS Credential Dumping",
            "recommended_action": "Isolate system and collect memory dump",
        },
    },
    {
        "name": "Security Controls Disabled",
        "description": "Security controls disabled",
        "severity": "critical",
        "pattern": r"(Disable-Windows|Stop-Service.*Defender|Set-MpPreference.*Disable)",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "T1562",
            "mitre_name": "Impair Defenses",
            "recommended_action": "Investigate immediately",
        },
    },
    {
        "name": "Log Clearing Activity",
        "description": "Log clearing detected",
        "severity": "critical",
        "pattern": r"(wevtutil\\.exe|Clear-EventLog|rm\\s+-rf\\s+/var/log)",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "T1070",
            "mitre_name": "Indicator Removal",
            "recommended_action": "Preserve evidence, investigate",
        },
    },
    {
        "name": "Port Scanning",
        "description": "Port scanning activity detected",
        "severity": "medium",
        "pattern": r"(port\\s+\\d+|scanning|probe|nmap|masscan|nessus)",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "T1595",
            "mitre_name": "Active Scanning",
            "recommended_action": "Check firewall logs",
        },
    },
    {
        "name": "Account Discovery",
        "description": "Account discovery attempt",
        "severity": "medium",
        "pattern": r"(net\\s+user|enum_ad|Get-ADUser|whoami\\s+/all)",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "T1087",
            "mitre_name": "Account Discovery",
            "recommended_action": "Monitor for reconnaissance",
        },
    },
    {
        "name": "PSExec Activity",
        "description": "PSExec activity detected",
        "severity": "critical",
        "pattern": r"(psexec\\.exe|smbexec|winexe)",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "T1021.002",
            "mitre_name": "SMB/Windows Admin Shares",
            "recommended_action": "Investigate lateral movement",
        },
    },
    {
        "name": "RDP Login",
        "description": "RDP login detected",
        "severity": "high",
        "pattern": r"(LogonType.*10|RemoteDesktop|TerminalServices)",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "T1021.001",
            "mitre_name": "Remote Desktop Protocol",
            "recommended_action": "Verify legitimate access",
        },
    },
    {
        "name": "WMI Execution",
        "description": "WMI execution detected",
        "severity": "high",
        "pattern": r"(wmiexec\\.py|wbadmin|Get-WmiObject)",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "T1047",
            "mitre_name": "Windows Management Instrumentation",
            "recommended_action": "Investigate WMI activity",
        },
    },
    {
        "name": "Data Exfiltration",
        "description": "Possible data exfiltration",
        "severity": "critical",
        "pattern": r"(大量数据|exfiltrat|unauthorized\\s+export|massive\\s+download|curl.*http)",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "T1041",
            "mitre_name": "Exfiltration Over C2 Channel",
            "recommended_action": "Investigate data transfer",
        },
    },
    {
        "name": "Ransomware Indicator",
        "description": "Ransomware activity detected",
        "severity": "critical",
        "pattern": r"(\\.locked|\\.encrypted|ransom|decrypt your files|your files have been)",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "T1486",
            "mitre_name": "Data Encrypted for Impact",
            "recommended_action": "Isolate system immediately",
        },
    },
    {
        "name": "DDoS Attempt",
        "description": "Possible DDoS attack",
        "severity": "critical",
        "pattern": r"(flood|ddos|amplification|reflect|botnet)",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "T1498",
            "mitre_name": "Network Denial of Service",
            "recommended_action": "Enable rate limiting, contact ISP",
        },
    },
    {
        "name": "Failed Authentication",
        "description": "Failed authentication attempt",
        "severity": "medium",
        "pattern": r"(authentication\\s+fail|login\\s+fail|invalid\\s+user|access\\s+denied)",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "",
            "mitre_name": "",
            "recommended_action": "Monitor for patterns",
        },
    },
    {
        "name": "Session Hijacking",
        "description": "Possible session hijacking attempt",
        "severity": "high",
        "pattern": r"(session\\s+expired|cookie\\s+stolen|invalid\\s+session)",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "",
            "mitre_name": "",
            "recommended_action": "Review session management",
        },
    },
    {
        "name": "Path Traversal",
        "description": "Path traversal attack detected",
        "severity": "critical",
        "pattern": r"(\\.\\./|\\.\\.\\\\|%2e%2e|/etc/passwd|/windows/system32)",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "T1083",
            "mitre_name": "File and Directory Discovery",
            "recommended_action": "Review file access controls",
        },
    },
    {
        "name": "Suspicious File Reference",
        "description": "Malware indicator detected",
        "severity": "critical",
        "pattern": r"(\\.pdb|\\.dll\\s+injection|backdoor|trojan|keylogger)",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "",
            "mitre_name": "",
            "recommended_action": "Isolate system immediately",
        },
    },
    {
        "name": "File Upload Attempt",
        "description": "File upload attempt",
        "severity": "medium",
        "pattern": r"(upload\\.php|file_upload|multipart/form-data)",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "",
            "mitre_name": "",
            "recommended_action": "Review upload validation",
        },
    },
    {
        "name": "Sensitive Data Exposure",
        "description": "Sensitive data in logs",
        "severity": "medium",
        "pattern": r"(password|secret|token|api[_-]?key|credential)",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "",
            "mitre_name": "",
            "recommended_action": "Review data handling procedures",
        },
    },
    {
        "name": "CSRF Validation Failure",
        "description": "CSRF token validation failed",
        "severity": "medium",
        "pattern": r"(csrf\\s+token|invalid\\s+csrf|anti-csrf)",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "",
            "mitre_name": "",
            "recommended_action": "Review CSRF protection",
        },
    },
    {
        "name": "SSRF Attempt",
        "description": "Server-Side Request Forgery attempt",
        "severity": "high",
        "pattern": r"(http[s]?://(localhost|127\\.0\\.0\\.1|metadata\\.aws)|file://)",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "",
            "mitre_name": "",
            "recommended_action": "Review URL validation",
        },
    },
    {
        "name": "LDAP Injection",
        "description": "LDAP injection attempt",
        "severity": "high",
        "pattern": r"(\*\)|\)\(|\(|\|\||\bmod\b)",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "",
            "mitre_name": "",
            "recommended_action": "Review LDAP authentication logs",
        },
    },
    {
        "name": "XML Injection",
        "description": "XML Injection/XXE attempt",
        "severity": "high",
        "pattern": r"(<!DOCTYPE|<!ENTITY|XXE|external\\s+entity)",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "",
            "mitre_name": "",
            "recommended_action": "Check XML parser configuration",
        },
    },
    {
        "name": "NoSQL Injection",
        "description": "NoSQL injection attempt",
        "severity": "high",
        "pattern": r"(\\$where|\\$regex|\\$ne|\\$gt|\\$lt|\\$in)",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "",
            "mitre_name": "",
            "recommended_action": "Review NoSQL database queries",
        },
    },
    {
        "name": "Suspicious Connection",
        "description": "Connection from anonymization service",
        "severity": "low",
        "pattern": r"(tor\\s|proxy|vpn|anonymizer)",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "",
            "mitre_name": "",
            "recommended_action": "Log for audit purposes",
        },
    },
    {
        "name": "API Abuse",
        "description": "API rate limit exceeded",
        "severity": "low",
        "pattern": r"(api\\s+rate\\s+limit|too\\s+many\\s+requests|429\\s)",
        "rule_type": "pattern",
        "metadata": {
            "mitre_id": "",
            "mitre_name": "",
            "recommended_action": "Review API usage patterns",
        },
    },
]


async def ensure_seed_rules() -> None:
    """Insert default detection rules if they do not already exist."""

    async with async_session_factory() as db:
        for rule in THREAT_RULES:
            await _upsert_rule(db, rule)
        await db.commit()


async def _upsert_rule(db: AsyncSession, rule_data: Dict) -> None:
    result = await db.execute(
        select(DetectionRule).where(DetectionRule.name == rule_data["name"])
    )
    existing = result.scalar_one_or_none()

    payload = {
        "description": rule_data["description"],
        "rule_type": rule_data.get("rule_type", "pattern"),
        "severity": rule_data["severity"],
        "pattern": rule_data["pattern"],
        "conditions": {"metadata": rule_data.get("metadata", {})},
        "is_enabled": True,
    }

    if existing:
        for key, value in payload.items():
            setattr(existing, key, value)
    else:
        db.add(DetectionRule(name=rule_data["name"], **payload))
