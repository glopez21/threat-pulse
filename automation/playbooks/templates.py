from typing import List, Dict, Any
from dataclasses import dataclass
from enum import Enum


class PlaybookCategory(str, Enum):
    MALWARE = "malware"
    PHISHING = "phishing"
    RANSOMWARE = "ransomware"
    BRUTE_FORCE = "brute_force"
    DATA_EXFIL = "data_exfiltration"
    DDoS = "ddos"
    INSIDER_THREAT = "insider_threat"
    NETWORK = "network"
    VULNERABILITY = "vulnerability"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    C2 = "c2_communication"
    SQL_INJECTION = "sql_injection"
    MITM = "mitm"
    ZERO_DAY = "zero_day"
    CREDENTIAL_THEFT = "credential_theft"


class ActionType(str, Enum):
    BLOCK_IP = "block_ip"
    BLOCK_DOMAIN = "block_domain"
    BLOCK_HASH = "block_hash"
    ISOLATE_HOST = "isolate_host"
    QUARANTINE_FILE = "quarantine_file"
    DISABLE_USER = "disable_user"
    RESET_PASSWORD = "reset_password"
    COLLECT_EVIDENCE = "collect_evidence"
    ANALYZE_SAMPLE = "analyze_sample"
    NOTIFY = "notify"
    ESCALATE = "escalate"
    CREATE_TICKET = "create_ticket"
    RUN_SCAN = "run_scan"
    UPDATE_FIREWALL = "update_firewall"
    NOTIFY_SOC = "notify_soc"
    BLOCK_PORT = "block_port"
    RATE_LIMIT = "rate_limit"
    ENABLE_2FA = "enable_2fa"
    REVOKE_TOKENS = "revoke_tokens"
    TAKE_SNAPSHOT = "take_snapshot"
    CAPTURE_PCAP = "capture_pcap"
    CHECK_LOGS = "check_logs"
    SANDBOX = "sandbox"
    YARA_SCAN = "yara_scan"
    UPDATE_RULE = "update_rule"
    BACKUP_DATA = "backup_data"
    RESTORE = "restore"
    KILL_PROCESS = "kill_process"


@dataclass
class PlaybookStep:
    order: int
    action: str
    description: str
    automated: bool
    tool: str = ""
    parameters: Dict[str, Any] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "order": self.order,
            "action": self.action,
            "description": self.description,
            "automated": self.automated,
            "tool": self.tool,
            "parameters": self.parameters or {},
        }


@dataclass
class PlaybookTemplate:
    name: str
    description: str
    category: PlaybookCategory
    severity: str
    steps: List[PlaybookStep]
    estimated_time: str
    automations: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "category": self.category.value,
            "severity": self.severity,
            "steps": [s.to_dict() for s in self.steps],
            "estimated_time": self.estimated_time,
            "automations": self.automations,
        }


MALWARE_DETECTION = PlaybookTemplate(
    name="Malware Detection & Containment",
    description="Detect, analyze, and contain malware infection",
    category=PlaybookCategory.MALWARE,
    severity="HIGH",
    steps=[
        PlaybookStep(
            1, "collect_evidence", "Collect initial evidence and logs", True, "sysinternals", {}
        ),
        PlaybookStep(2, "analyze_sample", "Send sample to sandbox", True, "hybrid_analysis", {}),
        PlaybookStep(3, "isolate_host", "Isolate affected host", True, "edr", {}),
        PlaybookStep(4, "block_hash", "Block malicious hash", True, "firewall", {}),
        PlaybookStep(5, "kill_process", "Terminate malicious processes", True, "edr", {}),
        PlaybookStep(6, "yara_scan", "Scan for additional infections", True, "yara", {}),
        PlaybookStep(7, "notify_soc", "Notify SOC team", True, "slack", {}),
    ],
    estimated_time="15 min",
    automations=5,
)

PHISHING_INVESTIGATION = PlaybookTemplate(
    name="Phishing Investigation",
    description="Investigate and respond to phishing attempt",
    category=PlaybookCategory.PHISHING,
    severity="MEDIUM",
    steps=[
        PlaybookStep(1, "analyze_email", "Analyze email headers", False, "mail", {}),
        PlaybookStep(2, "check_logs", "Check for other recipients", True, "siem", {}),
        PlaybookStep(3, "block_sender", "Block sender domain/IP", True, "firewall", {}),
        PlaybookStep(4, "quarantine", "Quarantine affected emails", True, "mta", {}),
        PlaybookStep(5, "reset_password", "Reset user passwords", True, "ad", {}),
        PlaybookStep(6, "notify", "Notify affected users", True, "mail", {}),
        PlaybookStep(7, "create_ticket", "Create tracking ticket", True, "jira", {}),
    ],
    estimated_time="30 min",
    automations=5,
)

RANSOMWARE_RESPONSE = PlaybookTemplate(
    name="Ransomware Response",
    description="Immediate response for ransomware incidents",
    category=PlaybookCategory.RANSOMWARE,
    severity="CRITICAL",
    steps=[
        PlaybookStep(1, "isolate_host", "Isolate affected systems", True, "edr", {}),
        PlaybookStep(2, "kill_process", "Stop ransomware processes", True, "edr", {}),
        PlaybookStep(3, "capture_pcap", "Capture network traffic", True, "tcpdump", {}),
        PlaybookStep(4, "collect_evidence", "Collect forensics", True, "forensics", {}),
        PlaybookStep(5, "backup_data", "Backup encrypted data", True, "backup", {}),
        PlaybookStep(6, "update_firewall", "Block C2 domains", True, "firewall", {}),
        PlaybookStep(7, "escalate", "Escalate to leadership", True, "pagerduty", {}),
    ],
    estimated_time="5 min",
    automations=6,
)

BRUTE_FORCE_DEFENSE = PlaybookTemplate(
    name="Brute Force Attack Defense",
    description="Respond to brute force authentication attempts",
    category=PlaybookCategory.BRUTE_FORCE,
    severity="MEDIUM",
    steps=[
        PlaybookStep(1, "check_logs", "Analyze auth logs", True, "siem", {}),
        PlaybookStep(2, "block_ip", "Block attacker IPs", True, "firewall", {}),
        PlaybookStep(3, "disable_user", "Lock compromised accounts", True, "ad", {}),
        PlaybookStep(4, "revoke_tokens", "Revoke active sessions", True, "oauth", {}),
        PlaybookStep(5, "enable_2fa", "Enforce 2FA", True, "ad", {}),
        PlaybookStep(6, "notify", "Notify affected users", True, "mail", {}),
    ],
    estimated_time="10 min",
    automations=4,
)

DATA_EXFILTRATION = PlaybookTemplate(
    name="Data Exfiltration Response",
    description="Respond to suspected data exfiltration",
    category=PlaybookCategory.DATA_EXFIL,
    severity="CRITICAL",
    steps=[
        PlaybookStep(1, "block_ip", "Block exfil destination", True, "firewall", {}),
        PlaybookStep(2, "capture_pcap", "Capture network flow", True, "netflow", {}),
        PlaybookStep(3, "isolate_host", "Isolate compromised host", True, "edr", {}),
        PlaybookStep(4, "collect_evidence", "Collect forensics", True, "forensics", {}),
        PlaybookStep(5, "backup_data", "Backup logs for investigation", True, "siem", {}),
        PlaybookStep(6, "escalate", "Escalate to DLP team", True, "pagerduty", {}),
    ],
    estimated_time="15 min",
    automations=5,
)

DDoS_MITIGATION = PlaybookTemplate(
    name="DDoS Mitigation",
    description="Respond to distributed denial of service",
    category=PlaybookCategory.DDoS,
    severity="HIGH",
    steps=[
        PlaybookStep(1, "check_logs", "Analyze traffic pattern", True, "siem", {}),
        PlaybookStep(2, "block_ip", "Block attack source IPs", True, "waf", {}),
        PlaybookStep(3, "rate_limit", "Apply rate limiting", True, "waf", {}),
        PlaybookStep(4, "update_firewall", "Update rules", True, "firewall", {}),
        PlaybookStep(5, "escalate", "Escalate to network team", True, "pagerduty", {}),
    ],
    estimated_time="10 min",
    automations=4,
)

INSIDER_THREAT = PlaybookTemplate(
    name="Insider Threat Investigation",
    description="Investigate potential insider threat",
    category=PlaybookCategory.INSIDER_THREAT,
    severity="HIGH",
    steps=[
        PlaybookStep(1, "check_logs", "Review access logs", False, "siem", {}),
        PlaybookStep(2, "take_snapshot", "Take mailbox snapshot", True, "exchange", {}),
        PlaybookStep(3, "disable_user", "Suspend user access", True, "ad", {}),
        PlaybookStep(4, "collect_evidence", "Collect digital evidence", True, "forensics", {}),
        PlaybookStep(5, "escalate", "Escalate to HR/Legal", True, "jira", {}),
    ],
    estimated_time="1 hour",
    automations=3,
)

NETWORK_INTRUSION = PlaybookTemplate(
    name="Network Intrusion Response",
    description="Respond to unauthorized network access",
    category=PlaybookCategory.NETWORK,
    severity="HIGH",
    steps=[
        PlaybookStep(1, "capture_pcap", "Capture network traffic", True, "tcpdump", {}),
        PlaybookStep(2, "block_ip", "Block attacker", True, "firewall", {}),
        PlaybookStep(3, "isolate_host", "Isolate compromised host", True, "edr", {}),
        PlaybookStep(4, "collect_evidence", "Collect forensics", True, "forensics", {}),
        PlaybookStep(5, "check_logs", "Determine scope", True, "siem", {}),
        PlaybookStep(6, "notify_soc", "Notify SOC", True, "slack", {}),
    ],
    estimated_time="20 min",
    automations=5,
)

VULNERABILITY_ASSESSMENT = PlaybookTemplate(
    name="Vulnerability Assessment",
    description="Assess critical vulnerability",
    category=PlaybookCategory.VULNERABILITY,
    severity="MEDIUM",
    steps=[
        PlaybookStep(1, "check_logs", "Identify affected systems", True, "siem", {}),
        PlaybookStep(2, "run_scan", "Run vulnerability scan", True, "nessus", {}),
        PlaybookStep(3, "update_firewall", "Apply mitigations", True, "firewall", {}),
        PlaybookStep(4, "create_ticket", "Track remediation", True, "jira", {}),
    ],
    estimated_time="1 hour",
    automations=3,
)

PRIVILEGE_ESCALATION = PlaybookTemplate(
    name="Privilege Escalation Response",
    description="Respond to privilege escalation attempt",
    category=PlaybookCategory.PRIVILEGE_ESCALATION,
    severity="HIGH",
    steps=[
        PlaybookStep(1, "check_logs", "Audit privilege changes", True, "siem", {}),
        PlaybookStep(2, "revoke_tokens", "Revoke admin tokens", True, "oauth", {}),
        PlaybookStep(3, "disable_user", "Disable compromised accounts", True, "ad", {}),
        PlaybookStep(4, "collect_evidence", "Collect forensics", True, "forensics", {}),
        PlaybookStep(5, "notify_soc", "Notify SOC", True, "slack", {}),
    ],
    estimated_time="15 min",
    automations=4,
)

C2_DETECTION = PlaybookTemplate(
    name="C2 Communication Detection",
    description="Respond to command & control traffic",
    category=PlaybookCategory.C2,
    severity="CRITICAL",
    steps=[
        PlaybookStep(1, "capture_pcap", "Capture C2 traffic", True, "tcpdump", {}),
        PlaybookStep(2, "block_domain", "Block C2 domain", True, "dns", {}),
        PlaybookStep(3, "block_ip", "Block C2 IP", True, "firewall", {}),
        PlaybookStep(4, "isolate_host", "Isolate infected host", True, "edr", {}),
        PlaybookStep(5, "collect_evidence", "Collect evidence", True, "forensics", {}),
        PlaybookStep(6, "escalate", "Escalate", True, "pagerduty", {}),
    ],
    estimated_time="10 min",
    automations=5,
)

SQL_INJECTION = PlaybookTemplate(
    name="SQL Injection Response",
    description="Respond to SQL injection attack",
    category=PlaybookCategory.SQL_INJECTION,
    severity="HIGH",
    steps=[
        PlaybookStep(1, "check_logs", "Analyze injection payload", True, "siem", {}),
        PlaybookStep(2, "block_ip", "Block attacker", True, "waf", {}),
        PlaybookStep(3, "update_firewall", "Update WAF rules", True, "waf", {}),
        PlaybookStep(4, "check_logs", "Check for data breach", True, "siem", {}),
        PlaybookStep(5, "create_ticket", "Create incident ticket", True, "jira", {}),
    ],
    estimated_time="15 min",
    automations=4,
)

MAN_IN_THE_MIDDLE = PlaybookTemplate(
    name="MITM Attack Response",
    description="Respond to man-in-the-middle attack",
    category=PlaybookCategory.MITM,
    severity="HIGH",
    steps=[
        PlaybookStep(1, "capture_pcap", "Capture traffic", True, "tcpdump", {}),
        PlaybookStep(2, "block_ip", "Block attacker", True, "firewall", {}),
        PlaybookStep(3, "isolate_host", "Isolate affected hosts", True, "edr", {}),
        PlaybookStep(4, "update_firewall", "Update network rules", True, "firewall", {}),
    ],
    estimated_time="15 min",
    automations=3,
)

ZERO_DAY_RESPONSE = PlaybookTemplate(
    name="Zero-Day Response",
    description="Initial response for unknown threats",
    category=PlaybookCategory.ZERO_DAY,
    severity="CRITICAL",
    steps=[
        PlaybookStep(1, "collect_evidence", "Collect all evidence", True, "forensics", {}),
        PlaybookStep(2, "capture_pcap", "Capture network", True, "tcpdump", {}),
        PlaybookStep(3, "isolate_host", "Isolate affected system", True, "edr", {}),
        PlaybookStep(4, "update_firewall", "Block at perimeter", True, "firewall", {}),
        PlaybookStep(5, "escalate", "Escalate to team", True, "pagerduty", {}),
    ],
    estimated_time="5 min",
    automations=4,
)

CREDENTIAL_THEFT = PlaybookTemplate(
    name="Credential Theft Response",
    description="Respond to stolen credentials",
    category=PlaybookCategory.CREDENTIAL_THEFT,
    severity="HIGH",
    steps=[
        PlaybookStep(1, "revoke_tokens", "Revoke all sessions", True, "oauth", {}),
        PlaybookStep(2, "reset_password", "Reset passwords", True, "ad", {}),
        PlaybookStep(3, "disable_user", "Disable affected accounts", True, "ad", {}),
        PlaybookStep(4, "check_logs", "Check for misuse", True, "siem", {}),
        PlaybookStep(5, "enable_2fa", "Enforce 2FA", True, "ad", {}),
        PlaybookStep(6, "notify", "Notify user", True, "mail", {}),
    ],
    estimated_time="15 min",
    automations=5,
)

PORT_SCAN = PlaybookTemplate(
    name="Port Scan Detection",
    description="Respond to port scanning activity",
    category=PlaybookCategory.NETWORK,
    severity="LOW",
    steps=[
        PlaybookStep(1, "check_logs", "Analyze scan patterns", True, "siem", {}),
        PlaybookStep(2, "block_ip", "Block scanner", True, "firewall", {}),
        PlaybookStep(3, "update_firewall", "Review firewall rules", False, "firewall", {}),
    ],
    estimated_time="5 min",
    automations=2,
)

WEB_ATTACK = PlaybookTemplate(
    name="Web Application Attack",
    description="Respond to web-based attacks",
    category=PlaybookCategory.SQL_INJECTION,
    severity="MEDIUM",
    steps=[
        PlaybookStep(1, "check_logs", "Analyze request logs", True, "siem", {}),
        PlaybookStep(2, "block_ip", "Block attacker", True, "waf", {}),
        PlaybookStep(3, "update_firewall", "Update WAF rules", True, "waf", {}),
        PlaybookStep(4, "check_logs", "Check for compromise", True, "siem", {}),
    ],
    estimated_time="10 min",
    automations=3,
)

SUSPICIOUS_LOGIN = PlaybookTemplate(
    name="Suspicious Login Detection",
    description="Respond to unusual login patterns",
    category=PlaybookCategory.CREDENTIAL_THEFT,
    severity="MEDIUM",
    steps=[
        PlaybookStep(1, "check_logs", "Analyze login history", True, "siem", {}),
        PlaybookStep(2, "revoke_tokens", "Revoke sessions", True, "oauth", {}),
        PlaybookStep(3, "notify", "Notify user", True, "mail", {}),
        PlaybookStep(4, "enable_2fa", "Enforce 2FA", True, "ad", {}),
    ],
    estimated_time="10 min",
    automations=3,
)

MALICIOUS_USB = PlaybookTemplate(
    name="Malicious USB Detection",
    description="Respond to suspicious USB devices",
    category=PlaybookCategory.MALWARE,
    severity="HIGH",
    steps=[
        PlaybookStep(1, "collect_evidence", "Collect device info", True, "edr", {}),
        PlaybookStep(2, "isolate_host", "Isolate affected system", True, "edr", {}),
        PlaybookStep(3, "run_scan", "Scan for malware", True, "av", {}),
        PlaybookStep(4, "collect_evidence", "Forensic acquisition", True, "forensics", {}),
    ],
    estimated_time="20 min",
    automations=3,
)

CLOUD_ABUSE = PlaybookTemplate(
    name="Cloud Resource Abuse",
    description="Respond to cloud resource abuse",
    category=PlaybookCategory.INSIDER_THREAT,
    severity="MEDIUM",
    steps=[
        PlaybookStep(1, "check_logs", "Audit cloud logs", True, "cloudtrail", {}),
        PlaybookStep(2, "take_snapshot", "Snapshot resources", True, "cloud", {}),
        PlaybookStep(3, "disable_user", "Suspend cloud access", True, "cloud", {}),
        PlaybookStep(4, "escalate", "Escalate to cloud team", True, "jira", {}),
    ],
    estimated_time="15 min",
    automations=3,
)

API_ABUSE = PlaybookTemplate(
    name="API Abuse Response",
    description="Respond to API abuse or rate limiting",
    category=PlaybookCategory.BRUTE_FORCE,
    severity="MEDIUM",
    steps=[
        PlaybookStep(1, "check_logs", "Analyze API logs", True, "siem", {}),
        PlaybookStep(2, "block_ip", "Block abusers", True, "api_gateway", {}),
        PlaybookStep(3, "rate_limit", "Implement rate limiting", True, "api_gateway", {}),
    ],
    estimated_time="10 min",
    automations=2,
)

DNS_TUNNELING = PlaybookTemplate(
    name="DNS Tunneling Detection",
    description="Detect and block DNS tunneling",
    category=PlaybookCategory.C2,
    severity="HIGH",
    steps=[
        PlaybookStep(1, "capture_pcap", "Capture DNS traffic", True, "dns", {}),
        PlaybookStep(2, "block_domain", "Block tunneling domains", True, "dns", {}),
        PlaybookStep(3, "check_logs", "Analyze DNS queries", True, "siem", {}),
        PlaybookStep(4, "isolate_host", "Isolate affected host", True, "edr", {}),
    ],
    estimated_time="15 min",
    automations=3,
)

FILELESS_ATTACK = PlaybookTemplate(
    name="Fileless Attack Response",
    description="Respond to memory-based attacks",
    category=PlaybookCategory.MALWARE,
    severity="HIGH",
    steps=[
        PlaybookStep(1, "collect_memory", "Collect memory dump", True, "winpmem", {}),
        PlaybookStep(2, "isolate_host", "Isolate system", True, "edr", {}),
        PlaybookStep(3, "check_logs", "Analyze process logs", True, "siem", {}),
        PlaybookStep(4, "collect_evidence", "Collect evidence", True, "forensics", {}),
    ],
    estimated_time="20 min",
    automations=3,
)

ROOTKIT_DETECTION = PlaybookTemplate(
    name="Rootkit Detection",
    description="Detect and remove rootkits",
    category=PlaybookCategory.MALWARE,
    severity="CRITICAL",
    steps=[
        PlaybookStep(1, "collect_evidence", "Collect evidence", True, "forensics", {}),
        PlaybookStep(2, "run_scan", "Run rootkit scanner", True, "rkhunter", {}),
        PlaybookStep(3, "isolate_host", "Isolate system", True, "edr", {}),
        PlaybookStep(4, "rebuild", "Recommend rebuild", False, "jira", {}),
    ],
    estimated_time="30 min",
    automations=3,
)

SUPPLY_CHAIN = PlaybookTemplate(
    name="Supply Chain Attack",
    description="Respond to compromised dependencies",
    category=PlaybookCategory.MALWARE,
    severity="CRITICAL",
    steps=[
        PlaybookStep(1, "check_logs", "Audit dependencies", True, "siem", {}),
        PlaybookStep(2, "quarantine_file", "Quarantine files", True, "edr", {}),
        PlaybookStep(3, "update_rule", "Update detection rules", True, "siem", {}),
        PlaybookStep(4, "escalate", "Escalate to dev team", True, "jira", {}),
    ],
    estimated_time="20 min",
    automations=3,
)

CRYPTOJACKING = PlaybookTemplate(
    name="Cryptojacking Detection",
    description="Detect cryptocurrency mining",
    category=PlaybookCategory.MALWARE,
    severity="MEDIUM",
    steps=[
        PlaybookStep(1, "check_logs", "Analyze CPU usage", True, "siem", {}),
        PlaybookStep(2, "kill_process", "Kill mining processes", True, "edr", {}),
        PlaybookStep(3, "block_domain", "Block mining pools", True, "firewall", {}),
        PlaybookStep(4, "isolate_host", "Isolate infected host", True, "edr", {}),
    ],
    estimated_time="10 min",
    automations=3,
)

IoT_BREACH = PlaybookTemplate(
    name="IoT Device Breach",
    description="Respond to compromised IoT devices",
    category=PlaybookCategory.NETWORK,
    severity="HIGH",
    steps=[
        PlaybookStep(1, "isolate_host", "Isolate IoT device", True, "network", {}),
        PlaybookStep(2, "check_logs", "Analyze device logs", True, "siem", {}),
        PlaybookStep(3, "update_firewall", "Update network rules", True, "firewall", {}),
        PlaybookStep(4, "escalate", "Escalate to OT team", True, "jira", {}),
    ],
    estimated_time="15 min",
    automations=3,
)

EMAIL_BOMBING = PlaybookTemplate(
    name="Email Bombing",
    description="Respond to email flooding attack",
    category=PlaybookCategory.DDoS,
    severity="LOW",
    steps=[
        PlaybookStep(1, "rate_limit", "Apply rate limiting", True, "mta", {}),
        PlaybookStep(2, "block_ip", "Block sources", True, "firewall", {}),
        PlaybookStep(3, "quarantine", "Quarantine emails", True, "mta", {}),
    ],
    estimated_time="10 min",
    automations=2,
)

SOCIAL_ENGINEERING = PlaybookTemplate(
    name="Social Engineering Attack",
    description="Respond to social engineering attempts",
    category=PlaybookCategory.PHISHING,
    severity="MEDIUM",
    steps=[
        PlaybookStep(1, "analyze_email", "Analyze communications", False, "mail", {}),
        PlaybookStep(2, "check_logs", "Check for compromise", True, "siem", {}),
        PlaybookStep(3, "notify", "Notify affected staff", True, "mail", {}),
        PlaybookStep(4, "create_ticket", "Track incident", True, "jira", {}),
    ],
    estimated_time="20 min",
    automations=2,
)

LATERAL_MOVEMENT = PlaybookTemplate(
    name="Lateral Movement Detection",
    description="Respond to lateral movement",
    category=PlaybookCategory.NETWORK,
    severity="CRITICAL",
    steps=[
        PlaybookStep(1, "block_ip", "Block movement path", True, "firewall", {}),
        PlaybookStep(2, "isolate_host", "Isolate compromised host", True, "edr", {}),
        PlaybookStep(3, "collect_evidence", "Collect forensics", True, "forensics", {}),
        PlaybookStep(4, "check_logs", "Determine scope", True, "siem", {}),
        PlaybookStep(5, "escalate", "Escalate", True, "pagerduty", {}),
    ],
    estimated_time="15 min",
    automations=4,
)

WIFI_EAVESDROP = PlaybookTemplate(
    name="WiFi Eavesdropping",
    description="Respond to rogue access points",
    category=PlaybookCategory.MITM,
    severity="MEDIUM",
    steps=[
        PlaybookStep(1, "check_logs", "Analyze wireless logs", True, "siem", {}),
        PlaybookStep(2, "update_firewall", "Update AP rules", True, "wireless", {}),
        PlaybookStep(3, "notify_soc", "Notify SOC", True, "slack", {}),
    ],
    estimated_time="10 min",
    automations=2,
)

BACKDOOR_DETECTION = PlaybookTemplate(
    name="Backdoor Detection",
    description="Detect and remove backdoors",
    category=PlaybookCategory.C2,
    severity="CRITICAL",
    steps=[
        PlaybookStep(1, "block_ip", "Block backdoor connection", True, "firewall", {}),
        PlaybookStep(2, "kill_process", "Kill backdoor process", True, "edr", {}),
        PlaybookStep(3, "collect_evidence", "Collect forensics", True, "forensics", {}),
        PlaybookStep(4, "update_rule", "Update detection", True, "siem", {}),
    ],
    estimated_time="20 min",
    automations=3,
)

CERTIFICATE_THEFT = PlaybookTemplate(
    name="Certificate Theft",
    description="Respond to stolen certificates",
    category=PlaybookCategory.CREDENTIAL_THEFT,
    severity="HIGH",
    steps=[
        PlaybookStep(1, "revoke_tokens", "Revoke certificates", True, "pki", {}),
        PlaybookStep(2, "update_firewall", "Update TLS rules", True, "firewall", {}),
        PlaybookStep(3, "notify", "Notify affected services", True, "slack", {}),
    ],
    estimated_time="15 min",
    automations=2,
)

DATABASE_ABUSE = PlaybookTemplate(
    name="Database Attack",
    description="Respond to database attacks",
    category=PlaybookCategory.SQL_INJECTION,
    severity="CRITICAL",
    steps=[
        PlaybookStep(1, "check_logs", "Analyze DB logs", True, "siem", {}),
        PlaybookStep(2, "block_ip", "Block attacker", True, "firewall", {}),
        PlaybookStep(3, "collect_evidence", "Audit queries", True, "db", {}),
        PlaybookStep(4, "update_rule", "Update WAF", True, "waf", {}),
    ],
    estimated_time="15 min",
    automations=3,
)

ADWARE_DETECTION = PlaybookTemplate(
    name="Adware/Spyware Removal",
    description="Remove unwanted software",
    category=PlaybookCategory.MALWARE,
    severity="LOW",
    steps=[
        PlaybookStep(1, "run_scan", "Detect unwanted software", True, "av", {}),
        PlaybookStep(2, "quarantine_file", "Remove software", True, "av", {}),
        PlaybookStep(3, "check_logs", "Verify removal", True, "siem", {}),
    ],
    estimated_time="15 min",
    automations=2,
)

SLOWLORIS = PlaybookTemplate(
    name="Slowloris Attack",
    description="Respond to slow HTTP attacks",
    category=PlaybookCategory.DDoS,
    severity="MEDIUM",
    steps=[
        PlaybookStep(1, "check_logs", "Analyze connections", True, "siem", {}),
        PlaybookStep(2, "block_ip", "Block attackers", True, "waf", {}),
        PlaybookStep(3, "update_firewall", "Update timeout rules", True, "waf", {}),
    ],
    estimated_time="10 min",
    automations=2,
)

VPN_BREACH = PlaybookTemplate(
    name="VPN Breach",
    description="Respond to VPN compromise",
    category=PlaybookCategory.CREDENTIAL_THEFT,
    severity="HIGH",
    steps=[
        PlaybookStep(1, "revoke_tokens", "Revoke VPN tokens", True, "vpn", {}),
        PlaybookStep(2, "disable_user", "Disable VPN users", True, "vpn", {}),
        PlaybookStep(3, "check_logs", "Audit VPN logs", True, "siem", {}),
        PlaybookStep(4, "enable_2fa", "Enforce 2FA", True, "vpn", {}),
    ],
    estimated_time="15 min",
    automations=3,
)

S3_BUCKETS = PlaybookTemplate(
    name="S3 Bucket Exposure",
    description="Respond to open S3 buckets",
    category=PlaybookCategory.DATA_EXFIL,
    severity="HIGH",
    steps=[
        PlaybookStep(1, "take_snapshot", "Snapshot buckets", True, "cloud", {}),
        PlaybookStep(2, "update_firewall", "Block public access", True, "cloud", {}),
        PlaybookStep(3, "check_logs", "Audit access logs", True, "cloudtrail", {}),
        PlaybookStep(4, "escalate", "Escalate to cloud team", True, "jira", {}),
    ],
    estimated_time="20 min",
    automations=3,
)

ZERO_DAY_MALWARE = PlaybookTemplate(
    name="Unknown Malware",
    description="Initial response for unknown malware",
    category=PlaybookCategory.ZERO_DAY,
    severity="HIGH",
    steps=[
        PlaybookStep(1, "analyze_sample", "Analyze sample", True, "sandbox", {}),
        PlaybookStep(2, "isolate_host", "Isolate system", True, "edr", {}),
        PlaybookStep(3, "collect_evidence", "Collect evidence", True, "forensics", {}),
        PlaybookStep(4, "update_rule", "Create detection rule", True, "siem", {}),
    ],
    estimated_time="30 min",
    automations=3,
)

KUBERNETES_BREACH = PlaybookTemplate(
    name="Kubernetes Breach",
    description="Respond to K8s compromises",
    category=PlaybookCategory.NETWORK,
    severity="CRITICAL",
    steps=[
        PlaybookStep(1, "isolate_pod", "Isolate affected pods", True, "k8s", {}),
        PlaybookStep(2, "collect_evidence", "Collect K8s logs", True, "k8s", {}),
        PlaybookStep(3, "update_firewall", "Update network policies", True, "k8s", {}),
        PlaybookStep(4, "escalate", "Escalate", True, "pagerduty", {}),
    ],
    estimated_time="20 min",
    automations=3,
)

WANNACRY = PlaybookTemplate(
    name="WannaCry-style Attack",
    description="Response for SMB worm attacks",
    category=PlaybookCategory.RANSOMWARE,
    severity="CRITICAL",
    steps=[
        PlaybookStep(1, "block_port", "Block SMB ports", True, "firewall", {}),
        PlaybookStep(2, "isolate_host", "Isolate systems", True, "edr", {}),
        PlaybookStep(3, "update_firewall", "Update patches", True, "siem", {}),
        PlaybookStep(4, "notify_soc", "Notify immediately", True, "pagerduty", {}),
    ],
    estimated_time="5 min",
    automations=3,
)

RADIUS_ATTACK = PlaybookTemplate(
    name="RADIUS Attack",
    description="Respond to RADIUS auth attacks",
    category=PlaybookCategory.BRUTE_FORCE,
    severity="MEDIUM",
    steps=[
        PlaybookStep(1, "check_logs", "Analyze RADIUS logs", True, "siem", {}),
        PlaybookStep(2, "block_ip", "Block attackers", True, "nas", {}),
        PlaybookStep(3, "update_firewall", "Update auth rules", True, "nas", {}),
    ],
    estimated_time="15 min",
    automations=2,
)

DRIVE_BY = PlaybookTemplate(
    name="Drive-by Download",
    description="Respond to drive-by downloads",
    category=PlaybookCategory.MALWARE,
    severity="MEDIUM",
    steps=[
        PlaybookStep(1, "block_url", "Block malicious URL", True, "dns", {}),
        PlaybookStep(2, "block_ip", "Block server", True, "firewall", {}),
        PlaybookStep(3, "check_logs", "Identify victims", True, "siem", {}),
        PlaybookStep(4, "notify", "Notify users", True, "mail", {}),
    ],
    estimated_time="15 min",
    automations=3,
)

BEC_SCAMD = PlaybookTemplate(
    name="Business Email Compromise",
    description="Respond to BEC scams",
    category=PlaybookCategory.PHISHING,
    severity="HIGH",
    steps=[
        PlaybookStep(1, "check_logs", "Audit email threads", True, "siem", {}),
        PlaybookStep(2, "quarantine", "Quarantine emails", True, "mta", {}),
        PlaybookStep(3, "take_snapshot", "Snapshot accounts", True, "exchange", {}),
        PlaybookStep(4, "escalate", "Escalate to finance", True, "jira", {}),
    ],
    estimated_time="30 min",
    automations=3,
)

TYPOSQUATTING = PlaybookTemplate(
    name="Typosquatting Detection",
    description="Detect domain impersonation",
    category=PlaybookCategory.PHISHING,
    severity="LOW",
    steps=[
        PlaybookStep(1, "check_logs", "Monitor domain", True, "siem", {}),
        PlaybookStep(2, "block_domain", "Block impersonating domain", True, "dns", {}),
        PlaybookStep(3, "notify", "Notify brand team", True, "jira", {}),
    ],
    estimated_time="10 min",
    automations=2,
)

PASS_THE_HASH = PlaybookTemplate(
    name="Pass-the-Hash",
    description="Respond to PtH attacks",
    category=PlaybookCategory.CREDENTIAL_THEFT,
    severity="CRITICAL",
    steps=[
        PlaybookStep(1, "revoke_tokens", "Clear tickets", True, "ad", {}),
        PlaybookStep(2, "disable_user", "Reset credentials", True, "ad", {}),
        PlaybookStep(3, "collect_evidence", "Collect forensics", True, "forensics", {}),
        PlaybookStep(4, "check_logs", "Audit lateral movement", True, "siem", {}),
    ],
    estimated_time="15 min",
    automations=3,
)

DLL_HIJACK = PlaybookTemplate(
    name="DLL Hijacking",
    description="Respond to DLL injection",
    category=PlaybookCategory.MALWARE,
    severity="MEDIUM",
    steps=[
        PlaybookStep(1, "check_logs", "Analyze DLL loads", True, "siem", {}),
        PlaybookStep(2, "kill_process", "Terminate processes", True, "edr", {}),
        PlaybookStep(3, "update_rule", "Update rules", True, "siem", {}),
    ],
    estimated_time="15 min",
    automations=2,
)

WIFI_PROBING = PlaybookTemplate(
    name="WiFi Probe Request",
    description="Respond to probe requests",
    category=PlaybookCategory.INSIDER_THREAT,
    severity="LOW",
    steps=[
        PlaybookStep(1, "check_logs", "Analyze probes", True, "wireless", {}),
        PlaybookStep(2, "update_firewall", "Update rules", True, "wireless", {}),
    ],
    estimated_time="5 min",
    automations=1,
)

BLE_ATTACK = PlaybookTemplate(
    name="BLE Attack",
    description="Respond to Bluetooth attacks",
    category=PlaybookCategory.NETWORK,
    severity="MEDIUM",
    steps=[
        PlaybookStep(1, "check_logs", "Analyze BLE traffic", True, "siem", {}),
        PlaybookStep(2, "update_firewall", "Disable BLE", True, "endpoint", {}),
        PlaybookStep(3, "notify_soc", "Notify", True, "slack", {}),
    ],
    estimated_time="10 min",
    automations=2,
)

RFID_CLONING = PlaybookTemplate(
    name="RFID Cloning",
    description="Respond to RFID attacks",
    category=PlaybookCategory.CREDENTIAL_THEFT,
    severity="MEDIUM",
    steps=[
        PlaybookStep(1, "check_logs", "Audit access logs", True, "siem", {}),
        PlaybookStep(2, "update_firewall", "Update access rules", True, "physical", {}),
        PlaybookStep(3, "escalate", "Escalate to physical security", True, "jira", {}),
    ],
    estimated_time="15 min",
    automations=2,
)

JAMMING = PlaybookTemplate(
    name="Signal Jamming",
    description="Respond to jamming attacks",
    category=PlaybookCategory.DDoS,
    severity="MEDIUM",
    steps=[
        PlaybookStep(1, "check_logs", "Analyze interference", True, "wireless", {}),
        PlaybookStep(2, "update_firewall", "Adjust frequencies", True, "wireless", {}),
        PlaybookStep(3, "escalate", "Escalate to OT team", True, "jira", {}),
    ],
    estimated_time="10 min",
    automations=2,
)

RFID_SPOOFING = PlaybookTemplate(
    name="RFID Spoofing",
    description="Respond to RFID spoofing",
    category=PlaybookCategory.CREDENTIAL_THEFT,
    severity="MEDIUM",
    steps=[
        PlaybookStep(1, "check_logs", "Audit access logs", True, "physical", {}),
        PlaybookStep(2, "update_firewall", "Update access rules", True, "physical", {}),
    ],
    estimated_time="10 min",
    automations=2,
)

DARK_WEB = PlaybookTemplate(
    name="Dark Web Alert",
    description="Respond to dark web alerts",
    category=PlaybookCategory.CREDENTIAL_THEFT,
    severity="HIGH",
    steps=[
        PlaybookStep(1, "check_logs", "Audit compromised credentials", True, "siem", {}),
        PlaybookStep(2, "reset_password", "Reset passwords", True, "ad", {}),
        PlaybookStep(3, "enable_2fa", "Enforce 2FA", True, "ad", {}),
        PlaybookStep(4, "notify", "Notify users", True, "mail", {}),
    ],
    estimated_time="30 min",
    automations=3,
)

HARDENING_AUDIT = PlaybookTemplate(
    name="Security Hardening Audit",
    description="Post-incident hardening review",
    category=PlaybookCategory.VULNERABILITY,
    severity="LOW",
    steps=[
        PlaybookStep(1, "check_logs", "Analyze incident", True, "siem", {}),
        PlaybookStep(2, "run_scan", "Security scan", True, "nessus", {}),
        PlaybookStep(3, "create_ticket", "Track findings", True, "jira", {}),
    ],
    estimated_time="1 hour",
    automations=2,
)


BASE_PLAYBOOKS = [
    MALWARE_DETECTION,
    PHISHING_INVESTIGATION,
    RANSOMWARE_RESPONSE,
    BRUTE_FORCE_DEFENSE,
    DATA_EXFILTRATION,
    DDoS_MITIGATION,
    INSIDER_THREAT,
    NETWORK_INTRUSION,
    VULNERABILITY_ASSESSMENT,
    PRIVILEGE_ESCALATION,
    C2_DETECTION,
    SQL_INJECTION,
    MAN_IN_THE_MIDDLE,
    ZERO_DAY_RESPONSE,
    CREDENTIAL_THEFT,
    PORT_SCAN,
    WEB_ATTACK,
    SUSPICIOUS_LOGIN,
    MALICIOUS_USB,
    CLOUD_ABUSE,
    API_ABUSE,
    DNS_TUNNELING,
    FILELESS_ATTACK,
    ROOTKIT_DETECTION,
    SUPPLY_CHAIN,
    CRYPTOJACKING,
    IoT_BREACH,
    EMAIL_BOMBING,
    SOCIAL_ENGINEERING,
    LATERAL_MOVEMENT,
    WIFI_EAVESDROP,
    BACKDOOR_DETECTION,
    CERTIFICATE_THEFT,
    DATABASE_ABUSE,
    ADWARE_DETECTION,
    SLOWLORIS,
    VPN_BREACH,
    S3_BUCKETS,
    ZERO_DAY_MALWARE,
    KUBERNETES_BREACH,
    WANNACRY,
    RADIUS_ATTACK,
    DRIVE_BY,
    BEC_SCAMD,
    TYPOSQUATTING,
    PASS_THE_HASH,
    DLL_HIJACK,
    WIFI_PROBING,
    BLE_ATTACK,
    RFID_CLONING,
    JAMMING,
    RFID_SPOOFING,
    DARK_WEB,
    HARDENING_AUDIT,
]


def get_all_templates() -> List[Dict[str, Any]]:
    return [p.to_dict() for p in BASE_PLAYBOOKS]


def get_template(name: str) -> PlaybookTemplate:
    for p in BASE_PLAYBOOKS:
        if p.name == name:
            return p
    raise ValueError(f"Template not found: {name}")


def get_templates_by_category(category: PlaybookCategory) -> List[Dict[str, Any]]:
    return [p.to_dict() for p in BASE_PLAYBOOKS if p.category == category]
