"""
ThreatPulse Data Simulator
===========================

This module generates realistic security data for the ThreatPulse platform.
It creates simulated network traffic, security incidents, log entries, and
other security events that SOC analysts would encounter in real environments.

Purpose:
- Practice incident response without real threats
- Test detection rules and alerts
- Train SOC team members
- Demo platform capabilities

Key Components:
- DataGenerator: Class for generating realistic random data
- Simulator: Handles async event sending to APIs
- Attack Patterns: Predefined attack scenarios

Data Types Generated:
- Security incidents (with evidence, timeline)
- SIEM log entries (firewall, IDS, auth, DNS, web server)
- Network flows (traffic patterns, anomalies)
- Vulnerability findings (CVEs, CVSS scores)
- Threat intelligence entries (IPs, domains, hashes)

Usage:
    # Basic usage
    python data_generator.py --rate 5.0

    # With custom target
    python data_generator.py --url http://localhost --rate 2.0

Dependencies:
- httpx: Async HTTP client for API calls
- faker: Generates realistic fake data
- asyncio: For concurrent event generation
"""

# Standard Library Imports
import random  # Random number generation
import time  # Time scheduling
import json  # JSON encoding (for debugging)
import asyncio  # Async/await for concurrent operations
import argparse  # Command-line argument parsing
from datetime import datetime, timedelta  # Date/time handling
from typing import List, Dict, Any, Optional  # Type hints
from dataclasses import dataclass, asdict  # Data classes
from enum import Enum  # Enumerations

# Third-Party Imports
import httpx  # Async HTTP client
from faker import Faker  # Fake data generation

# ================================================================================
# INITIALIZATION
# ================================================================================

"""
Faker Instance

Faker generates realistic fake data for:
- Names, emails, addresses
- IP addresses, domain names
- Timestamps, UUIDs
- User agents, URLs

The instance is used throughout the generator for random data.
"""
fake = Faker()

# ================================================================================
# CONFIGURATION
# ================================================================================

"""
BASE_URL: The base URL for API endpoints
SERVICES: Mapping of service names to API endpoints

These endpoints receive the generated data:
- incident: Security incidents
- siem: Log entries
- network: Network flows
- vuln: Vulnerability findings
- threatintel: Threat intelligence entries
"""
BASE_URL = "http://localhost"


def get_endpoints():
    """Get API endpoints with current BASE_URL"""
    return {
        "incident": f"{BASE_URL}/api/incident/api/v1/incidents",
        "siem": f"{BASE_URL}/api/siem/api/v1/logs",
        "network": f"{BASE_URL}/api/network/api/v1/flows",
        "vuln": f"{BASE_URL}/api/vuln/api/v1/vulnerabilities",
        "threatintel": f"{BASE_URL}/api/threatintel/api/v1/entries",
    }


SERVICES = get_endpoints()

# ================================================================================
# ENUMERATIONS
# ================================================================================

"""
Severity Levels

Used to classify the impact of security events:
- LOW: Minor issues requiring minimal attention
- MEDIUM: Notable issues requiring investigation
- HIGH: Significant issues requiring prompt action
- CRITICAL: Urgent issues requiring immediate action
"""


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


"""
Incident Status

Tracks the lifecycle of a security incident:
- NEW: Just created, not yet triaged
- INVESTIGATING: Analyst is working on it
- RESOLVED: Issue fixed, awaiting closure
- CLOSED: Incident fully resolved and documented
"""


class IncidentStatus(str, Enum):
    NEW = "new"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    CLOSED = "closed"


"""
Log Severity Levels

Standard syslog-style severity levels:
- DEBUG: Development/debugging information
- INFO: Normal operational messages
- WARNING: Something potentially concerning
- ERROR: Something failed
- CRITICAL: Major failure or security event
"""


class LogLevel(str, Enum):
    DEBUG = "debug"
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


"""
Network Protocols

Common network protocols for traffic simulation:
- TCP: Transmission Control Protocol (reliable)
- UDP: User Datagram Protocol (fast, unreliable)
- ICMP: Internet Control Message Protocol (ping)
- HTTP: Hypertext Transfer Protocol (web)
- HTTPS: HTTP Secure (encrypted web)
- DNS: Domain Name System (name resolution)
- SSH: Secure Shell (remote access)
- FTP: File Transfer Protocol (file transfer)
"""


class Protocol(str, Enum):
    TCP = "TCP"
    UDP = "UDP"
    ICMP = "ICMP"
    HTTP = "HTTP"
    HTTPS = "HTTPS"
    DNS = "DNS"
    SSH = "SSH"
    FTP = "FTP"


# ================================================================================
# ATTACK DEFINITIONS
# ================================================================================

"""
ATTACK_TYPES: Predefined Attack Patterns

Each attack type defines:
- name: Human-readable attack name
- severity: Default severity level
- description: What the attack does

These match real-world attack patterns from:
- MITRE ATT&CK Framework
- Common threatactor behaviors
- Typical SOC incident patterns

Used by generate_incident() to create realistic incidents.
"""
ATTACK_TYPES = [
    # Reconnaissance: Attacker gathering information
    {
        "name": "Port Scan",
        "severity": Severity.MEDIUM,
        "description": "Reconnaissance activity detected",
    },
    # Credential Attacks: Attempting to gain access
    {
        "name": "Brute Force SSH",
        "severity": Severity.HIGH,
        "description": "SSH brute force attack from external IP",
    },
    {
        "name": "Credential Stuffing",
        "severity": Severity.HIGH,
        "description": "Automated credential testing",
    },
    # Web Application Attacks: Exploiting web vulnerabilities
    {
        "name": "SQL Injection",
        "severity": Severity.HIGH,
        "description": "SQL injection attempt in web application",
    },
    {
        "name": "XSS Attack",
        "severity": Severity.MEDIUM,
        "description": "Cross-site scripting attempt",
    },
    # Availability Attacks: Disrupting services
    {
        "name": "DDoS Attack",
        "severity": Severity.CRITICAL,
        "description": "Distributed denial of service attack",
    },
    # Malware: Malicious software
    {
        "name": "Malware C2",
        "severity": Severity.CRITICAL,
        "description": "Command and control communication detected",
    },
    {
        "name": "Ransomware Activity",
        "severity": Severity.CRITICAL,
        "description": "Ransomware behavior detected",
    },
    # Social Engineering: Human-targeted attacks
    {
        "name": "Phishing Campaign",
        "severity": Severity.HIGH,
        "description": "Phishing URLs detected in traffic",
    },
    # Data Attacks: Stealing or damaging data
    {
        "name": "Data Exfiltration",
        "severity": Severity.CRITICAL,
        "description": "Large data transfer to suspicious destination",
    },
    # Post-Exploitation: Actions after initial compromise
    {
        "name": "Privilege Escalation",
        "severity": Severity.HIGH,
        "description": "Unauthorized privilege escalation",
    },
    {
        "name": "Lateral Movement",
        "severity": Severity.HIGH,
        "description": "Suspicious internal network traversal",
    },
]

"""
MALICIOUS_IPS: Known Bad IP Addresses

These IPs represent known malicious sources from:
- Botnet command and control servers
- Known attack infrastructure
- Threat intelligence feeds

Used to generate traffic from suspicious sources.
In production, this would come from TI feeds like:
- MISP
- VirusTotal
- AlienVault OTX
"""
MALICIOUS_IPS = [
    "45.33.32.156",  # Example malicious IP
    "185.220.101.34",  # Tor exit node
    "192.42.116.22",  # Known C2 server
    "23.129.64.100",  # Scanner/brute force source
    "198.96.155.3",  # Botnet controller
    "185.56.80.65",  # Phishing infrastructure
    "104.244.76.13",  # Malware distribution
    "51.15.43.205",  # Scanner
    "91.219.29.41",  # C2 server
    "178.62.197.82",  # Attack infrastructure
    "198.98.49.168",  # Known bad actor
    "192.241.234.54",  # Scanner
]

"""
INTERNAL_SUBNETS: Private IP Ranges

RFC 1918 private address spaces:
- 10.0.0.0/8: Large networks (Class A)
- 172.16.0.0/12: Medium networks (Class B)
- 192.168.0.0/16: Small networks (Class C)

Used to generate realistic internal traffic.
"""
INTERNAL_SUBNETS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]

"""
COMMON_PORTS: Well-Known Port Numbers

Maps port numbers to service names for:
- Realistic traffic patterns
- Service identification
- Port-based classification

Most common services and their default ports.
"""
COMMON_PORTS = {
    21: "FTP",  # File Transfer Protocol
    22: "SSH",  # Secure Shell
    23: "Telnet",  # Remote terminal (insecure)
    25: "SMTP",  # Email sending
    53: "DNS",  # Domain name resolution
    80: "HTTP",  # Web traffic
    110: "POP3",  # Email retrieval
    143: "IMAP",  # Email retrieval
    443: "HTTPS",  # Encrypted web
    445: "SMB",  # Windows file sharing
    993: "IMAPS",  # Secure IMAP
    995: "POP3S",  # Secure POP3
    1433: "MSSQL",  # Microsoft SQL Server
    1521: "Oracle",  # Oracle Database
    3306: "MySQL",  # MySQL Database
    3389: "RDP",  # Windows Remote Desktop
    5432: "PostgreSQL",  # PostgreSQL Database
    5900: "VNC",  # Virtual Network Computing
    6379: "Redis",  # Redis Cache
    8080: "HTTP-Alt",  # Alternative HTTP
    8443: "HTTPS-Alt",  # Alternative HTTPS
    27017: "MongoDB",  # MongoDB Database
}

# ================================================================================
# SIMULATED ASSETS
# ================================================================================

"""
ANALYSTS: SOC Analyst Usernames

Used for:
- Incident assignment
- Auth log generation
- Realistic attribution
"""
ANALYSTS = ["john.doe", "jane.smith", "admin", "security.team", "soc.analyst"]

"""
SERVERS: Server Hostnames

Internal servers for incident targets.
Naming convention: server-XX (01-20)
"""
SERVERS = [f"server-{i:02d}" for i in range(1, 21)]

"""
WORKSTATIONS: Workstation Hostnames

End-user systems for incident targets.
Naming convention: ws-XXX (001-050)
"""
WORKSTATIONS = [f"ws-{i:03d}" for i in range(1, 51)]

"""
WEB_SERVERS: Web Server Hostnames

Public-facing web servers.
"""
WEB_SERVERS = ["web-prod-01", "web-prod-02", "web-dev-01", "api-gateway-01"]

"""
DB_SERVERS: Database Server Hostnames

Database infrastructure.
"""
DB_SERVERS = ["db-primary", "db-replica-01", "db-replica-02"]

# ================================================================================
# DATA GENERATOR CLASS
# ================================================================================


class DataGenerator:
    """
    Data Generator for Security Events

    This class generates realistic security data for SOC practice.
    Each method creates a specific type of security event.

    Attributes:
        rate: Events per second multiplier (higher = faster generation)
        running: Flag to control generation loop

    Methods:
        generate_ip(): Create IP addresses (internal or external)
        generate_incident(): Create security incidents
        generate_log(): Create SIEM log entries
        generate_network_flow(): Create network traffic records
        generate_vulnerability(): Create vulnerability findings
        generate_threat_intel(): Create threat intelligence entries

    Usage:
        generator = DataGenerator(rate=5.0)  # 5x speed
        incident = generator.generate_incident()
        log = generator.generate_log()
    """

    def __init__(self, rate: float = 1.0, seed: Optional[int] = None):
        """
        Initialize the Data Generator.

        Args:
            rate: Events per second multiplier
                - 1.0 = Normal speed (realistic timing)
                - 5.0 = 5x speed (faster for testing)
                - 0.5 = Half speed (slower for debugging)
            seed: Random seed for reproducible data
                - Same seed = same data every time
                - Useful for testing and demos
        """
        self.rate = rate
        self.running = False

        # Set random seed for reproducibility if provided
        if seed:
            random.seed(seed)
            Faker.seed(seed)

    def generate_ip(self, internal: bool = False) -> str:
        """
        Generate a random IP address.

        Args:
            internal: If True, generate private/internal IP
                     If False, generate public/external IP

        Returns:
            IPv4 address string

        Internal IPs use RFC 1918 ranges:
            - 10.x.x.x (Class A private)
            - 172.16.x.x - 172.31.x.x (Class B private)
            - 192.168.x.x (Class C private)

        External IPs use Faker's ipv4_public() which generates
        valid public IP addresses.
        """
        if internal:
            # Choose a private subnet type
            subnet = random.choice(["10", "172.16", "192.168"])

            if subnet == "10":
                # Class A: 10.0.0.0 - 10.255.255.255
                return (
                    f"10.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
                )
            elif subnet == "172.16":
                # Class B: 172.16.0.0 - 172.31.255.255
                return f"172.16.{random.randint(0, 255)}.{random.randint(1, 254)}"
            else:
                # Class C: 192.168.0.0 - 192.168.255.255
                return f"192.168.{random.randint(0, 255)}.{random.randint(1, 254)}"

        # Generate external/public IP
        return fake.ipv4_public()

    def generate_incident(self) -> Dict[str, Any]:
        """
        Generate a realistic security incident.

        Incidents follow the SOC workflow:
        1. Created (status: new)
        2. Assigned to analyst
        3. Investigated (status: investigating)
        4. Resolved (status: resolved)

        Returns:
            Dictionary containing incident data

        Incident Structure:
            - title: Brief description of the attack
            - description: Detailed explanation
            - severity: Impact level (low/medium/high/critical)
            - status: Current workflow state
            - source_ip: Attacker IP
            - target_asset: What was attacked
            - evidence: Supporting data (pcap, logs)
        """
        # Select random attack type
        attack = random.choice(ATTACK_TYPES)

        # Generate attacker IP (external)
        source_ip = self.generate_ip(internal=False)

        # Select random target
        target = random.choice(SERVERS + WEB_SERVERS)

        return {
            "title": f"{attack['name']} - {source_ip}",
            "description": f"{attack['description']} targeting {target}",
            "severity": attack["severity"].value,  # Convert enum to string
            "status": random.choice([IncidentStatus.NEW, IncidentStatus.INVESTIGATING]).value,
            "assigned_to": random.choice(ANALYSTS) if random.random() > 0.3 else None,
            "source_ip": source_ip,
            "target_asset": target,
            "created_at": datetime.now().isoformat(),
            "evidence": self._generate_evidence(attack),
        }

    def _generate_evidence(self, attack: Dict) -> List[Dict]:
        """
        Generate evidence for an incident.

        Evidence can include:
        - PCAP files (network captures)
        - Log files
        - Screenshots
        - Memory dumps

        Args:
            attack: Attack type dictionary

        Returns:
            List of evidence dictionaries
        """
        evidence = []

        # 50% chance to include PCAP
        if random.random() > 0.5:
            evidence.append(
                {
                    "type": "pcap",
                    "description": f"Network capture of {attack['name']}",
                    "size": random.randint(100, 10000),  # Size in KB
                }
            )

        # 50% chance to include logs
        if random.random() > 0.5:
            evidence.append(
                {
                    "type": "log",
                    "description": "Auth logs",
                    "source": random.choice(["syslog", "auth.log", "apache"]),
                }
            )

        return evidence

    def generate_log(self) -> Dict[str, Any]:
        """
        Generate a realistic SIEM log entry.

        Logs come from various sources:
        - firewall: Network connection attempts
        - ids: Intrusion detection alerts
        - webserver: HTTP request/response logs
        - auth: Login/logout events
        - dns: DNS query logs

        Returns:
            Dictionary containing log data

        Log levels are weighted to be realistic:
        - Most logs are INFO level (normal operations)
        - Some are WARNING (potential issues)
        - Fewer are ERROR/CRITICAL (serious problems)
        """
        # Weight sources by realistic frequency
        sources = ["firewall", "ids", "webserver", "auth", "dns", "endpoint", "mail"]
        source = random.choice(sources)

        # Generate source-specific log
        if source == "firewall":
            return self._generate_firewall_log()
        elif source == "ids":
            return self._generate_ids_log()
        elif source == "webserver":
            return self._generate_webserver_log()
        elif source == "auth":
            return self._generate_auth_log()
        elif source == "dns":
            return self._generate_dns_log()
        else:
            return self._generate_generic_log(source)

    def _generate_firewall_log(self) -> Dict[str, Any]:
        """
        Generate a firewall log entry.

        Firewall logs track network connections:
        - Source/destination IPs
        - Ports and protocols
        - Allow/Deny actions

        Returns:
            Firewall log dictionary
        """
        # Action: Most traffic is allowed, some is blocked
        action = random.choice(["ALLOW", "DENY", "DROP"])

        # Higher severity for blocked traffic
        level = LogLevel.WARNING if action != "ALLOW" else LogLevel.INFO

        # Generate IPs (70% internal source, 30% external)
        src_ip = self.generate_ip(internal=random.random() > 0.7)
        dst_ip = self.generate_ip(internal=random.random() > 0.3)

        # Select random port
        dst_port = random.choice(list(COMMON_PORTS.keys()))

        # Build log entry
        return {
            "timestamp": datetime.now().isoformat(),
            "source": "firewall",
            "level": level.value,
            "message": f"{action} connection from {src_ip} to {dst_ip}:{dst_port}",
            "category": "network",
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "destination_port": dst_port,
            "protocol": "TCP",
            "action": action,
            # Raw log mimics actual firewall format
            "raw_log": f"{datetime.now().strftime('%b %d %H:%M:%S')} firewall: {action} IN=eth0 OUT= SRC={src_ip} DST={dst_ip} DPT={dst_port}",
        }

    def _generate_ids_log(self) -> Dict[str, Any]:
        """
        Generate an Intrusion Detection System (IDS) alert.

        IDS alerts are generated when suspicious patterns are detected.

        Returns:
            IDS alert dictionary
        """
        # Select an attack from the attack types
        attack = random.choice(ATTACK_TYPES[:8])  # Use first 8 for IDS

        # Generate source IP (more likely to be external/malicious)
        src_ip = random.choice(MALICIOUS_IPS) if random.random() > 0.5 else fake.ipv4_public()

        return {
            "timestamp": datetime.now().isoformat(),
            "source": "ids",
            "level": random.choice([LogLevel.WARNING, LogLevel.ERROR, LogLevel.CRITICAL]).value,
            "message": f"Alert: {attack['name']} detected from {src_ip}",
            "category": "intrusion",
            "source_ip": src_ip,
            "alert_type": attack["name"],
            "severity": attack["severity"].value,
        }

    def _generate_webserver_log(self) -> Dict[str, Any]:
        """
        Generate a web server access log.

        Web logs track HTTP requests:
        - Method (GET, POST, etc.)
        - Path
        - Status code
        - User agent

        Returns:
            Web server log dictionary
        """
        # Weight methods by frequency
        method = random.choices(["GET", "POST", "PUT", "DELETE"], weights=[70, 20, 5, 5])[0]

        # Weight status codes (most are successful)
        status = random.choices(
            [200, 201, 301, 400, 403, 404, 500], weights=[60, 10, 5, 10, 5, 5, 5]
        )[0]

        # Select random path
        path = random.choice(["/api/users", "/admin", "/login", "/api/data", "/search", "/upload"])

        # Generate source IP
        src_ip = self.generate_ip(internal=random.random() > 0.8)

        # Determine severity by status code
        level = (
            LogLevel.ERROR
            if status >= 500
            else (LogLevel.WARNING if status >= 400 else LogLevel.INFO)
        )

        return {
            "timestamp": datetime.now().isoformat(),
            "source": "webserver",
            "level": level.value,
            "message": f"{method} {path} {status}",
            "category": "web",
            "source_ip": src_ip,
            "method": method,
            "path": path,
            "status_code": status,
            "user_agent": fake.user_agent(),
        }

    def _generate_auth_log(self) -> Dict[str, Any]:
        """
        Generate an authentication log entry.

        Auth logs track login attempts:
        - Success/failure
        - Username
        - Authentication method

        Returns:
            Auth log dictionary
        """
        # 70% success rate, 30% failure
        success = random.random() > 0.3

        # Select username (mix of analysts and system accounts)
        user = random.choice(ANALYSTS + ["root", "administrator", "admin"])

        # Generate source IP
        src_ip = self.generate_ip(internal=random.random() > 0.5)

        # Success = INFO, Failure = WARNING
        level = LogLevel.INFO if success else LogLevel.WARNING

        return {
            "timestamp": datetime.now().isoformat(),
            "source": "auth",
            "level": level.value,
            "message": f"{'Successful' if success else 'Failed'} login for {user} from {src_ip}",
            "category": "authentication",
            "source_ip": src_ip,
            "user": user,
            "success": success,
            "auth_method": random.choice(["password", "ssh-key", "mfa"]),
        }

    def _generate_dns_log(self) -> Dict[str, Any]:
        """
        Generate a DNS query log entry.

        DNS logs track domain name lookups.
        Some domains are marked as suspicious.

        Returns:
            DNS log dictionary
        """
        # Mix of legitimate and suspicious domains
        domain = random.choice(
            [
                "google.com",
                "github.com",
                "microsoft.com",  # Legitimate
                "suspicious-domain.com",
                "malware-c2.net",
                "phishing-site.xyz",  # Suspicious
            ]
        )

        # DNS query type
        query_type = random.choice(["A", "AAAA", "MX", "TXT", "NS"])

        # Check if domain is suspicious
        is_malicious = any(d in domain for d in ["suspicious", "malware", "phishing"])
        level = LogLevel.WARNING if is_malicious else LogLevel.INFO

        return {
            "timestamp": datetime.now().isoformat(),
            "source": "dns",
            "level": level.value,
            "message": f"DNS query for {domain}",
            "category": "dns",
            "domain": domain,
            "query_type": query_type,
            "source_ip": self.generate_ip(internal=True),
        }

    def _generate_generic_log(self, source: str) -> Dict[str, Any]:
        """
        Generate a generic log entry.

        Used for sources without specific formats.

        Args:
            source: Source system name

        Returns:
            Generic log dictionary
        """
        return {
            "timestamp": datetime.now().isoformat(),
            "source": source,
            "level": random.choice(list(LogLevel)).value,
            "message": fake.sentence(),
            "category": random.choice(["system", "application", "security", "network"]),
            "source_ip": self.generate_ip() if random.random() > 0.5 else None,
        }

    def generate_network_flow(self) -> Dict[str, Any]:
        """
        Generate a network flow record.

        Network flows capture traffic metadata:
        - Source/destination IPs and ports
        - Protocol
        - Bytes and packets
        - Duration

        Used for traffic analysis and anomaly detection.

        Returns:
            Network flow dictionary
        """
        # Determine if traffic is internal or external
        is_internal = random.random() > 0.3

        # Generate IPs
        src_ip = self.generate_ip(internal=is_internal)
        dst_ip = self.generate_ip(internal=random.random() > 0.7)

        # Select destination port
        dst_port = random.choice(list(COMMON_PORTS.keys()))

        # Select protocol
        protocol = random.choice(list(Protocol))

        # Anomalous traffic (10% chance)
        is_anomalous = random.random() < 0.1

        # Anomalous traffic has higher volumes
        if is_anomalous:
            bytes_sent = random.randint(1000000, 100000000)  # 1GB - 100GB
            packets = random.randint(5000, 50000)
        else:
            bytes_sent = random.randint(100, 100000)  # 100B - 100KB
            packets = random.randint(1, 1000)

        return {
            "timestamp": datetime.now().isoformat(),
            "source_ip": src_ip,
            "source_port": random.randint(1024, 65535),
            "destination_ip": dst_ip,
            "destination_port": dst_port,
            "protocol": protocol.value,
            "bytes": bytes_sent,
            "packets": packets,
            "duration": random.randint(1, 300),
            "flags": random.sample(["SYN", "ACK", "FIN", "RST", "PSH"], random.randint(1, 3)),
            "is_anomalous": is_anomalous,
        }

    def generate_vulnerability(self) -> Dict[str, Any]:
        """
        Generate a vulnerability finding.

        Vulnerabilities represent security issues found by scanners.

        Returns:
            Vulnerability dictionary with CVE info
        """
        # Predefined vulnerability patterns
        vuln_types = [
            {
                "name": "CVE-2024-1234",
                "desc": "Remote Code Execution in Web Server",
                "severity": Severity.CRITICAL,
                "cvss": 9.8,
            },
            {
                "name": "CVE-2024-5678",
                "desc": "SQL Injection Vulnerability",
                "severity": Severity.HIGH,
                "cvss": 7.5,
            },
            {
                "name": "CVE-2023-9999",
                "desc": "Cross-Site Scripting (XSS)",
                "severity": Severity.MEDIUM,
                "cvss": 5.4,
            },
            {
                "name": "CVE-2024-0001",
                "desc": "Authentication Bypass",
                "severity": Severity.CRITICAL,
                "cvss": 9.1,
            },
            {
                "name": "CVE-2024-4321",
                "desc": "Directory Traversal",
                "severity": Severity.HIGH,
                "cvss": 6.5,
            },
            {
                "name": "CVE-2023-4444",
                "desc": "Denial of Service",
                "severity": Severity.MEDIUM,
                "cvss": 5.9,
            },
            {
                "name": "CVE-2024-7777",
                "desc": "Privilege Escalation",
                "severity": Severity.HIGH,
                "cvss": 7.8,
            },
            {
                "name": "CVE-2024-5555",
                "desc": "Information Disclosure",
                "severity": Severity.LOW,
                "cvss": 3.1,
            },
        ]

        vuln = random.choice(vuln_types)

        # Select affected host
        host = random.choice(SERVERS + WEB_SERVERS + DB_SERVERS)

        # Select affected port
        port = random.choice(list(COMMON_PORTS.keys()))

        return {
            "name": vuln["name"],
            "description": vuln["desc"],
            "severity": vuln["severity"].value,
            "cve": vuln["name"],
            "cvss_score": vuln["cvss"],
            "host": host,
            "port": port,
            "service": COMMON_PORTS.get(port, "unknown"),
            "status": random.choice(["open", "open", "open", "fixed", "ignored"]),
            "discovered_at": (datetime.now() - timedelta(days=random.randint(0, 30))).isoformat(),
        }

    def generate_threat_intel(self) -> Dict[str, Any]:
        """
        Generate a threat intelligence entry.

        Threat intelligence entries represent known bad indicators:
        - Malicious IPs
        - Bad domains
        - Malware hashes
        - Phishing URLs
        - Spam emails

        Returns:
            Threat intelligence dictionary
        """
        # IOC types
        ioc_types = ["ip", "domain", "hash", "url", "email"]
        ioc_type = random.choice(ioc_types)

        # Threat categories
        threat_types = [
            "Malware",
            "C2 Server",
            "Phishing",
            "Spam",
            "Botnet",
            "Ransomware",
        ]

        # Intelligence sources
        sources = ["MISP", "VirusTotal", "ThreatFox", "AlienVault", "Internal"]

        # Generate IOC value based on type
        value = ""
        if ioc_type == "ip":
            value = random.choice(MALICIOUS_IPS + [fake.ipv4_public() for _ in range(5)])
        elif ioc_type == "domain":
            value = fake.domain_name() if random.random() > 0.5 else f"malicious-{fake.word()}.com"
        elif ioc_type == "hash":
            value = fake.sha256()
        elif ioc_type == "url":
            value = fake.url()
        elif ioc_type == "email":
            value = fake.email()

        return {
            "type": ioc_type,
            "value": value,
            "threat_type": random.choice(threat_types),
            "confidence": random.randint(60, 100),
            "source": random.choice(sources),
            "first_seen": (datetime.now() - timedelta(days=random.randint(1, 90))).isoformat(),
            "last_seen": datetime.now().isoformat(),
            "tags": random.sample(
                [
                    "malware",
                    "apt",
                    "phishing",
                    "c2",
                    "crypto",
                    "spam",
                    "bot",
                    "ransomware",
                ],
                random.randint(1, 3),
            ),
        }


# ================================================================================
# SIMULATOR CLASS
# ================================================================================


class Simulator:
    """
    Async Event Dispatcher

    Sends generated events to the API endpoints.
    Uses asyncio for concurrent event sending.

    Attributes:
        generator: DataGenerator instance
        client: Async HTTP client
        stats: Event counters

    Methods:
        send_event(): Send event to API
        run_*_generator(): Async generator loops
        start(): Begin simulation
        stop(): Stop simulation
    """

    def __init__(self, generator: DataGenerator):
        """
        Initialize the Simulator.

        Args:
            generator: DataGenerator for creating events
        """
        self.generator = generator
        self.client = httpx.AsyncClient(timeout=10.0)
        self.stats = {
            "incidents": 0,
            "logs": 0,
            "flows": 0,
            "vulns": 0,
            "threats": 0,
            "errors": 0,
        }

    async def send_event(self, endpoint: str, data: Dict[str, Any]) -> bool:
        """
        Send an event to the API.

        Args:
            endpoint: API URL
            data: Event data dictionary

        Returns:
            True if successful, False otherwise

        Error Handling:
        - Catches network errors
        - Logs failed requests
        - Updates error counter
        """
        try:
            response = await self.client.post(endpoint, json=data)
            return response.status_code < 400
        except Exception as e:
            print(f"Error sending to {endpoint}: {e}")
            return False

    async def run_incident_generator(self):
        """
        Generate security incidents periodically.

        Incidents are generated every 5-30 seconds (adjusted by rate).
        """
        while self.generator.running:
            incident = self.generator.generate_incident()
            success = await self.send_event(SERVICES["incident"], incident)
            if success:
                self.stats["incidents"] += 1
                print(
                    f"[{datetime.now().strftime('%H:%M:%S')}] Generated incident: {incident['title']}"
                )
            await asyncio.sleep(random.uniform(5, 30) / self.generator.rate)

    async def run_log_generator(self):
        """
        Generate SIEM log entries continuously.

        Logs are generated at a higher rate than incidents.
        """
        while self.generator.running:
            log = self.generator.generate_log()
            success = await self.send_event(SERVICES["siem"], log)
            if success:
                self.stats["logs"] += 1
            await asyncio.sleep(random.uniform(0.1, 1.0) / self.generator.rate)

    async def run_flow_generator(self):
        """
        Generate network flow records continuously.

        Flows are generated at the highest rate.
        """
        while self.generator.running:
            flow = self.generator.generate_network_flow()
            success = await self.send_event(SERVICES["network"], flow)
            if success:
                self.stats["flows"] += 1
            await asyncio.sleep(random.uniform(0.05, 0.5) / self.generator.rate)

    async def run_vuln_generator(self):
        """
        Generate vulnerability findings periodically.

        Vulnerabilities are less frequent (60-300 seconds).
        """
        while self.generator.running:
            await asyncio.sleep(random.uniform(60, 300) / self.generator.rate)
            vuln = self.generator.generate_vulnerability()
            success = await self.send_event(SERVICES["vuln"], vuln)
            if success:
                self.stats["vulns"] += 1
                print(
                    f"[{datetime.now().strftime('%H:%M:%S')}] Generated vulnerability: {vuln['cve']}"
                )

    async def run_threat_intel_generator(self):
        """
        Generate threat intelligence entries periodically.

        Intel entries are generated every 30-120 seconds.
        """
        while self.generator.running:
            await asyncio.sleep(random.uniform(30, 120) / self.generator.rate)
            threat = self.generator.generate_threat_intel()
            success = await self.send_event(SERVICES["threatintel"], threat)
            if success:
                self.stats["threats"] += 1

    async def run_stats_reporter(self):
        """
        Print statistics every 10 seconds.
        """
        while self.generator.running:
            await asyncio.sleep(10)
            print(f"\n{'=' * 50}")
            print(f"Stats: {self.stats}")
            print(f"Rate: {self.generator.rate}x")
            print(f"{'=' * 50}\n")

    async def start(self):
        """
        Start all generators concurrently.

        Uses asyncio.gather to run all generators in parallel.
        """
        self.generator.running = True
        print(f"\n Starting CyberSecOps Data Simulator...")
        print(f"Rate: {self.generator.rate}x")
        print(f"Target: {BASE_URL}")
        print(f"{'=' * 50}\n")

        # Create tasks for all generators
        tasks = [
            asyncio.create_task(self.run_incident_generator()),
            asyncio.create_task(self.run_log_generator()),
            asyncio.create_task(self.run_flow_generator()),
            asyncio.create_task(self.run_vuln_generator()),
            asyncio.create_task(self.run_threat_intel_generator()),
            asyncio.create_task(self.run_stats_reporter()),
        ]

        try:
            # Run all tasks concurrently
            await asyncio.gather(*tasks)
        except asyncio.CancelledError:
            pass

    async def stop(self):
        """
        Stop all generators gracefully.
        """
        self.generator.running = False
        await self.client.aclose()
        print("\n Simulator stopped.")
        print(f"Final stats: {self.stats}")


# ================================================================================
# MAIN ENTRY POINT
# ================================================================================


def main():
    """
    CLI Entry Point

    Parses command-line arguments and starts the simulator.

    Arguments:
        --rate: Event rate multiplier (default: 1.0)
        --seed: Random seed for reproducibility (default: None)
        --url: API base URL (default: http://localhost)

    Usage:
        python main.py --rate 5.0 --seed 42 --url http://localhost:8080
    """
    parser = argparse.ArgumentParser(description="CyberSecOps Data Simulator")
    parser.add_argument("--rate", type=float, default=1.0, help="Events per second multiplier")
    parser.add_argument("--seed", type=int, default=None, help="Random seed for reproducibility")
    parser.add_argument("--url", type=str, default="http://localhost", help="Base URL for API")
    args = parser.parse_args()

    # Update base URL
    global BASE_URL
    BASE_URL = args.url

    # Create generator and simulator
    generator = DataGenerator(rate=args.rate, seed=args.seed)
    simulator = Simulator(generator)

    # Run until interrupted
    try:
        asyncio.run(simulator.start())
    except KeyboardInterrupt:
        print("\n Shutting down...")
        asyncio.run(simulator.stop())


if __name__ == "__main__":
    main()
