import socket
import concurrent.futures
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class PortScanner:
    COMMON_PORTS = [
        21,
        22,
        23,
        25,
        53,
        80,
        110,
        111,
        135,
        139,
        143,
        443,
        445,
        993,
        995,
        1723,
        3306,
        3389,
        5432,
        5900,
        8080,
        8443,
    ]

    PORT_SERVICES = {
        21: "FTP",
        22: "SSH",
        23: "Telnet",
        25: "SMTP",
        53: "DNS",
        80: "HTTP",
        110: "POP3",
        111: "RPC",
        135: "MSRPC",
        139: "NetBIOS",
        143: "IMAP",
        443: "HTTPS",
        445: "SMB",
        993: "IMAPS",
        995: "POP3S",
        1723: "PPTP",
        3306: "MySQL",
        3389: "RDP",
        5432: "PostgreSQL",
        5900: "VNC",
        8080: "HTTP-Proxy",
        8443: "HTTPS-Alt",
    }

    @staticmethod
    def scan_port(ip: str, port: int, timeout: float = 2.0) -> Optional[Dict[str, Any]]:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            sock.close()

            if result == 0:
                service = PortScanner.PORT_SERVICES.get(port, "Unknown")
                return {"port": port, "state": "open", "service": service}
        except:
            pass
        return None

    @staticmethod
    def scan_host(
        ip: str, ports: List[int] = None, max_workers: int = 50
    ) -> Dict[str, Any]:
        if ports is None:
            ports = PortScanner.COMMON_PORTS

        open_ports = []

        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = [
                executor.submit(PortScanner.scan_port, ip, port) for port in ports
            ]
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result:
                    open_ports.append(result)

        return {
            "ip": ip,
            "open_ports": open_ports,
            "port_count": len(open_ports),
            "scan_time": datetime.now(timezone.utc).isoformat(),
        }


class VulnerabilityDetector:
    VULN_SIGNATURES = {
        "ftp": [{"name": "Anonymous FTP Access", "severity": "medium", "cve": None}],
        "ssh": [
            {
                "name": "SSH Weak Algorithms",
                "severity": "medium",
                "cve": "CVE-2020-15778",
            }
        ],
        "telnet": [{"name": "Telnet Unencrypted", "severity": "high", "cve": None}],
        "smb": [
            {"name": "SMB Unencrypted", "severity": "high", "cve": None},
            {"name": "SMBv1 Enabled", "severity": "critical", "cve": "CVE-2017-0143"},
        ],
        "mysql": [{"name": "MySQL Weak Password", "severity": "critical", "cve": None}],
        "rdp": [
            {"name": "RDP BlueKeep", "severity": "critical", "cve": "CVE-2019-0708"},
            {"name": "RDP Unencrypted", "severity": "high", "cve": None},
        ],
        "http": [
            {"name": "HTTP Trace Method Enabled", "severity": "medium", "cve": None},
            {"name": "Outdated HTTP Server", "severity": "medium", "cve": None},
        ],
        "https": [
            {"name": "SSLv2/SSLv3 Enabled", "severity": "high", "cve": "CVE-2014-3566"},
            {"name": "Weak TLS Cipher Suites", "severity": "medium", "cve": None},
        ],
    }

    @staticmethod
    def detect_vulnerabilities(ip: str, open_ports: List[Dict]) -> List[Dict[str, Any]]:
        vulnerabilities = []

        for port_info in open_ports:
            service = port_info.get("service", "").lower()

            if service in VulnerabilityDetector.VULN_SIGNATURES:
                for vuln in VulnerabilityDetector.VULN_SIGNATURES[service]:
                    vulnerabilities.append(
                        {
                            "name": vuln["name"],
                            "severity": vuln["severity"],
                            "cve_id": vuln.get("cve"),
                            "port": port_info["port"],
                            "service": service,
                            "description": f"Potential {vuln['name']} on {service.upper()}",
                        }
                    )

        return vulnerabilities

    @staticmethod
    def calculate_cvss(severity: str) -> float:
        cvss_map = {
            "critical": 9.8,
            "high": 7.5,
            "medium": 5.0,
            "low": 2.5,
            "info": 0.0,
        }
        return cvss_map.get(severity.lower(), 0.0)


class ScanOrchestrator:
    @staticmethod
    def run_scan(target_ips: List[str], scan_type: str = "basic") -> Dict[str, Any]:
        results = {
            "start_time": datetime.now(timezone.utc).isoformat(),
            "hosts": [],
            "total_vulnerabilities": 0,
            "vulnerabilities_by_severity": {
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
            },
        }

        for ip in target_ips:
            logger.info(f"Scanning {ip}...")

            host_result = PortScanner.scan_host(ip)

            vulnerabilities = VulnerabilityDetector.detect_vulnerabilities(
                ip, host_result["open_ports"]
            )

            for vuln in vulnerabilities:
                severity = vuln["severity"].lower()
                if severity in results["vulnerabilities_by_severity"]:
                    results["vulnerabilities_by_severity"][severity] += 1
                results["total_vulnerabilities"] += 1

            results["hosts"].append(
                {
                    "ip": ip,
                    "open_ports": host_result["open_ports"],
                    "vulnerabilities": vulnerabilities,
                }
            )

        results["end_time"] = datetime.now(timezone.utc).isoformat()

        return results
