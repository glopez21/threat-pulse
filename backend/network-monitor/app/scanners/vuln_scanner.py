import socket
import ssl
from typing import List, Dict, Any, Optional
from dataclasses import dataclass
from datetime import datetime


COMMON_VULNS = {
    "ssl_version": {
        "name": "SSL Version Disclosure",
        "severity": "medium",
        "description": "Server supports outdated SSL/TLS versions",
    },
    "heartbleed": {
        "name": "Heartbleed Vulnerability",
        "severity": "high",
        "description": "OpenSSL Heartbleed bug",
    },
    "weak_cipher": {
        "name": "Weak Cipher Suites",
        "severity": "medium",
        "description": "Server supports weak ciphers",
    },
    "missing_sni": {
        "name": "Missing SNI",
        "severity": "low",
        "description": "Server Name Indication not supported",
    },
    "expired_cert": {
        "name": "Expired Certificate",
        "severity": "high",
        "description": "SSL certificate has expired",
    },
}


@dataclass
class VulnResult:
    vuln_id: str
    name: str
    severity: str
    description: str
    host: str
    port: int
    details: Optional[str] = None


class VulnScanner:
    def __init__(self, timeout: float = 5.0):
        self.timeout = timeout

    def scan_ssl(self, host: str, port: int = 443) -> List[VulnResult]:
        results = []
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

            with socket.create_connection((host, port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    version = ssock.version()
                    cipher = ssock.cipher()
                    cert = ssock.getpeercert()

                    if version in ["SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"]:
                        results.append(
                            VulnResult(
                                vuln_id="ssl_version",
                                name="Outdated TLS Version",
                                severity="high",
                                description=COMMON_VULNS["ssl_version"]["description"],
                                host=host,
                                port=port,
                                details=f"Using {version}",
                            )
                        )

                    if cipher and "RC4" in cipher[0]:
                        results.append(
                            VulnResult(
                                vuln_id="weak_cipher",
                                name="Weak Cipher",
                                severity="medium",
                                description=COMMON_VULNS["weak_cipher"]["description"],
                                host=host,
                                port=port,
                                details=f"Cipher: {cipher[0]}",
                            )
                        )

                    if cert:
                        not_after = cert.get("notAfter")
                        if not_after:
                            try:
                                from email.utils import parsedate_to_datetime

                                exp_date = parsedate_to_datetime(not_after)
                                if exp_date < datetime.now(exp_date.tzinfo):
                                    results.append(
                                        VulnResult(
                                            vuln_id="expired_cert",
                                            name="Expired Certificate",
                                            severity="high",
                                            description=COMMON_VULNS["expired_cert"]["description"],
                                            host=host,
                                            port=port,
                                            details=f"Expired on {not_after}",
                                        )
                                    )
                            except:
                                pass

        except socket.timeout:
            results.append(
                VulnResult(
                    vuln_id="timeout",
                    name="Connection Timeout",
                    severity="info",
                    description="Connection timed out",
                    host=host,
                    port=port,
                )
            )
        except Exception as e:
            results.append(
                VulnResult(
                    vuln_id="error",
                    name="Scan Error",
                    severity="info",
                    description=str(e),
                    host=host,
                    port=port,
                )
            )

        return results

    def scan(self, host: str, port: int = 443) -> List[VulnResult]:
        return self.scan_ssl(host, port)

    def quick_scan(self, host: str) -> List[VulnResult]:
        return self.scan(host, 443)


def create_vuln_scanner(timeout: float = 5.0) -> VulnScanner:
    return VulnScanner(timeout=timeout)
