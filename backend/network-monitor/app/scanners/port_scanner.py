import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Any, Optional
from dataclasses import dataclass
from datetime import datetime


COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    993: "IMAPS",
    995: "POP3S",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
    27017: "MongoDB",
}


@dataclass
class PortResult:
    port: int
    is_open: bool
    service: str
    banner: Optional[str] = None


class PortScanner:
    def __init__(self, timeout: float = 1.0, max_workers: int = 50):
        self.timeout = timeout
        self.max_workers = max_workers

    def scan_port(self, host: str, port: int) -> Optional[PortResult]:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((host, port))
            sock.close()

            if result == 0:
                service = COMMON_PORTS.get(port, "Unknown")
                return PortResult(port=port, is_open=True, service=service)
            return None
        except Exception:
            return None

    def scan(
        self, host: str, ports: Optional[List[int]] = None, port_range: Optional[str] = None
    ) -> List[PortResult]:
        if ports is None:
            ports = list(COMMON_PORTS.keys())

        if port_range:
            ports = self._parse_port_range(port_range)

        results = []
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {executor.submit(self.scan_port, host, port): port for port in ports}
            for future in as_completed(futures):
                result = future.result()
                if result:
                    results.append(result)

        return sorted(results, key=lambda x: x.port)

    def _parse_port_range(self, port_spec: str) -> List[int]:
        ports = []
        parts = port_spec.split(",")
        for part in parts:
            part = part.strip()
            if "-" in part:
                start, end = part.split("-")
                ports.extend(range(int(start), int(end) + 1))
            else:
                ports.append(int(part))
        return ports

    def quick_scan(self, host: str) -> List[PortResult]:
        return self.scan(host, list(COMMON_PORTS.keys()))

    def full_scan(self, host: str, start: int = 1, end: int = 1024) -> List[PortResult]:
        ports = list(range(start, end + 1))
        return self.scan(host, ports)


def create_port_scanner(timeout: float = 1.0, max_workers: int = 50) -> PortScanner:
    return PortScanner(timeout=timeout, max_workers=max_workers)
