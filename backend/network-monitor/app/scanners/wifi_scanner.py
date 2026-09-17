import logging
import re
import subprocess
from dataclasses import dataclass
from datetime import datetime
from typing import Any, cast

logger = logging.getLogger(__name__)

VENDOR_PREFIXES = {
    "00:00": "Xerox",
    "00:0C": "Apple",
    "00:17": "Cisco",
    "00:1A": "Cisco",
    "00:1F": "Cisco",
    "00:22": "Cisco",
    "00:25": "Apple",
    "00:26": "Apple",
    "00:50": "Cisco",
    "08:00": "Intel",
    "3C:5A": "Apple",
    "44:D8": "Apple",
    "60:03": "Apple",
    "64:A3": "Apple",
    "68:A8": "Apple",
    "6C:40": "Apple",
    "78:31": "Apple",
    "90:84": "Apple",
    "AC:87": "Apple",
    "F0:18": "Apple",
    "FC:A1": "Apple",
}

KNOWN_ROUTERS = {
    "00:11:22": {"name": "Main Router", "type": "trusted"},
    "00:1C:10": {"name": "Guest Router", "type": "trusted"},
}

MOCK_NETWORKS: list[dict[str, Any]] = [
    {
        "ssid": "Corporate-Secure",
        "bssid": "00:1C:10:22:33:44",
        "channel": 6,
        "signal": -45,
        "security": "WPA2",
        "vendor": "Cisco",
        "status": "trusted",
    },
    {
        "ssid": "Guest-Network",
        "bssid": "00:1C:10:22:33:45",
        "channel": 11,
        "signal": -55,
        "security": "WPA2",
        "vendor": "Cisco",
        "status": "trusted",
    },
    {
        "ssid": "Free-WiFi",
        "bssid": "AA:BB:CC:DD:EE:FF",
        "channel": 1,
        "signal": -70,
        "security": "Open",
        "vendor": "Unknown",
        "status": "rogue",
    },
    {
        "ssid": "Same-Net-5G",
        "bssid": "F0:18:98:11:22:33",
        "channel": 36,
        "signal": -50,
        "security": "WPA2",
        "vendor": "Apple",
        "status": "trusted",
    },
]


@dataclass
class WiFiNetwork:
    ssid: str
    bssid: str
    channel: int
    signal: int
    security: str
    vendor: str
    status: str
    last_seen: datetime


class WiFiScanner:
    def __init__(self):
        self.known_aps = KNOWN_ROUTERS.copy()
        self.vendor_prefixes = VENDOR_PREFIXES
        self._can_scan = None

    def get_vendor(self, mac: str) -> str:
        prefix = mac.upper()[:8]
        return cast(str, self.vendor_prefixes.get(prefix, "Unknown"))

    def check_rogue(self, bssid: str) -> str:
        prefix = bssid.upper()[:8]
        if prefix in self.known_aps:
            return "trusted"
        return "unknown"

    def _scan_iwlist(self, interface: str = "wlan0") -> list[WiFiNetwork]:
        try:
            result = subprocess.run(
                ["iwlist", interface, "scan"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if result.returncode != 0 and not result.stdout:
                return []
            return self._parse_iwlist(result.stdout)
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return []

    def _parse_iwlist(self, output: str) -> list[WiFiNetwork]:
        networks = []
        current: dict[str, Any] = {}
        for line in output.splitlines():
            line = line.strip()
            if line.startswith("Cell"):
                if current:
                    net = self._dict_to_network(current)
                    if net:
                        networks.append(net)
                current = {}
            if "ESSID" in line:
                ssid = line.split('"')[1] if '"' in line else "Hidden"
                current["ssid"] = ssid
            elif "Address" in line:
                match = re.search(r"([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})", line)
                if match:
                    current["bssid"] = match.group(1)
            elif "Channel" in line:
                match = re.search(r"Channel:(\d+)", line)
                if match:
                    current["channel"] = int(match.group(1))
            elif "Signal level" in line:
                match = re.search(r"Signal level=(-?\d+)", line)
                if match:
                    current["signal"] = int(match.group(1))
            elif "Encryption key" in line:
                current["encrypted"] = "on" in line.lower()
            elif "WPA2" in line:
                current["security"] = "WPA2"
            elif "WPA" in line and "security" not in current:
                current["security"] = "WPA"
        if current:
            net = self._dict_to_network(current)
            if net:
                networks.append(net)
        return networks

    def _dict_to_network(self, data: dict) -> WiFiNetwork | None:
        ssid = data.get("ssid", "Hidden")
        bssid = data.get("bssid", "")
        if not bssid:
            return None
        encrypted = data.get("encrypted", False)
        security = data.get("security", "WPA2" if encrypted else "Open")
        vendor = self.get_vendor(bssid)
        status = self.check_rogue(bssid)
        if security == "Open" and status != "trusted":
            status = "rogue"
        return WiFiNetwork(
            ssid=ssid,
            bssid=bssid,
            channel=data.get("channel", 0),
            signal=data.get("signal", -100),
            security=security,
            vendor=vendor,
            status=status,
            last_seen=datetime.now(),
        )

    def _scan_nmcli(self) -> list[WiFiNetwork]:
        try:
            result = subprocess.run(
                ["nmcli", "-t", "-f", "SSID,BSSID,FREQ,SECURITY,SIGNAL", "device", "wifi", "list"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if result.returncode != 0:
                return []
            networks = []
            for line in result.stdout.strip().splitlines():
                if not line:
                    continue
                parts = line.split(":")
                if len(parts) < 5:
                    continue
                ssid = parts[0] if parts[0] else "Hidden"
                bssid = parts[1] if len(parts) > 1 else "00:00:00:00:00:00"
                security = parts[3] if len(parts) > 3 else "Unknown"
                try:
                    signal = int(parts[4]) if len(parts) > 4 else -100
                except ValueError:
                    signal = -100
                vendor = self.get_vendor(bssid)
                status = self.check_rogue(bssid)
                networks.append(
                    WiFiNetwork(
                        ssid=ssid,
                        bssid=bssid,
                        channel=0,
                        signal=signal,
                        security=security if security else "Open",
                        vendor=vendor,
                        status=status,
                        last_seen=datetime.now(),
                    )
                )
            return networks
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return []

    def scan(self) -> list[WiFiNetwork]:
        networks = self._scan_iwlist()
        if not networks:
            networks = self._scan_nmcli()
        if not networks:
            logger.info("No real WiFi scan available, returning demo data")
            networks = self._mock_scan()
        return networks

    def _mock_scan(self) -> list[WiFiNetwork]:
        return [
            WiFiNetwork(
                ssid=n["ssid"],
                bssid=n["bssid"],
                channel=n["channel"],
                signal=n["signal"],
                security=n["security"],
                vendor=n["vendor"],
                status=n["status"],
                last_seen=datetime.now(),
            )
            for n in MOCK_NETWORKS
        ]

    def get_alerts(self) -> list[dict[str, Any]]:
        networks = self.scan()
        alerts = []
        for net in networks:
            if net.status == "rogue":
                alerts.append(
                    {
                        "type": "rogue_ap",
                        "ssid": net.ssid,
                        "bssid": net.bssid,
                        "signal": net.signal,
                        "security": net.security,
                        "severity": "high",
                    }
                )
            elif net.security == "Open":
                alerts.append(
                    {
                        "type": "open_network",
                        "ssid": net.ssid,
                        "bssid": net.bssid,
                        "signal": net.signal,
                        "security": net.security,
                        "severity": "medium",
                    }
                )
        return alerts


def create_wifi_scanner() -> WiFiScanner:
    return WiFiScanner()
