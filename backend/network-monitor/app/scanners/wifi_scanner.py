from typing import List, Dict, Any, Optional
from dataclasses import dataclass
from datetime import datetime
import random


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
    "00:1C:B3": "Apple",
    "00:21:E": "Apple",
    "00:25:00": "Apple",
    "00:26:08": "Apple",
}


KNOWN_ROUTERS = {
    "00:11:22": {"name": "Main Router", "type": "trusted"},
    "00:1C:10": {"name": "Guest Router", "type": "trusted"},
}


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

    def get_vendor(self, mac: str) -> str:
        prefix = mac.upper()[:8]
        return self.vendor_prefixes.get(prefix, "Unknown")

    def check_rogue(self, bssid: str) -> str:
        prefix = bssid.upper()[:8]
        if prefix in self.known_aps:
            return "trusted"
        return "unknown"

    def scan(self) -> List[WiFiNetwork]:
        networks = [
            WiFiNetwork(
                ssid="Corporate-Secure",
                bssid="00:1C:10:22:33:44",
                channel=6,
                signal=-45,
                security="WPA2",
                vendor="Cisco",
                status="trusted",
                last_seen=datetime.now(),
            ),
            WiFiNetwork(
                ssid="Guest-Network",
                bssid="00:1C:10:22:33:45",
                channel=11,
                signal=-55,
                security="WPA2",
                vendor="Cisco",
                status="trusted",
                last_seen=datetime.now(),
            ),
            WiFiNetwork(
                ssid="Free-WiFi",
                bssid="AA:BB:CC:DD:EE:FF",
                channel=1,
                signal=-70,
                security="Open",
                vendor="Unknown",
                status="rogue",
                last_seen=datetime.now(),
            ),
            WiFiNetwork(
                ssid="Same-Net-5G",
                bssid="F0:18:98:11:22:33",
                channel=36,
                signal=-50,
                security="WPA2",
                vendor="Apple",
                status="trusted",
                last_seen=datetime.now(),
            ),
        ]
        return networks

    def get_alerts(self) -> List[Dict[str, Any]]:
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
        return alerts


def create_wifi_scanner() -> WiFiScanner:
    return WiFiScanner()
