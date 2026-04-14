from fastapi import APIRouter
from pydantic import BaseModel
from typing import List, Optional
from datetime import datetime

from app.scanners.wifi_scanner import WiFiScanner, WiFiNetwork

router = APIRouter()

_scanner = WiFiScanner()


class WiFiNetworkResponse(BaseModel):
    ssid: str
    bssid: str
    channel: int
    signal: int
    security: str
    vendor: str
    status: str
    last_seen: str


class WiFiScanResponse(BaseModel):
    scan_time: str
    total_networks: int
    trusted: int
    rogue: int
    networks: List[WiFiNetworkResponse]


@router.post("/scan", response_model=WiFiScanResponse)
async def scan_wifi():
    networks = _scanner.scan()
    trusted = sum(1 for n in networks if n.status == "trusted")
    rogue = sum(1 for n in networks if n.status == "rogue")

    return WiFiScanResponse(
        scan_time=datetime.now().isoformat(),
        total_networks=len(networks),
        trusted=trusted,
        rogue=rogue,
        networks=[
            WiFiNetworkResponse(
                ssid=n.ssid,
                bssid=n.bssid,
                channel=n.channel,
                signal=n.signal,
                security=n.security,
                vendor=n.vendor,
                status=n.status,
                last_seen=n.last_seen.isoformat(),
            )
            for n in networks
        ],
    )


@router.get("/alerts")
async def get_wifi_alerts():
    return {"alerts": _scanner.get_alerts()}
