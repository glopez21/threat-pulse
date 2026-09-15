"""News source definitions and simulated scraping service."""

from datetime import UTC, datetime
from typing import Any

NEWS_SOURCES = [
    {
        "name": "The Hacker News",
        "url": "https://thehackernews.com",
        "category": "Breaking News",
        "enabled": True,
    },
    {
        "name": "Dark Reading",
        "url": "https://darkreading.com",
        "category": "Analysis",
        "enabled": True,
    },
    {
        "name": "BleepingComputer",
        "url": "https://bleepingcomputer.com",
        "category": "Malware/Ransomware",
        "enabled": True,
    },
    {
        "name": "Krebs on Security",
        "url": "https://krebsonsecurity.com",
        "category": "Investigative",
        "enabled": True,
    },
    {
        "name": "Threatpost",
        "url": "https://threatpost.com",
        "category": "Vulnerability News",
        "enabled": True,
    },
    {
        "name": "ZDNet",
        "url": "https://zdnet.com",
        "category": "Enterprise Security",
        "enabled": True,
    },
    {
        "name": "GBHackers",
        "url": "https://gbhackers.com",
        "category": "APT/Malware",
        "enabled": True,
    },
]


SEED_ARTICLES = [
    {
        "title": "Critical RCE Vulnerability Discovered in Popular VPN Solution",
        "url": "https://example.com/news/vpn-rce-2026",
        "source": "The Hacker News",
        "content": "A critical remote code execution vulnerability (CVE-2026-1234) has been discovered in a widely-used VPN solution. The flaw affects versions 3.x and allows unauthenticated attackers to execute arbitrary code. Users are advised to patch immediately. The vulnerability was discovered by researchers at example security firm who reported it responsibly.",  # noqa: E501
        "summary": "Critical RCE vulnerability (CVE-2026-1234) found in popular VPN solution affecting versions 3.x.",  # noqa: E501
        "tags": ["vulnerability", "vpn", "rce"],
        "published_at": datetime.now(UTC).isoformat(),
    },
    {
        "title": "New APT Group 'DarkRiver' Targeting Critical Infrastructure",
        "url": "https://example.com/news/darkriver-apt",
        "source": "Dark Reading",
        "content": "A new advanced persistent threat group tracked as 'DarkRiver' has been targeting critical infrastructure organizations since early 2026. The group uses spear-phishing emails containing malicious documents that install custom backdoors. Their infrastructure spans multiple countries using compromised edge devices. Indicators of compromise include domains mal1.cious[.]com and IP 192.168.1.100 with SHA256 hash a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b.",  # noqa: E501
        "summary": "New APT group 'DarkRiver' targeting critical infrastructure with spear-phishing campaigns.",  # noqa: E501
        "tags": ["apt", "threat-actor", "critical-infrastructure"],
        "published_at": datetime.now(UTC).isoformat(),
    },
    {
        "title": "Ransomware Attack Paralyzes Major Healthcare Provider",
        "url": "https://example.com/news/healthcare-ransomware",
        "source": "BleepingComputer",
        "content": "A major healthcare provider has been hit by a ransomware attack that encrypted thousands of patient records. The attackers are demanding $5M in cryptocurrency. The ransomware variant, identified as 'CryptoLocker-X', spreads through exposed RDP services. CVE-2026-5678 was used as initial access vector. Security teams are working to restore systems from backups.",  # noqa: E501
        "summary": "Major healthcare provider hit by ransomware, $5M demanded, patient records encrypted.",  # noqa: E501
        "tags": ["ransomware", "healthcare", "cryptolocker"],
        "published_at": datetime.now(UTC).isoformat(),
    },
    {
        "title": "Zero-Day in Widely Used PDF Library Under Active Exploitation",
        "url": "https://example.com/news/pdf-zero-day",
        "source": "Krebs on Security",
        "content": "A zero-day vulnerability CVE-2026-9012 in a popular PDF parsing library is under active exploitation. Attackers are sending crafted PDF files via email that trigger remote code execution when opened. The library is used by thousands of applications. A patch is expected within 48 hours. The campaign appears to target financial sector organizations with malicious domains like pdf-update[.]com.",  # noqa: E501
        "summary": "Zero-day CVE-2026-9012 in PDF parsing library actively exploited targeting financial sector.",  # noqa: E501
        "tags": ["zero-day", "pdf", "active-exploitation"],
        "published_at": datetime.now(UTC).isoformat(),
    },
    {
        "title": "Supply Chain Attack Compromises Popular npm Package",
        "url": "https://example.com/news/npm-supply-chain",
        "source": "ZDNet",
        "content": "A supply chain attack has compromised a popular npm package with over 1 million weekly downloads. Malicious code was inserted that exfiltrates environment variables and SSH keys to attacker-controlled servers at 10.0.0.1. The malicious version has since been taken down. Users are advised to rotate any credentials that may have been exposed and audit their dependencies.",  # noqa: E501
        "summary": "Supply chain attack on popular npm package exfiltrates credentials, 1M+ downloads affected.",  # noqa: E501
        "tags": ["supply-chain", "npm", "malware"],
        "published_at": datetime.now(UTC).isoformat(),
    },
]


class NewsScraper:
    """Manages news sources and simulated article scraping."""

    @staticmethod
    def get_sources() -> list[dict[str, Any]]:
        return NEWS_SOURCES

    @staticmethod
    def get_seed_articles() -> list[dict[str, Any]]:
        return SEED_ARTICLES
