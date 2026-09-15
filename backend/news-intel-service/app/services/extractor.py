"""IOC and CVE extraction from article content."""

import re
from typing import Any


class IOCCVEExtractor:
    """Extracts IOCs and CVEs from text content using regex patterns."""

    IOC_PATTERNS = {
        "ip": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
        "domain": re.compile(
            r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b"
        ),
        "url": re.compile(r"https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+[-\w/%=~+&?#@!$*\'.,;:]*"),
        "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "hash_md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
        "hash_sha1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
        "hash_sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
        "cve": re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE),
    }

    @staticmethod
    def extract_iocs(text: str) -> list[dict[str, str]]:
        iocs = []
        seen = set()

        for ioc_type, pattern in IOCCVEExtractor.IOC_PATTERNS.items():
            if ioc_type == "cve":
                continue
            for match in pattern.finditer(text):
                value = match.group()
                if value not in seen:
                    seen.add(value)
                    iocs.append({"ioc_type": ioc_type, "value": value})

        return iocs

    @staticmethod
    def extract_cves(text: str) -> list[str]:
        pattern = IOCCVEExtractor.IOC_PATTERNS["cve"]
        return list(set(pattern.findall(text)))

    @staticmethod
    def extract_all(text: str) -> dict[str, Any]:
        iocs = IOCCVEExtractor.extract_iocs(text)
        cves = IOCCVEExtractor.extract_cves(text)
        return {"iocs": iocs, "cves": cves}

    @staticmethod
    def generate_summary(text: str, max_sentences: int = 3) -> str:
        sentences = re.split(r"(?<=[.!?])\s+", text)
        if len(sentences) <= max_sentences:
            return text
        return " ".join(sentences[:max_sentences]) + "."
