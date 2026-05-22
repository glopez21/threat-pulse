import ipaddress
import re
from dataclasses import dataclass, field
from typing import List, Optional, Set


@dataclass
class ExtractedIOC:
    value: str
    ioc_type: str
    context: Optional[str] = None
    source_field: Optional[str] = None


_IPV4_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_PATTERN = re.compile(
    r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b"
    r"|\b(?:[0-9a-fA-F]{1,4}:){1,7}:"
    r"|\b(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}\b"
    r"|\b::(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4}\b"
)
_DOMAIN_PATTERN = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?:com|org|net|edu|gov|mil|io|ai|app|dev|xyz|info|biz|"
    r"uk|de|jp|cn|ru|br|au|fr|eu|nl|in|it|"
    r"cloud|online|tech|store|blog|me|tv|co)\b",
    re.IGNORECASE,
)
_URL_PATTERN = re.compile(
    r"https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+(?::\d+)?"
    r"(?:/[\w\-./?%&=+#]*)?",
    re.IGNORECASE,
)
_EMAIL_PATTERN = re.compile(r"\b[\w\.-]+@[\w\.-]+\.\w+\b")
_MD5_PATTERN = re.compile(r"\b[0-9a-fA-F]{32}\b")
_SHA1_PATTERN = re.compile(r"\b[0-9a-fA-F]{40}\b")
_SHA256_PATTERN = re.compile(r"\b[0-9a-fA-F]{64}\b")


def _is_private_ip(ip_str: str) -> bool:
    try:
        return ipaddress.ip_address(ip_str).is_private
    except ValueError:
        return False


def _is_system_domain(domain: str) -> bool:
    internal_domains = {
        "localhost", "local", "localhost.localdomain",
        "example.com", "example.org", "example.net",
        "test.com", "test.org", "test.net",
        ".local", ".internal", ".lan", ".intranet",
    }
    if domain.startswith(tuple(internal_domains)):
        return True
    for suffix in [".local", ".internal", ".lan", ".intranet"]:
        if domain.endswith(suffix):
            return True
    return False


def extract_iocs(text: str, source_field: Optional[str] = None) -> List[ExtractedIOC]:
    if not text:
        return []

    seen: Set[str] = set()
    results: List[ExtractedIOC] = []

    def add(value: str, ioc_type: str) -> None:
        normalized = value.lower().strip().rstrip(".")
        if normalized in seen:
            return
        if not normalized or len(normalized) > 1000:
            return
        seen.add(normalized)

        if ioc_type == "ip":
            if _is_private_ip(normalized):
                return
        if ioc_type == "domain":
            if _is_system_domain(normalized):
                return

        results.append(
            ExtractedIOC(
                value=normalized,
                ioc_type=ioc_type,
                source_field=source_field,
            )
        )

    for match in _SHA256_PATTERN.finditer(text):
        add(match.group(), "hash")
    for match in _SHA1_PATTERN.finditer(text):
        add(match.group(), "hash")
    for match in _MD5_PATTERN.finditer(text):
        add(match.group(), "hash")

    for match in _URL_PATTERN.finditer(text):
        add(match.group(), "url")

    for match in _EMAIL_PATTERN.finditer(text):
        add(match.group(), "email")

    for match in _DOMAIN_PATTERN.finditer(text):
        domain = match.group().lower()
        if not domain.startswith("http"):
            add(domain, "domain")

    for match in _IPV6_PATTERN.finditer(text):
        add(match.group(), "ip")
    for match in _IPV4_PATTERN.finditer(text):
        add(match.group(), "ip")

    return results


def extract_iocs_from_event(event: dict) -> List[ExtractedIOC]:
    iocs: List[ExtractedIOC] = []
    seen: Set[str] = set()

    fields_to_check = []

    for field_name in ["message", "raw_data", "normalized_data"]:
        value = event.get(field_name)
        if value is None:
            continue
        fields_to_check.append((str(value), field_name))

    if event.get("ip_address"):
        ip = event["ip_address"]
        if isinstance(ip, str) and ip not in seen:
            seen.add(ip)
            if not _is_private_ip(ip):
                iocs.append(
                    ExtractedIOC(value=ip, ioc_type="ip", source_field="ip_address")
                )

    for field in event.get("raw_data", {}):
        val = str(event["raw_data"][field])
        if len(val) > 3 and val not in seen:
            fields_to_check.append((val, f"raw_data.{field}"))

    for text, field_name in fields_to_check:
        extracted = extract_iocs(text, source_field=field_name)
        for ioc in extracted:
            if ioc.value not in seen:
                seen.add(ioc.value)
                iocs.append(ioc)

    return iocs
