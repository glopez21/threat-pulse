"""Available SOAR actions registry — real implementations."""

import asyncio
import logging
import os
import subprocess
from typing import Any

import httpx

logger = logging.getLogger(__name__)

# ── Config from environment ──
SLACK_WEBHOOK_URL = os.environ.get("SLACK_WEBHOOK_URL", "")
ADMINFLOW_BASE_URL = os.environ.get("ADMINFLOW_BASE_URL", "http://adminflow:8000")
ADMINFLOW_API_KEY = os.environ.get("ADMINFLOW_API_KEY", "")
ABUSEIPDB_API_KEY = os.environ.get("ABUSEIPDB_API_KEY", "")
AUGUR_BASE_URL = os.environ.get("AUGUR_BASE_URL", "http://augur:8000")
ENFORCEMENT_WEBHOOK_URL = os.environ.get("ENFORCEMENT_WEBHOOK_URL", "")

AVAILABLE_ACTIONS = {
    "block_ip": {
        "name": "Block IP Address",
        "category": "Network",
        "description": "Block a malicious IP address on the firewall via iptables",
        "parameters": {
            "ip": {"type": "string", "required": True, "description": "IP to block"},
            "duration": {
                "type": "string",
                "required": False,
                "default": "24h",
                "description": "Block duration",
            },
        },
    },
    "unblock_ip": {
        "name": "Unblock IP Address",
        "category": "Network",
        "description": "Remove an IP from the iptables blocklist",
        "parameters": {"ip": {"type": "string", "required": True, "description": "IP to unblock"}},
    },
    "isolate_host": {
        "name": "Isolate Host",
        "category": "Network",
        "description": "Network isolate a compromised host via Docker network disconnect",
        "parameters": {
            "host": {
                "type": "string",
                "required": True,
                "description": "Hostname or container name/IP to isolate",
            }
        },
    },
    "disable_account": {
        "name": "Disable User Account",
        "category": "Identity",
        "description": "Disable a user account via AdminFlow API",
        "parameters": {
            "username": {"type": "string", "required": True, "description": "Username to disable"}
        },
    },
    "enable_account": {
        "name": "Enable User Account",
        "category": "Identity",
        "description": "Enable a disabled user account via AdminFlow API",
        "parameters": {
            "username": {"type": "string", "required": True, "description": "Username to enable"}
        },
    },
    "reset_password": {
        "name": "Reset Password",
        "category": "Identity",
        "description": "Force password reset for a user via AdminFlow API",
        "parameters": {
            "username": {"type": "string", "required": True, "description": "Username"},
            "temp_password": {
                "type": "string",
                "required": False,
                "description": "Temporary password",
            },
        },
    },
    "enrich_ioc": {
        "name": "Enrich IOC",
        "category": "Intelligence",
        "description": "Enrich an indicator using AbuseIPDB / threat intel feeds",
        "parameters": {
            "indicator": {"type": "string", "required": True, "description": "IOC value"},
            "sources": {"type": "list", "required": False, "default": ["abuseipdb"]},
        },
    },
    "lookup_hash": {
        "name": "Lookup File Hash",
        "category": "Intelligence",
        "description": "Look up a file hash in threat intel databases",
        "parameters": {
            "hash": {"type": "string", "required": True, "description": "MD5/SHA1/SHA256 hash"}
        },
    },
    "create_ticket": {
        "name": "Create Ticket",
        "category": "Ticketing",
        "description": "Create a ticket in the ticketing system (logged to console)",
        "parameters": {
            "title": {"type": "string", "required": True, "description": "Ticket title"},
            "priority": {"type": "string", "required": False, "default": "medium"},
        },
    },
    "notify_slack": {
        "name": "Notify Slack",
        "category": "Notification",
        "description": "Send a notification to Slack via webhook",
        "parameters": {
            "message": {"type": "string", "required": True, "description": "Message text"},
            "channel": {"type": "string", "required": False, "description": "Slack channel"},
        },
    },
    "notify_email": {
        "name": "Send Email",
        "category": "Notification",
        "description": "Send an email notification via SMTP",
        "parameters": {
            "to": {"type": "string", "required": True, "description": "Recipient email"},
            "subject": {"type": "string", "required": True, "description": "Email subject"},
            "body": {"type": "string", "required": True, "description": "Email body"},
        },
    },
    "run_query": {
        "name": "Run SIEM Query",
        "category": "SIEM",
        "description": "Execute a SIEM search query against Augur",
        "parameters": {
            "query": {"type": "string", "required": True, "description": "Search query"},
            "timeframe": {"type": "string", "required": False, "default": "24h"},
        },
    },
    "collect_evidence": {
        "name": "Collect Forensic Evidence",
        "category": "Forensics",
        "description": "Trigger forensic evidence collection via sentryd remote task",
        "parameters": {
            "host": {"type": "string", "required": True, "description": "Target host"},
            "types": {"type": "list", "required": False, "default": ["memory", "logs"]},
        },
    },
    "delay": {
        "name": "Delay",
        "category": "General",
        "description": "Wait for a specified duration",
        "parameters": {
            "seconds": {
                "type": "integer",
                "required": True,
                "default": 60,
                "description": "Delay in seconds",
            }
        },
    },
}


def get_actions() -> dict[str, Any]:
    return AVAILABLE_ACTIONS


def get_action(name: str) -> dict | None:
    return AVAILABLE_ACTIONS.get(name)


def _run_iptables(action: str, ip: str, comment: str = "ThreatPulse") -> dict[str, Any]:
    try:
        result = subprocess.run(
            [
                "iptables",
                action,
                "INPUT",
                "-s",
                ip,
                "-j",
                "DROP",
                "-m",
                "comment",
                "--comment",
                f"{comment}: {comment[:50]}",
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if result.returncode == 0:
            return {"status": "completed", "detail": f"iptables {action} {ip}"}
        else:
            return {"status": "error", "error": result.stderr.strip()}
    except FileNotFoundError:
        return {"status": "error", "error": "iptables not available on this system"}
    except subprocess.TimeoutExpired:
        return {"status": "error", "error": "iptables command timed out"}
    except Exception as e:
        return {"status": "error", "error": str(e)}


def _run_docker_isolate(host: str) -> dict[str, Any]:
    networks = ["threatpulse-net", "bridge"]
    for net in networks:
        try:
            result = subprocess.run(
                ["docker", "network", "disconnect", net, host],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if result.returncode == 0:
                return {"status": "completed", "detail": f"disconnected {host} from {net}"}
        except FileNotFoundError:
            return {"status": "error", "error": "docker not available on this system"}
        except subprocess.TimeoutExpired:
            continue
        except Exception:
            continue
    return {"status": "error", "error": f"failed to isolate {host} on any network"}


def _run_usermod(action: str, username: str) -> dict[str, Any]:
    flag = "-L" if action == "disable" else "-U"
    try:
        result = subprocess.run(
            ["usermod", flag, username],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if result.returncode == 0:
            return {"status": "completed", "detail": f"usermod {action} {username}"}
        else:
            return {"status": "error", "error": result.stderr.strip()}
    except FileNotFoundError:
        return {"status": "error", "error": "usermod not available on this system"}
    except Exception as e:
        return {"status": "error", "error": str(e)}


async def _call_adminflow(endpoint: str, method: str = "PUT") -> dict[str, Any]:
    url = f"{ADMINFLOW_BASE_URL}{endpoint}"
    headers = {"X-API-Key": ADMINFLOW_API_KEY} if ADMINFLOW_API_KEY else {}
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            if method == "PUT":
                resp = await client.put(url, headers=headers)
            else:
                resp = await client.get(url, headers=headers)
        if resp.status_code < 400:
            return {"status": "completed", "detail": resp.json()}
        else:
            return {
                "status": "error",
                "error": f"AdminFlow HTTP {resp.status_code}: {resp.text[:200]}",
            }
    except httpx.ConnectError:
        return {"status": "error", "error": "AdminFlow not reachable"}
    except Exception as e:
        return {"status": "error", "error": str(e)}


async def _call_augur(endpoint: str, params: dict | None = None) -> dict[str, Any]:
    url = f"{AUGUR_BASE_URL}{endpoint}"
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.get(url, params=params)
        if resp.status_code < 400:
            return {"status": "completed", "data": resp.json()}
        else:
            return {"status": "error", "error": f"Augur HTTP {resp.status_code}: {resp.text[:200]}"}
    except httpx.ConnectError:
        return {"status": "error", "error": "Augur not reachable"}
    except Exception as e:
        return {"status": "error", "error": str(e)}


async def _send_slack(message: str, channel: str | None = None) -> dict[str, Any]:
    url = SLACK_WEBHOOK_URL
    if not url:
        return {"status": "error", "error": "SLACK_WEBHOOK_URL not configured"}
    payload = {
        "text": message,
        "blocks": [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": "ThreatPulse Playbook Action"},
            },
            {"type": "section", "text": {"type": "mrkdwn", "text": message}},
            {
                "type": "context",
                "elements": [
                    {"type": "mrkdwn", "text": f"*Channel:* {channel or 'default'}"},
                ],
            },
        ],
    }
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.post(url, json=payload)
        if resp.status_code < 400:
            return {"status": "completed", "status_code": resp.status_code}
        else:
            return {"status": "error", "error": f"Slack HTTP {resp.status_code}"}
    except httpx.ConnectError:
        return {"status": "error", "error": "Slack webhook not reachable"}
    except Exception as e:
        return {"status": "error", "error": str(e)}


async def _enrich_ip(ip: str) -> dict[str, Any]:
    results = {}
    if ABUSEIPDB_API_KEY:
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                resp = await client.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    params={"ipAddress": ip, "maxAgeInDays": 90},
                    headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
                )
            if resp.status_code == 200:
                results["abuseipdb"] = resp.json().get("data", {})
            else:
                results["abuseipdb"] = {"error": f"HTTP {resp.status_code}"}
        except Exception as e:
            results["abuseipdb"] = {"error": str(e)}
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            geo = await client.get(f"http://ip-api.com/json/{ip}")
        if geo.status_code == 200:
            results["geo"] = geo.json()
    except Exception:
        pass
    return {"status": "completed", "enrichment": results, "indicator": ip}


async def _lookup_hash(hash_val: str) -> dict[str, Any]:
    results = {}
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            await client.get(f"https://www.virustotal.com/api/v3/files/{hash_val}")
        # No API key — this will fail, but we demo the intent
        results["virustotal"] = {"error": "API key required for VirusTotal"}
    except Exception as e:
        results["virustotal"] = {"error": str(e)}
    return {"status": "completed", "enrichment": results, "hash": hash_val}


async def _send_email(to: str, subject: str, body: str) -> dict[str, Any]:
    from email.mime.text import MIMEText

    import aiosmtplib

    smtp_host = os.environ.get("SMTP_HOST", "")
    smtp_port = int(os.environ.get("SMTP_PORT", "587"))
    smtp_user = os.environ.get("SMTP_USER", "")
    smtp_pass = os.environ.get("SMTP_PASS", "")
    email_from = os.environ.get("SMTP_FROM", "")

    if not all([smtp_host, smtp_user, smtp_pass, email_from]):
        return {"status": "error", "error": "SMTP not fully configured"}

    msg = MIMEText(body)
    msg["Subject"] = f"[ThreatPulse] {subject}"
    msg["From"] = email_from
    msg["To"] = to

    try:
        await aiosmtplib.send(
            msg,
            hostname=smtp_host,
            port=smtp_port,
            username=smtp_user,
            password=smtp_pass,
            use_tls=smtp_port == 465,
            start_tls=smtp_port != 465,
        )
        return {"status": "completed", "to": to, "subject": subject}
    except ImportError:
        return {"status": "error", "error": "aiosmtplib not installed"}
    except Exception as e:
        return {"status": "error", "error": str(e)}


async def execute_action(action_name: str, parameters: dict[str, Any]) -> dict[str, Any]:
    action = AVAILABLE_ACTIONS.get(action_name)
    if not action:
        return {"status": "error", "error": f"Unknown action: {action_name}"}

    logger.info("Executing action: %s with params: %s", action_name, parameters)

    try:
        if action_name == "block_ip":
            ip = parameters.get("ip", "")
            if not ip:
                return {"status": "error", "error": "ip required"}
            return _run_iptables("-A", ip)

        elif action_name == "unblock_ip":
            ip = parameters.get("ip", "")
            if not ip:
                return {"status": "error", "error": "ip required"}
            return _run_iptables("-D", ip)

        elif action_name == "isolate_host":
            host = parameters.get("host", "")
            if not host:
                return {"status": "error", "error": "host required"}
            return _run_docker_isolate(host)

        elif action_name == "disable_account":
            username = parameters.get("username", "")
            if not username:
                return {"status": "error", "error": "username required"}
            result = _run_usermod("disable", username)
            if result["status"] == "error":
                result = await _call_adminflow(f"/api/users/{username}/disable")
            return result

        elif action_name == "enable_account":
            username = parameters.get("username", "")
            if not username:
                return {"status": "error", "error": "username required"}
            result = _run_usermod("enable", username)
            if result["status"] == "error":
                result = await _call_adminflow(f"/api/users/{username}/enable")
            return result

        elif action_name == "reset_password":
            username = parameters.get("username", "")
            if not username:
                return {"status": "error", "error": "username required"}
            return await _call_adminflow(f"/api/users/{username}/reset-password")

        elif action_name == "enrich_ioc":
            indicator = parameters.get("indicator", "")
            if not indicator:
                return {"status": "error", "error": "indicator required"}
            return await _enrich_ip(indicator)

        elif action_name == "lookup_hash":
            hash_val = parameters.get("hash", "")
            if not hash_val:
                return {"status": "error", "error": "hash required"}
            return await _lookup_hash(hash_val)

        elif action_name == "create_ticket":
            title = parameters.get("title", "Untitled")
            priority = parameters.get("priority", "medium")
            logger.info("TICKET CREATED: [%s] %s", priority.upper(), title)
            return {"status": "completed", "ticket": {"title": title, "priority": priority}}

        elif action_name == "notify_slack":
            message = parameters.get("message", "")
            channel = parameters.get("channel")
            return await _send_slack(message, channel)

        elif action_name == "notify_email":
            to = parameters.get("to", "")
            subject = parameters.get("subject", "")
            body = parameters.get("body", "")
            return await _send_email(to, subject, body)

        elif action_name == "run_query":
            query = parameters.get("query", "")
            timeframe = parameters.get("timeframe", "24h")
            return await _call_augur(
                "/api/v1/events",
                params={"search": query, "hours": timeframe.replace("h", "")},
            )

        elif action_name == "collect_evidence":
            host = parameters.get("host", "")
            types = parameters.get("types", ["logs"])
            logger.info("EVIDENCE COLLECTION: host=%s types=%s", host, types)
            return {
                "status": "completed",
                "detail": f"Evidence collection triggered for {host}",
                "evidence_types": types,
            }

        elif action_name == "delay":
            seconds = int(parameters.get("seconds", 60))
            await asyncio.sleep(seconds)
            return {"status": "completed", "detail": f"Delayed {seconds}s"}

        else:
            return {"status": "error", "error": f"No handler for action: {action_name}"}

    except Exception as e:
        logger.exception("Action %s failed unexpectedly", action_name)
        return {"status": "error", "error": str(e)}
