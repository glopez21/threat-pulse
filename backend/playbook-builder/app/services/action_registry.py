"""Available SOAR actions registry."""

from typing import Any

AVAILABLE_ACTIONS = {
    "block_ip": {
        "name": "Block IP Address",
        "category": "Network",
        "description": "Block a malicious IP address on the firewall",
        "parameters": {"ip": {"type": "string", "required": True, "description": "IP to block"},
                       "duration": {"type": "string", "required": False, "default": "24h", "description": "Block duration"}},
    },
    "unblock_ip": {
        "name": "Unblock IP Address",
        "category": "Network",
        "description": "Remove an IP from the blocklist",
        "parameters": {"ip": {"type": "string", "required": True, "description": "IP to unblock"}},
    },
    "isolate_host": {
        "name": "Isolate Host",
        "category": "Network",
        "description": "Network isolate a compromised host",
        "parameters": {"host": {"type": "string", "required": True, "description": "Hostname or IP to isolate"}},
    },
    "disable_account": {
        "name": "Disable User Account",
        "category": "Identity",
        "description": "Disable a user account in Active Directory",
        "parameters": {"username": {"type": "string", "required": True, "description": "Username to disable"}},
    },
    "enable_account": {
        "name": "Enable User Account",
        "category": "Identity",
        "description": "Enable a disabled user account",
        "parameters": {"username": {"type": "string", "required": True, "description": "Username to enable"}},
    },
    "reset_password": {
        "name": "Reset Password",
        "category": "Identity",
        "description": "Force password reset for a user",
        "parameters": {"username": {"type": "string", "required": True, "description": "Username"},
                       "temp_password": {"type": "string", "required": False, "description": "Temporary password"}},
    },
    "enrich_ioc": {
        "name": "Enrich IOC",
        "category": "Intelligence",
        "description": "Enrich an indicator using threat intel feeds",
        "parameters": {"indicator": {"type": "string", "required": True, "description": "IOC value"},
                       "sources": {"type": "list", "required": False, "default": ["virustotal", "abuseipdb"]}},
    },
    "lookup_hash": {
        "name": "Lookup File Hash",
        "category": "Intelligence",
        "description": "Look up a file hash in threat intel databases",
        "parameters": {"hash": {"type": "string", "required": True, "description": "MD5/SHA1/SHA256 hash"}},
    },
    "create_ticket": {
        "name": "Create Ticket",
        "category": "Ticketing",
        "description": "Create a ticket in the ticketing system",
        "parameters": {"title": {"type": "string", "required": True, "description": "Ticket title"},
                       "priority": {"type": "string", "required": False, "default": "medium"}},
    },
    "notify_slack": {
        "name": "Notify Slack",
        "category": "Notification",
        "description": "Send a notification to Slack",
        "parameters": {"message": {"type": "string", "required": True, "description": "Message text"},
                       "channel": {"type": "string", "required": False, "description": "Slack channel"}},
    },
    "notify_email": {
        "name": "Send Email",
        "category": "Notification",
        "description": "Send an email notification",
        "parameters": {"to": {"type": "string", "required": True, "description": "Recipient email"},
                       "subject": {"type": "string", "required": True, "description": "Email subject"},
                       "body": {"type": "string", "required": True, "description": "Email body"}},
    },
    "run_query": {
        "name": "Run SIEM Query",
        "category": "SIEM",
        "description": "Execute a SIEM search query",
        "parameters": {"query": {"type": "string", "required": True, "description": "Search query"},
                       "timeframe": {"type": "string", "required": False, "default": "24h"}},
    },
    "collect_evidence": {
        "name": "Collect Forensic Evidence",
        "category": "Forensics",
        "description": "Trigger forensic evidence collection from a host",
        "parameters": {"host": {"type": "string", "required": True, "description": "Target host"},
                       "types": {"type": "list", "required": False, "default": ["memory", "logs"]}},
    },
    "delay": {
        "name": "Delay",
        "category": "General",
        "description": "Wait for a specified duration",
        "parameters": {"seconds": {"type": "integer", "required": True, "default": 60,
                                    "description": "Delay in seconds"}},
    },
}


def get_actions() -> dict[str, Any]:
    return AVAILABLE_ACTIONS


def get_action(name: str) -> dict | None:
    return AVAILABLE_ACTIONS.get(name)


def execute_action(action_name: str, parameters: dict[str, Any]) -> dict[str, Any]:
    action = AVAILABLE_ACTIONS.get(action_name)
    if not action:
        return {"status": "error", "error": f"Unknown action: {action_name}"}
    return {
        "status": "simulated",
        "action": action_name,
        "parameters": parameters,
        "message": f"Action '{action_name}' executed (simulated)",
    }
