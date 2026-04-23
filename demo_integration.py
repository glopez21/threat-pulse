#!/usr/bin/env python3
"""
ARCLIGHT Integration Demo

Demonstrates the full integration workflow between security tools and ThreatPulse.
Shows service account authentication, webhook ingestion, and batch log submission.
"""

import json
import sys
import time
from datetime import datetime, timezone

sys.path.insert(0, "backend/siem-app")
sys.path.insert(0, "/home/w01f/projects/s3cIntegrate")

from s3c_integrate.client import ThreatPulseClient
from s3c_integrate.connectors.arclight import ARCLIGHTConnector
from s3c_integrate.connectors.aegis_edr import AEGISEDRConnector
from s3c_integrate.connectors.alertflow import AlertFlowConnector
from s3c_integrate.connectors.logsentry import LogSentryConnector
from s3c_integrate.connectors.deskpilot import DeskPilotConnector


def print_header(text: str):
    print(f"\n{'=' * 60}")
    print(f" {text}")
    print("=" * 60)


def demo_service_account_auth():
    print_header("1. Service Account Authentication")

    client = ThreatPulseClient(
        base_url="http://localhost:8000",
        service_account_id="svc-arclight",
        service_account_key="arclight-api-key-2026"
    )

    try:
        token = client.authenticate()
        print(f"✓ Authenticated successfully")
        print(f"  Token: {token[:20]}...")
        return token
    except Exception as e:
        print(f"✗ Authentication failed: {e}")
        return None


def demo_webhook_ingestion(token: str):
    print_header("2. Webhook Ingestion")

    client = ThreatPulseClient(base_url="http://localhost:8000")
    client.token = token

    sample_events = [
        {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": "critical",
            "source": "arclight",
            "message": "Suspicious login detected from unknown IP",
            "category": "authentication",
            "source_ip": "192.168.1.100",
            "user": "admin",
        },
        {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": "warning",
            "source": "aegis-edr",
            "message": "Process anomaly detected: powershell encoded command",
            "category": "process",
        },
    ]

    for event in sample_events:
        try:
            result = client.send_webhook(event, source="arclight", event_type="alert")
            print(f"✓ Ingested: {event['message'][:50]}... -> log #{result.get('log_id')}")
        except Exception as e:
            print(f"✗ Failed: {e}")


def demo_batch_ingestion(token: str):
    print_header("3. Batch Log Ingestion")

    client = ThreatPulseClient(base_url="http://localhost:8000")
    client.token = token

    logs = [
        {"timestamp": datetime.now(timezone.utc).isoformat(), "level": "info", "source": "logsentry", "message": "User login successful", "user": "john.doe"},
        {"timestamp": datetime.now(timezone.utc).isoformat(), "level": "info", "source": "logsentry", "message": "User login successful", "user": "jane.doe"},
        {"timestamp": datetime.now(timezone.utc).isoformat(), "level": "warning", "source": "logsentry", "message": "Failed login attempt", "user": "unknown"},
        {"timestamp": datetime.now(timezone.utc).isoformat(), "level": "error", "source": "logsentry", "message": "Database connection timeout", "category": "system"},
        {"timestamp": datetime.now(timezone.utc).isoformat(), "level": "info", "source": "logsentry", "message": "Configuration updated", "category": "admin"},
    ]

    try:
        result = client.ingest_batch(logs)
        print(f"✓ Batch ingested: {result['count']} logs")
        print(f"  First ID: {result['first_id']}, Last ID: {result['last_id']}")
    except Exception as e:
        print(f"✗ Batch ingestion failed: {e}")


def demo_connectors():
    print_header("4. Connector Examples")

    connectors = [
        ("ARCLIGHT", ARCLIGHTConnector()),
        ("AEGIS-EDR", AEGISEDRConnector()),
        ("AlertFlow", AlertFlowConnector()),
        ("LogSentry", LogSentryConnector()),
        ("DeskPilot", DeskPilotConnector()),
    ]

    for name, connector in connectors:
        print(f"\n{name}:")
        print(f"  Schema: {connector.schema_name}")
        print(f"  Version: {connector.version}")

        try:
            health = connector.health_check()
            print(f"  Health: {health}")
        except Exception as e:
            print(f"  Health: error ({e})")

        try:
            events = connector.fetch_events(limit=2)
            print(f"  Events: {len(events)} available")
        except Exception:
            print(f"  Events: (connector not configured)")


def demo_normalization():
    print_header("5. Data Normalization")

    from s3c_integrate.normalizers import normalize_security_event, normalize_alert
    from s3c_integrate.normalizers import normalize_ticket, normalize_compliance_finding

    raw_events = [
        {
            "vendor": "arclight",
            "event_type": "authentication_failure",
            "timestamp": "2026-04-22T10:30:00Z",
            "source_ip": "10.0.0.1",
            "user": "admin",
            "severity": 8,
        },
        {
            "vendor": "aegis-edr",
            "event_type": "process_creation",
            "child_pid": 1234,
            "parent_name": "explorer.exe",
        },
    ]

    for event in raw_events:
        normalized = normalize_security_event(event)
        print(f"  Raw: {event['event_type']} -> Normalized: {normalized.get('category', 'N/A')}")


def main():
    print_header("ARCLIGHT Integration Demo")
    print("This demo shows the integration between security tools and ThreatPulse")
    print(f"Timestamp: {datetime.now().isoformat()}")

    demo_service_account_auth()
    demo_webhook_ingestion(token=None)
    demo_batch_ingestion(token=None)
    demo_connectors()
    demo_normalization()

    print_header("Demo Complete")
    print("\nNext steps:")
    print("  1. Start ThreatPulse: docker-compose up -d")
    print("  2. Run full demo: python3 demo_integration.py")
    print("  3. Run tests: pytest tests/")


if __name__ == "__main__":
    main()