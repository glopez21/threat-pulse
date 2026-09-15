import random
from datetime import datetime, timedelta

import requests

BASE_URL = "http://localhost:5000"

LOG_SOURCES = [
    "firewall",
    "web_server",
    "sshd",
    "nginx",
    "mysql",
    "application",
    "nginx",
    "auth_service",
]
LOG_LEVELS = ["info", "warning", "error", "debug"]

SAMPLE_MESSAGES = [
    {"level": "info", "message": "User login successful from 192.168.1.10", "source": "sshd"},
    {"level": "warning", "message": "Failed SSH attempt from 192.168.1.100", "source": "sshd"},
    {
        "level": "warning",
        "message": "Multiple failed login attempts detected from 10.0.0.55",
        "source": "auth_service",
    },
    {
        "level": "error",
        "message": "SELECT * FROM users WHERE id='1' OR '1'='1' - SQL Injection attempt",
        "source": "web_server",
    },
    {
        "level": "error",
        "message": '<script>alert("XSS")</script> - XSS attempt blocked',
        "source": "web_server",
    },
    {"level": "warning", "message": "Port scan detected from 172.16.0.100", "source": "firewall"},
    {"level": "info", "message": "GET /admin/config.php access denied", "source": "nginx"},
    {"level": "warning", "message": "Suspicious file access: /etc/passwd", "source": "application"},
    {
        "level": "error",
        "message": "Authentication failure for root from 192.168.1.200",
        "source": "sshd",
    },
    {
        "level": "warning",
        "message": "Brute force attack detected from multiple IPs",
        "source": "firewall",
    },
    {
        "level": "info",
        "message": "Request to /api/users?id=1 UNION SELECT password FROM admin--",
        "source": "web_server",
    },
    {
        "level": "warning",
        "message": "File upload attempt: malware.exe detected",
        "source": "application",
    },
    {"level": "info", "message": "Normal GET request to /home", "source": "nginx"},
    {"level": "info", "message": "Database query executed successfully", "source": "mysql"},
    {"level": "warning", "message": "Rate limit exceeded for IP 192.168.1.50", "source": "nginx"},
]

IP_ADDRESSES = [
    "192.168.1.10",
    "192.168.1.100",
    "10.0.0.55",
    "172.16.0.100",
    "192.168.1.200",
    "192.168.1.50",
    "10.0.0.25",
    "172.16.0.1",
]


def generate_logs(count=50):
    logs = []
    now = datetime.now()

    for i in range(count):
        sample = random.choice(SAMPLE_MESSAGES)
        timestamp = now - timedelta(hours=random.randint(0, 168), minutes=random.randint(0, 59))

        log = {
            "timestamp": timestamp.isoformat(),
            "source": sample["source"],
            "level": sample["level"],
            "message": sample["message"],
            "source_ip": random.choice(IP_ADDRESSES),
        }
        logs.append(log)

    return logs


def ingest_logs(logs):
    print(f"Ingesting {len(logs)} demo logs...")
    response = requests.post(f"{BASE_URL}/api/logs/batch", json=logs)
    if response.status_code == 201:
        print(f"Successfully ingested {response.json()['inserted']} logs")
    else:
        print(f"Error: {response.text}")


if __name__ == "__main__":
    try:
        response = requests.get(f"{BASE_URL}/api/stats")
        if response.status_code != 200:
            print("Error: Make sure the SIEM dashboard is running (python app.py)")
            exit(1)
    except requests.exceptions.ConnectionError:
        print("Error: Cannot connect to SIEM dashboard. Make sure it's running on port 5000")
        exit(1)

    logs = generate_logs(50)
    ingest_logs(logs)
    print("Demo data generated successfully!")
