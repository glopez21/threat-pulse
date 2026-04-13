# ThreatPulse Data Simulator

A comprehensive data and attack simulator for the ThreatPulse platform. Generate realistic security events for practice, testing, and training.

## Overview

The simulator generates various types of security data:

- **Normal Traffic**: Firewall logs, auth events, DNS queries, web requests
- **Network Flows**: Traffic patterns with occasional anomalies
- **Security Incidents**: Realistic incident reports
- **Vulnerabilities**: CVE findings from assessments
- **Threat Intelligence**: IOC entries from threat feeds

## Quick Start

### Option 1: Docker (Recommended)

```bash
# Start platform with simulator
docker-compose --profile simulator up -d

# View simulator logs
docker-compose logs -f simulator
```

### Option 2: Local Python

```bash
cd simulator

# Install dependencies
pip install -r requirements.txt

# Run interactive menu
python main.py

# Or run directly
python data_generator.py --rate 5.0
```

## Simulator Modes

### 1. Normal Traffic Mode

Generates steady flow of security events at configurable rate.

```bash
python data_generator.py --rate 1.0 --url http://localhost
```

**Arguments**:
- `--rate`: Events per second multiplier (default: 1.0)
- `--url`: API base URL (default: http://localhost)
- `--seed`: Random seed for reproducibility

**Generated Data**:
- Firewall logs (ALLOW/DENY/DROP)
- IDS alerts
- Authentication events
- DNS queries
- Network flows

### 2. Attack Scenario Mode

Simulate specific attack patterns.

```bash
python attack_scenarios.py --scenario portscan --target 10.0.1.50
```

**Available Scenarios**:

| Scenario | Flag | Description | Duration |
|----------|------|-------------|----------|
| Port Scan | `--scenario portscan` | TCP port scan (1-1024) | ~2 min |
| SSH Brute Force | `--scenario bruteforce` | 100 login attempts | ~1 min |
| DDoS | `--scenario ddos` | Traffic flood | ~30 sec |
| Data Exfiltration | `--scenario exfil` | Large data transfer | ~30 sec |
| Malware C2| `--scenario c2` | Beacon communication | ~2 min |

**Arguments**:
- `--scenario`: Attack type (required)
- `--target`: Target IP address (default: 10.0.1.50)
- `--url`: API base URL (default: http://localhost)

### 3. Mixed Mode

Normal traffic with random attack injection.

```bash
python main.py
# Select option "3. Continuous Mixed Mode"
# Enter duration in seconds (default: 300)
```

### 4. Burst Mode

High-volume event generation for stress testing.

```bash
python main.py
# Select option "4. Burst Mode"
# Enter duration in seconds (default: 60)
```

## Interactive Menu

Run the interactive menu for guided operation:

```bash
python main.py
```

```
╔══════════════════════════════════════════════════════════════╗
║                    ThreatPulse Simulator                      ║
║                    Data & Attack Generator                    ║
╠══════════════════════════════════════════════════════════════╣
║  Generate realistic security data for practice and testing  ║
╚══════════════════════════════════════════════════════════════╝

┌─────────────────────────────────────────────────────────────┐
│ Main Menu                                                    │
├─────────────────────────────────────────────────────────────┤
│  1. Start Normal Traffic Generator                          │
│  2. Attack Scenario Simulation                              │
│  3. Continuous Mixed Mode (normal + random attacks)          │
│  4. Burst Mode (high-volume events)                         │
│  5. Configuration                                            │
│  0. Exit                                                     │
└─────────────────────────────────────────────────────────────┘
```

## Attack Scenarios Detail

### Port Scan

Simulates reconnaissance activity:
- Sequential port scanning (1-1024)
- TCP SYN packets
- Generates network flows
- Creates IDS alerts for scan detection
- Produces incident on completion

```bash
python attack_scenarios.py --scenario portscan --target 192.168.1.100
```

### SSH Brute Force

Simulates credential attack:
- Multiple failed login attempts
- Various usernames (root, admin, user, etc.)
- Auth logs with failed status
- Single source IP for correlation
- Incident created for detection practice

```bash
python attack_scenarios.py --scenario bruteforce --target 10.0.1.50
```

### DDoS Attack

Simulates distributed denial of service:
- High-volume traffic to target
- Multiple source IPs
- TCP/UDP flood patterns
- Critical severity alerts
- Network flow anomalies

```bash
python attack_scenarios.py --scenario ddos --target web-server-01
```

### Data Exfiltration

Simulates data theft:
- Large outbound data transfers
- Suspicious destination IPs
- Traffic to external services
- Anomaly flags on flows
- Critical severity incident

```bash
python attack_scenarios.py --scenario exfil --target 10.0.1.100
```

### Malware C2

Simulates command & control communication:
- Periodic beacon traffic
- Communication with known C2 servers
- HTTPS/DNS tunneling patterns
- Low-volume but persistent traffic
- Critical severity with threat intel correlation

```bash
python attack_scenarios.py --scenario c2 --target workstation-05
```

## Generated Data Examples

### Firewall Log

```json
{
  "timestamp": "2024-01-15T10:30:45",
  "source": "firewall",
  "level": "warning",
  "message": "DENY connection from 192.168.1.100 to 10.0.1.50:22",
  "category": "network",
  "source_ip": "192.168.1.100",
  "destination_ip": "10.0.1.50",
  "destination_port": 22,
  "protocol": "TCP",
  "action": "DENY"
}
```

### Incident

```json
{
  "title": "Port Scan Detected - 192.168.1.100",
  "description": "Reconnaissance activity detected targeting server-01",
  "severity": "medium",
  "status": "new",
  "source_ip": "192.168.1.100",
  "target_asset": "server-01",
  "evidence": [
    {"type": "pcap", "description": "Network capture", "size": 5420},
    {"type": "log", "description": "Firewall logs", "source": "firewall"}
  ]
}
```

### Network Flow

```json
{
  "timestamp": "2024-01-15T10:30:45",
  "source_ip": "192.168.1.100",
  "source_port": 54321,
  "destination_ip": "10.0.1.50",
  "destination_port": 443,
  "protocol": "HTTPS",
  "bytes": 125000,
  "packets": 150,
  "duration": 5,
  "is_anomalous": false
}
```

## Practice Workflows

### Workflow 1: Incident Response Training

```bash
# Terminal 1: Start the simulator
cd simulator
python main.py
# Select: 1. Normal Traffic

# Terminal 2: After 2 minutes, inject an attack
python attack_scenarios.py --scenario bruteforce

# Dashboard: Watch for:
# - New incidents appearing
# - Failed login attempts in SIEM
# - Network anomalies

# Practice:
# - Triage incidents
# - Investigate source IP
# - Create detection rules
# - Execute response playbook
```

### Workflow 2: Detection Engineering

```bash
# Start continuous traffic
python data_generator.py --rate 3.0

# In dashboard:
# 1. Observe normal traffic patterns
# 2. Note baseline metrics
# 3. Create detection rules

# Inject attack
python attack_scenarios.py --scenario portscan

# Validate:
# - Detection triggers
# - Alert fired
# - Incident created
```

### Workflow 3: Team Training Exercise

```bash
# Facilitator runs hidden attacks
# Team must:
# 1. Identify ongoing attacks
# 2. Investigate and triage
# 3. Create comprehensive timeline
# 4. Develop response plan
# 5. Document lessons learned

# Facilitator commands:
python attack_scenarios.py --scenario ddos --target 10.0.1.10
sleep 120
python attack_scenarios.py --scenario exfil --target 10.0.1.100
```

## Configuration

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `API_URL` | http://localhost | API endpoint |
| `SIMULATION_RATE` | 1.0 | Events per second |
| `ENABLE_ATTACKS` | true | Allow attack scenarios |
| `ATTACK_FREQUENCY` | medium | Attack injection rate |

### Customizing Attack Parameters

Edit `attack_scenarios.py` to customize:

```python
# Adjust attack intensity
ATTEMPTS = 100  # Brute force attempts
SCAN_RANGE = (1, 1024)  # Port scan range
DURATION = 30  # DDoS duration in seconds

# Add custom malicious IPs
MALICIOUS_IPS = ["192.168.1.100", "10.0.0.50", ...]

# Define internal assets
SERVERS = ["web-01", "db-01", "app-01"]
WORKSTATIONS = ["ws-001", "ws-002", ...]
```

## Troubleshooting

### Connection Errors

```
Error sending to http://localhost/api/incidents
```

**Solution**: Ensure platform is running:
```bash
docker-compose ps
docker-compose up -d
```

### No Data Appearing

**Check**:
1. Platform is running: `docker-compose ps`
2. API is accessible: `curl http://localhost/api/auth/login`
3. Simulator is running: Check logs

### Rate Too High

If system is overwhelmed:
```bash
# Reduce rate
python data_generator.py --rate 0.5

# Or burst mode for shorter duration
python main.py → Select "4. Burst Mode" → Enter 30 seconds
```

## Best Practices

1. **Start Slow**: Begin with `--rate 1.0` and increase
2. **Monitor Resources**: Watch CPU/memory during burst mode
3. **Use Seed**: For reproducible scenarios, use `--seed`
4. **Clean Data**: Clear databases between training sessions
5. **Document**: Keep notes on detection tuning
6. **Team Training**: Use mixed mode for realistic exercises

## License

Part of ThreatPulse - MIT License