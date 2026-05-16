# threatpulse-agent

Lightweight connector for sending system logs and telemetry to a centralized ThreatPulse SOC platform.

## Installation

```bash
pip install threatpulse-agent
```

Or from source:
```bash
cd agents/threatpulse-agent
pip install -e .
```

## Usage

```bash
# Run interactively
threatpulse-agent run \
  --api-url http://your-server/api/siem \
  --token your-auth-token \
  --source webserver-01

# Run as daemon
threatpulse-agent run --daemon

# Install as systemd service
threatpulse-agent install \
  --api-url http://your-server/api/siem \
  --token your-auth-token
```

## Docker

```bash
docker run -d \
  -v /var/log:/var/log:ro \
  threatpulse-agent \
  --api-url http://server/api/siem \
  --token abc123 \
  --source docker-host
```
