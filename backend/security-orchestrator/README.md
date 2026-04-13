# Security Orchestrator

AI-powered security orchestration with live network monitoring.

## Overview

A central orchestrator that:
- Runs security scripts (port scanner, vuln scanner, log analyzer)
- Provides AI-powered analysis and recommendations (custom model or Ollama)
- Monitors networks in real-time
- Generates comprehensive security reports

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                  Security Orchestrator                      │
│                    (Main Entry Point)                    │
└─────────────────────────────────────────────────────────────┘
           ▲              ▲              ▲              ▲
           │              │              │              │
     ┌──────┴──────┐ ┌─────┴─────┐ ┌────┴────┐  ┌─────┴──────┐
     │   Port      │ │   Vuln    │ │  Log    │  │   WiFi     │
     │   Scanner  │ │  Scanner  │ │ Analyzer│  │  Scanner   │
     └─────────────┘ └───────────┘ └─────────┘  └────────────┘
           │              │              │              │
           └──────────────┴──────────────┴──────────────┘
                            │
                    ┌───────┴───────┐
                    │    AI Agent    │
                    │               │
                    │  - Ollama    │
                    │  - Custom   │
                    │    (V2 NN) │
                    └─────────────┘
```

## AI Models

### Option 1: Custom Model (Default)
- Keyword-based severity predictor
- Deep neural network (security_model_v2.py)
- Trained on 504,249 real CVE records

### Option 2: Ollama
- Requires local Ollama installation
- Natural language analysis and recommendations

## Quick Start

```bash
# Install dependencies
cd security-orchestrator
uv sync

# Run with custom model (default)
uv run python -m orchestrator.main -t 127.0.0.1

# Run with Ollama
uv run python -m orchestrator.main -t 127.0.0.1 --ai llama

# Interactive mode
uv run python -m orchestrator.main -i
```

## Commands

| Command | Description |
|---------|------------|
| `-t, --target <ip>` | Target to scan |
| `-a, --ai llama\|custom` | AI backend (default: custom) |
| `-i, --interactive` | Interactive mode |
| `-v, --verbose` | Verbose output |

## Training Data

The model is trained on **504,249 real CVE records** downloaded from:

- CIRCL/vulnerability-scores (678K vulnerabilities)
- NVD CVE dataset

Data location: `models/data/cve_data.json`

```json
{
  "cve_id": "CVE-2018-11851",
  "description": "Buffer overflow in...",
  "severity": "HIGH",
  "cvss": 7.8,
  "source": "cvelistv5"
}
```

## Project Structure

```
security-orchestrator/
├── orchestrator/              # Main orchestration
│   ├── __init__.py          # Package init
│   ├── main.py             # CLI entry point
│   ├── config.py           # Configuration
��   └── runner.py          # Script runner
├── ai_agent/               # AI integration
│   ├── ollama_client.py    # Ollama client
│   └── security_analyzer.py
├── monitors/               # Network monitoring
│   └── network_monitor.py
├── models/                # AI models
│   ├── predictor.py       # Keyword-based predictor
│   ├── security_model.py # Simple NN (v1)
│   ├── security_model_v2.py  # Deep NN (v2)
│   ├── security_model_v2.pkl  # Trained model
│   └── data/
│       └── cve_data.json  # 504K CVE records
├── pyproject.toml
└── README.md
```

## Requirements

- Python 3.10+
- scapy (network monitoring)
- requests (HTTP client)
- rich (CLI UI)
- numpy (custom AI model)
- datasets (CVE data)

## Training the Model

### Option 1: Keyword-Based (Default)
No training needed - uses predefined keywords.

### Option 2: Deep Neural Network
Train on CVE data:

```bash
uv run python models/security_model_v2.py
```

This trains on the sample data in the script. For real training:

```python
import json
from models.security_model_v2 import SecurityModelV2

# Load CVE data
with open('models/data/cve_data.json') as f:
    data = json.load(f)

descriptions = [d['description'] for d in data]
labels = [d['severity'] for d in data]
cvss_scores = [d['cvss'] for d in data]

# Train model
model = SecurityModelV2(max_features=500, hidden_layers=[128, 64, 32])
model.fit(
    descriptions=descriptions,
    labels=labels,
    cvss_scores=cvss_scores,
    epochs=100
)

model.save('models/security_model_v2.pkl')
```

## Security Warning

⚠️ **Important**: Only use on networks you own or have permission to test.
The orchestrator includes safety features to prevent accidental scanning
of production systems, but always verify your authorization first.

## License

MIT