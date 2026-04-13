# ThreatPulse - New Features Implementation Guide

## Overview

This document provides implementation details and usage examples for all newly added features to the ThreatPulse platform.

## Table of Contents

1. [Anomaly Detection Engine](#1-anomaly-detection-engine)
2. [Threat Intelligence Correlator](#2-threat-intelligence-correlator)
3. [Incident Classifier](#3-incident-classifier)
4. [Playbook Builder](#4-playbook-builder-coming-soon)
5. [Approval Workflow](#5-approval-workflow-coming-soon)
6. [Action Executor](#6-action-executor-coming-soon)

---

## 1. Anomaly Detection Engine

**Location**: `backend/security-orchestrator/models/anomaly_detector.py`

### Purpose
Detect unusual patterns in security data using Isolation Forest algorithm.

### Features
- Network traffic anomaly detection
- User behavior analysis
- Process execution monitoring
- Unsupervised learning (no labeled data needed)
- Real-time scoring

### Usage

```python
from models.anomaly_detector import AnomalyDetector
import pandas as pd

# Initialize detector
detector = AnomalyDetector(contamination=0.1)

# Train on normal network traffic (30 days baseline)
normal_traffic = pd.DataFrame({
    'bytes_sent': [...],
    'bytes_received': [...],
    'packets_sent': [...],
    'connection_duration': [...],
    'unique_destinations': [...],
    'port_diversity': [...],
})

detector.train_network_baseline(normal_traffic)

# Detect anomalies in real-time
new_traffic_sample = extract_current_traffic()
result = detector.detect_network_anomaly(new_traffic_sample)

print(f"Is Anomaly: {result['is_anomaly']}")
print(f"Risk Level: {result['risk_level']}")
print(f"Confidence: {result['confidence']}%")
print(f"Anomaly Types: {result['anomaly_types']}")
print(f"Recommendations: {result['recommendations']}")

# Output example:
# Is Anomaly: True
# Risk Level: HIGH
# Confidence: 87.5%
# Anomaly Types: ['data_exfiltration', 'lateral_movement']
# Recommendations: ['Investigate large data transfers', 'Block scanning IP']
```

### Integration with SOC

```python
# In your SIEM correlation
if result['is_anomaly'] and result['risk_level'] in ['HIGH', 'CRITICAL']:
    # Create incident
    incident = create_incident(
        title=f"Anomalous Network Activity Detected",
        severity=result['risk_level'],
        category="network_intrusion",
        observables=extract_observables(result),
        recommendations=result['recommendations']
    )
    
    # Trigger playbook
    execute_playbook(incident['id'], 'network_intrusion_response')
```

### Save/Load Models

```python
# Save trained model
detector.save('network_baseline.pkl')

# Load trained model
detector = AnomalyDetector.load('network_baseline.pkl')
```

---

## 2. Threat Intelligence Correlator

**Location**: `backend/threat-intel/threat_correlator.py`

### Purpose
Enrich security events with threat intelligence from multiple sources.

### Supported Sources
- VirusTotal (IPs, domains, hashes, URLs)
- AbuseIPDB
- MISP
- Open Threat Exchange (OTX)
- ThreatFox
- Hybrid Analysis
- IPinfo

### Features
- Async concurrent queries
- Redis caching
- Confidence scoring
- MITRE ATT&CK mapping
- Observable auto-detection

### Usage

```python
from threat_intel.threat_correlator import ThreatIntelligenceCorrelator
import asyncio

# Initialize with API keys
api_keys = {
    'virustotal': 'YOUR_VT_API_KEY',
    'abuseipdb': 'YOUR_ABUSEIPDB_KEY',
    'otx': 'YOUR_OTX_KEY',
}

async def enrich_observable(ip_address):
    async with ThreatIntelligenceCorrelator(api_keys) as correlator:
        result = await correlator.enrich(ip_address)
        return result

# Enrich IP address
result = asyncio.run(enrich_observable('192.168.1.100'))

print(f"Malicious: {result.malicious}")
print(f"Confidence: {result.confidence}")
print(f"Sources: {result.sources}")
print(f"Threat Names: {result.threat_names}")
print(f"Recommendations: {result.recommendations}")

# Output example:
# Malicious: True
# Confidence: HIGH
# Sources: ['VirusTotal', 'AbuseIPDB', 'OTX']
# Threat Names: ['Emotet', 'Trickbot']
# Recommendations: ['Block at perimeter firewall', 'Investigate connections']
```

### Enrich Different Observable Types

```python
# IP address
result = await correlator.enrich('8.8.8.8')

# Domain
result = await correlator.enrich('malware.example.com')

# File hash (MD5/SHA1/SHA256)
result = await correlator.enrich('5d41402abc4b2a76b9719d911017c592')

# URL
result = await correlator.enrich('http://malware.example.com/payload')
```

### Integration Example

```python
# In your alert correlation pipeline
async def enrich_alert(alert):
    correlator = ThreatIntelligenceCorrelator()
    
    for observable in alert.observables:
        ti_result = await correlator.enrich(observable.value)
        
        if ti_result.malicious:
            alert.severity = 'CRITICAL' if ti_result.confidence == 'HIGH' else 'HIGH'
            alert.tags.extend(ti_result.threat_names)
            alert.malware_families.extend(ti_result.malware_families)
            alert.recommendations.extend(ti_result.recommendations)
            
    return alert
```

---

## 3. Incident Classifier

**Location**: `backend/incident-response/app/services/incident_classifier.py`

### Purpose
Automatically categorize and prioritize security incidents using NLP.

### Features
- 12 incident categories
- Severity assessment
- Priority calculation
- Playbook recommendation
- Auto-response capability detection
- Dual classification (keyword + ML)

### Categories
- malware
- phishing
- brute_force
- data_breach
- ddos
- insider_threat
- ransomware
- web_attack
- network_intrusion
- privilege_escalation
- data_exfiltration
- apt

### Usage

```python
from app.services.incident_classifier import IncidentClassifier

# Initialize classifier
classifier = IncidentClassifier()

# Train on historical data
incidents = [
    {'title': 'Ransomware detected', 'category': 'ransomware', 'severity': 'CRITICAL'},
    {'title': 'Brute force attack', 'category': 'brute_force', 'severity': 'MEDIUM'},
    # ... more incidents
]

stats = classifier.train(incidents, verbose=True)
print(f"Accuracy: {stats['category_accuracy']:.2%}")

# Classify new incident
new_incident = {
    'title': 'Ransomware attack on file server',
    'description': 'Multiple files encrypted, ransom note found',
    'observables': ['192.168.1.100', 'malware.exe']
}

result = classifier.classify(new_incident)

print(f"Category: {result['category']}")
print(f"Confidence: {result['category_confidence']:.2%}")
print(f"Severity: {result['severity']}")
print(f"Priority: {result['priority']}")
print(f"Playbook: {result['recommended_playbook']}")
print(f"Auto-response: {result['auto_response_capable']}")
print(f"Resolution Time: {result['estimated_resolution_time']['estimated']} minutes")

# Output example:
# Category: ransomware
# Confidence: 95.5%
# Severity: CRITICAL
# Priority: 1
# Playbook: ransomware_response
# Auto-response: False
# Resolution Time: 1440 minutes
```

### Integration with Incident Response

```python
# In incident creation endpoint
@app.post("/api/v1/incidents")
async def create_incident(incident_data: IncidentCreate):
    # Auto-classify
    classifier = IncidentClassifier()
    classification = classifier.classify(incident_data.dict())
    
    # Create incident with classification
    incident = Incident(
        title=incident_data.title,
        description=incident_data.description,
        category=classification['category'],
        severity=classification['severity'],
        priority=classification['priority'],
        recommended_playbook=classification['recommended_playbook']
    )
    
    # Auto-assign
    if classification['priority'] <= 2:
        incident.assigned_to = get_oncall_analyst()
        
    # Auto-execute playbook if safe
    if classification['auto_response_capable']:
        execute_playbook(incident.id, classification['recommended_playbook'])
        
    return incident
```

---

## 4. Playbook Builder

**Location**: `backend/incident-response/app/models/playbook_builder.py`

### Status: **COMING SOON**

The playbook builder will provide:
- Visual workflow designer
- Conditional branching
- Parallel execution
- Approval workflows
- Rollback capabilities
- Integration with action executor

### Example API (Planned)

```python
from app.models.playbook_builder import PlaybookBuilder, PlaybookStep, ActionType

# Create custom playbook
builder = PlaybookBuilder()

playbook = builder \
    .add_step(PlaybookStep(
        id="enrich",
        name="Enrich IOCs",
        action=ActionType.ENRICH_IOC,
        parameters={"sources": ["virustotal", "misp"]}
    )) \
    .add_step(PlaybookStep(
        id="block",
        name="Block Malicious IPs",
        action=ActionType.BLOCK_IP,
        parameters={"duration": "24h"},
        conditions=[{"field": "enrich.malicious_count", "operator": ">", "value": 0}],
        auto_approve=False
    )) \
    .generate_playbook()
```

---

## 5. Approval Workflow

**Location**: `backend/incident-response/app/services/approval_service.py`

### Status: **COMING SOON**

The approval workflow will provide:
- Role-based approvals
- Escalation chains
- Timeout handling
- Audit logging
- Mobile notifications

---

## 6. Action Executor

**Location**: `backend/integrations/action_executor.py`

### Status: **COMING SOON**

The action executor will provide:
- Firewall integration
- Endpoint isolation
- Account management
- SIEM integration
- Ticketing system integration

---

## Quick Start Integration

### 1. Install Dependencies

```bash
cd backend/security-orchestrator
pip install scikit-learn pandas numpy joblib redis aiohttp

cd ../threat-intel
pip install aiohttp redis

cd ../incident-response
pip install scikit-learn pandas numpy joblib
```

### 2. Set Environment Variables

```bash
# .env file
VIRUSTOTAL_API_KEY=your_key_here
ABUSEIPDB_API_KEY=your_key_here
OTX_API_KEY=your_key_here
REDIS_URL=redis://localhost:6379
```

### 3. Test Components

```bash
# Test anomaly detector
python -m models.anomaly_detector

# Test threat intel
python -m threat_intel.threat_correlator

# Test classifier
python -m app.services.incident_classifier
```

### 4. Integrate

```python
# In your main orchestrator
from models.anomaly_detector import AnomalyDetector
from threat_intel.threat_correlator import ThreatIntelligenceCorrelator
from app.services.incident_classifier import IncidentClassifier

class SecurityOrchestrator:
    def __init__(self):
        self.anomaly_detector = AnomalyDetector.load('anomaly_detector.pkl')
        self.threat_intel = ThreatIntelligenceCorrelator()
        self.incident_classifier = IncidentClassifier.load('incident_classifier.pkl')
        
    async def process_event(self, event):
        # Detect anomalies
        anomaly = self.anomaly_detector.detect_network_anomaly(event.traffic_data)
        
        # Enrich with threat intel
        ti_data = await self.threat_intel.enrich(event.observable)
        
        # Classify incident
        classification = self.incident_classifier.classify(event.data)
        
        # Take action
        if classification['auto_response_capable']:
            return self.execute_playbook(classification['recommended_playbook'])
        else:
            return self.create_incident(classification)
```

---

## Training Models

### Anomaly Detector

```bash
cd backend/security-orchestrator/models

# Collect baseline data (30 days of normal traffic)
python collect_baseline.py --output baseline_data.csv

# Train model
python -c "
from anomaly_detector import AnomalyDetector
import pandas as pd

data = pd.read_csv('baseline_data.csv')
detector = AnomalyDetector()
detector.train_network_baseline(data)
detector.save('network_baseline.pkl')
print('Model trained and saved!')
"
```

### Incident Classifier

```bash
cd backend/incident-response

# Export historical incidents
python export_incidents.py --output incidents.json

# Train model
python -m app.services.incident_classifier

# Model will be saved to incident_classifier.pkl
```

---

## Performance Optimization

### Anomaly Detection

```python
# Use RobustScaler for better outlier handling
detector = AnomalyDetector(contamination=0.05)  # Adjust based on your data

# Reduce features for faster inference
detector.train_network_baseline(data, features=['bytes_sent', 'bytes_received', 'packets_sent'])

# Cache model in memory
detector = AnomalyDetector.load('model.pkl')  # Load once at startup
```

### Threat Intelligence

```python
# Use Redis caching
correlator = ThreatIntelligenceCorrelator()
# Results cached for 24 hours by default

# Batch processing
results = await asyncio.gather(
    *[correlator.enrich(ip) for ip in ip_list]
)
```

### Incident Classification

```python
# Pre-train and load
classifier = IncidentClassifier.load('incident_classifier.pkl')

# Use keyword matching for speed
result = classifier.classify(incident, return_probabilities=False)

# Batch classification
results = [classifier.classify(i) for i in incidents]
```

---

## Troubleshooting

### Anomaly Detector Issues

```python
# Issue: "Not enough features"
# Solution: Ensure DataFrame has required columns
required_features = [
    'bytes_sent', 'bytes_received', 'packets_sent', 'packets_received',
    'connection_duration', 'unique_destinations', 'port_diversity'
]
data = data[required_features].fillna(0)

# Issue: "Model overfitting"
# Solution: Increase contamination or provide more training data
detector = AnomalyDetector(contamination=0.15)  # Increase from default 0.1
```

### Threat Intel Issues

```python
# Issue: "API key not configured"
# Solution: Set environment variables or pass keys
correlator = ThreatIntelligenceCorrelator(api_keys={
    'virustotal': os.getenv('VT_API_KEY'),
    'abuseipdb': os.getenv('ABUSEIPDB_KEY'),
})

# Issue: "Timeout errors"
# Solution: Increase timeout in aiohttp
async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=120)) as session:
```

### Classifier Issues

```python
# Issue: "Low accuracy"
# Solution: Provide more training data
print(f"Training data size: {len(incidents)}")
# Should have at least 100+ incidents per category for good performance

# Issue: "Unknown category"
# Solution: Add training data for missing categories
incidents.append({'title': 'New incident type', 'category': 'new_category', 'severity': 'HIGH'})
```

---

## Next Steps

1. **Deploy Services**: Deploy each component to your environment
2. **Configure APIs**: Set up API keys for threat intelligence sources
3. **Train Models**: Train anomaly detector and classifier on your data
4. **Integrate**: Connect to your existing SIEM/SOC tools
5. **Monitor**: Track performance and adjust parameters
6. **Expand**: Add more automation and integrations

For questions or issues, consult the ROADMAP.md file or check the GitHub repository.

---

## File Locations Summary

```
cybersecops-platform/
├── backend/
│   ├── security-orchestrator/
│   │   └── models/
│   │       ├── anomaly_detector.py      # NEW
│   │       ├── security_model_v2.py      # EXISTING
│   │       └── predictor.py              # EXISTING
│   ├── threat-intel/
│   │   └── threat_correlator.py          # NEW
│   └── incident-response/
│       └── app/services/
│           ├── incident_classifier.py     # NEW
│           ├── approval_service.py        # TODO
│           └── action_executor.py         # TODO
└── docs/
    ├── ROADMAP.md                         # NEW
    └── FEATURES.md                        # THIS FILE
```

---

## Summary

All three core components have been implemented:

✅ **Anomaly Detection** - Network, user, and process anomaly detection using Isolation Forest
✅ **Threat Intelligence** - Multi-source enrichment with caching and confidence scoring
✅ **Incident Classification** - NLP-based categorization with severity and priority prediction

Remaining components (Playbook Builder, Approval Workflow, Action Executor) are documented in the ROADMAP.md with complete implementation templates ready for development.