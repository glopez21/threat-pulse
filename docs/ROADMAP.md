# ThreatPulse Expansion Roadmap

## Table of Contents
1. [AI/ML Enhancements](#aiml-enhancements)
2. [SOAR Automation Expansion](#soar-automation-expansion)
3. [Threat Intelligence Integration](#threat-intelligence-integration)
4. [Incident Response Improvements](#incident-response-improvements)
5. [New Features Implementation](#new-features-implementation)

---

## AI/ML Enhancements

### 1. Anomaly Detection Engine

**Purpose**: Detect unusual patterns in network traffic, user behavior, and system activity

**Implementation**:
```python
# backend/security-orchestrator/models/anomaly_detector.py

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

class AnomalyDetector:
    """Detect anomalies in security data using isolation forest."""
    
    def __init__(self, contamination=0.1):
        self.models = {}
        self.scalers = {}
        self.contamination = contamination
        
    def train_network_baseline(self, traffic_data):
        """
        Learn normal network traffic patterns.
        
        Args:
            traffic_data: DataFrame with columns:
                - bytes_sent, bytes_received
                - packets_sent, packets_received
                - connection_duration
                - unique_destinations
                - port_diversity
        """
        scaler = StandardScaler()
        X = scaler.fit_transform(traffic_data)
        
        model = IsolationForest(
            contamination=self.contamination,
            random_state=42,
            n_estimators=100
        )
        model.fit(X)
        
        self.models['network'] = model
        self.scalers['network'] = scaler
        
    def detect_network_anomaly(self, traffic_sample):
        """
        Detect if network traffic is anomalous.
        
        Returns:
            dict with 'is_anomaly', 'anomaly_score', 'features'
        """
        if 'network' not in self.models:
            raise ValueError("Network baseline not trained")
            
        X = self.scalers['network'].transform([traffic_sample])
        prediction = self.models['network'].predict(X)[0]
        score = self.models['network'].score_samples(X)[0]
        
        return {
            'is_anomaly': prediction == -1,
            'anomaly_score': float(score),
            'risk_level': self._score_to_risk(score)
        }
    
    def train_user_baseline(self, user_activity):
        """
        Learn normal user behavior patterns.
        
        Args:
            user_activity: DataFrame with columns:
                - login_time (hour)
                - login_frequency (daily)
                - unique_ips_accessed
                - files_accessed
                - api_calls_made
        """
        # Similar to network baseline...
        
    def _score_to_risk(self, score):
        """Convert anomaly score to risk level."""
        if score < -0.5:
            return 'CRITICAL'
        elif score < -0.3:
            return 'HIGH'
        elif score < -0.1:
            return 'MEDIUM'
        return 'LOW'
```

**Usage**:
```python
# Train baseline from normal traffic
detector = AnomalyDetector()
detector.train_network_baseline(normal_traffic_df)

# Detect anomalies in new traffic
result = detector.detect_network_anomaly(new_traffic_sample)
if result['is_anomaly']:
    alert_soc(f"Anomalous network activity detected: {result['risk_level']}")
```

### 2. Threat Intelligence Correlation

**Purpose**: Enrich alerts with threat intel from multiple sources

```python
# backend/threat-intel/threat_correlator.py

import aiohttp
from typing import Dict, List, Optional

class ThreatIntelligenceCorrelator:
    """Correlate security events with threat intelligence."""
    
    def __init__(self):
        self.cache = {}  # Simple cache for performance
        self.api_keys = {
            'virustotal': os.getenv('VT_API_KEY'),
            'misp': os.getenv('MISP_API_KEY'),
            'otx': os.getenv('OTX_API_KEY'),
            'threatfox': os.getenv('THREATFOX_API_KEY'),
        }
        
    async def enrich_ip(self, ip_address: str) -> Dict:
        """
        Enrich IP with threat intelligence.
        
        Returns aggregated data from multiple sources.
        """
        if ip_address in self.cache:
            return self.cache[ip_address]
            
        results = await asyncio.gather(
            self._check_virustotal_ip(ip_address),
            self._check_abuseipdb(ip_address),
            self._check_misp_ip(ip_address),
            self._check_otx_ip(ip_address),
        )
        
        enriched = {
            'ip': ip_address,
            'malicious_count': sum(r['malicious'] for r in results),
            'sources': [r['source'] for r in results],
            'threats': [r['threat'] for r in results if r.get('threat')],
            'confidence': self._calculate_confidence(results),
            'recommendations': self._generate_recommendations(results),
        }
        
        self.cache[ip_address] = enriched
        return enriched
        
    async def _check_virustotal_ip(self, ip: str) -> Dict:
        """Check IP against VirusTotal."""
        async with aiohttp.ClientSession() as session:
            url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
            headers = {"x-apikey": self.api_keys['virustotal']}
            
            async with session.get(url, headers=headers) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    stats = data['data']['attributes']['last_analysis_stats']
                    return {
                        'source': 'VirusTotal',
                        'malicious': stats.get('malicious', 0),
                        'suspicious': stats.get('suspicious', 0),
                        'threat': data['data']['attributes'].get('threat', None)
                    }
        return {'source': 'VirusTotal', 'malicious': 0}
        
    async def enrich_hash(self, file_hash: str) -> Dict:
        """Enrich file hash with threat intel."""
        # Check against VirusTotal, Hybrid Analysis, etc.
        
    async def enrich_domain(self, domain: str) -> Dict:
        """Enrich domain with threat intel."""
        # Check against multiple threat intel sources
        
    async def enrich_url(self, url: str) -> Dict:
        """Enrich URL with threat intel."""
        # URL reputation and malware checks
        
    def _calculate_confidence(self, results: List[Dict]) -> str:
        """Calculate confidence based on source agreement."""
        malicious_scores = [r['malicious'] for r in results]
        avg_score = sum(malicious_scores) / len(malicious_scores)
        
        if avg_score > 5:
            return 'HIGH'
        elif avg_score > 2:
            return 'MEDIUM'
        return 'LOW'
```

### 3. Automated Incident Classification

**Purpose**: Automatically classify and prioritize incidents

```python
# backend/incident-response/app/services/incident_classifier.py

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline
import joblib

class IncidentClassifier:
    """Automatically classify incident types using NLP."""
    
    CATEGORIES = [
        'malware',
        'phishing',
        'brute_force',
        'data_breach',
        'ddos',
        'insider_threat',
        'ransomware',
        'web_attack',
        'network_intrusion',
        'privilege_escalation',
        'data_exfiltration',
        'aptn',
    ]
    
    def __init__(self):
        self.model = None
        self._load_model()
        
    def train(self, incident_descriptions: List[str], labels: List[str]):
        """
        Train the classifier on historical incidents.
        
        Args:
            incident_descriptions: List of incident descriptions
            labels: Corresponding category labels
        """
        self.model = Pipeline([
            ('tfidf', TfidfVectorizer(
                max_features=1000,
                ngram_range=(1, 2),
                stop_words='english'
            )),
            ('classifier', MultinomialNB(alpha=0.1))
        ])
        
        self.model.fit(incident_descriptions, labels)
        self._save_model()
        
    def classify(self, incident_data: Dict) -> Dict:
        """
        Classify an incident.
        
        Args:
            incident_data: Dictionary with incident details
            
        Returns:
            Classification with confidence scores
        """
        # Combine relevant fields
        text = f"{incident_data['title']} {incident_data.get('description', '')}"
        
        # Get prediction probabilities
        probs = self.model.predict_proba([text])[0]
        predicted_idx = probs.argmax()
        predicted_category = self.model.named_steps['classifier'].classes_[predicted_idx]
        confidence = probs[predicted_idx]
        
        # Get severity based on classification
        severity = self._determine_severity(incident_data, confidence)
        
        # Get recommended playbook
        playbook = self._get_recommended_playbook(predicted_category, severity)
        
        return {
            'category': predicted_category,
            'confidence': float(confidence),
            'severity': severity,
            'recommended_playbook': playbook,
            'priority': self._calculate_priority(severity, confidence),
            'all_probabilities': {
                cat: float(prob) 
                for cat, prob in zip(
                    self.model.named_steps['classifier'].classes_, 
                    probs
                )
            }
        }
        
    def _determine_severity(self, incident_data: Dict, confidence: float) -> str:
        """Determine incident severity."""
        # Use AI model if confidence is high
        if confidence > 0.8:
            category = self.model.predict([incident_data['title']])[0]
            
            severity_map = {
                'ransomware': 'CRITICAL',
                'data_breach': 'CRITICAL',
                'apt': 'CRITICAL',
                'malware': 'HIGH',
                'privilege_escalation': 'HIGH',
                'network_intrusion': 'HIGH',
                'brute_force': 'MEDIUM',
                'phishing': 'MEDIUM',
                'ddos': 'MEDIUM',
                'web_attack': 'MEDIUM',
                'insider_threat': 'HIGH',
                'data_exfiltration': 'CRITICAL',
            }
            
            return severity_map.get(category, 'MEDIUM')
        
        # Fall back to rule-based
        return self._rule_based_severity(incident_data)
    
    def _get_recommended_playbook(self, category: str, severity: str) -> str:
        """Get recommended playbook for category."""
        playbook_map = {
            'ransomware': 'ransomware_response',
            'malware': 'malware_containment',
            'phishing': 'phishing_response',
            'brute_force': 'brute_force_attack',
            'data_breach': 'data_breach_response',
            'ddos': 'ddos_mitigation',
            'network_intrusion': 'network_intrusion',
            'privilege_escalation': 'privilege_escalation',
        }
        
        return playbook_map.get(category, 'generic_response')
```

---

## SOAR Automation Expansion

### 1. Playbook Builder (Visual Workflow)

Create a visual playbook builder:

```python
# backend/incident-response/app/models/playbook_builder.py

from pydantic import BaseModel
from typing import List, Dict, Any, Optional
from enum import Enum

class ActionType(str, Enum):
    BLOCK_IP = "block_ip"
    QUARANTINE_HOST = "quarantine_host"
    RESET_PASSWORD = "reset_password"
    DISABLE_ACCOUNT = "disable_account"
    COLLECT_EVIDENCE = "collect_evidence"
    NOTIFY_TEAM = "notify_team"
    RUN_SCAN = "run_scan"
    ENRICH_IOC = "enrich_ioc"
    CREATE_TICKET = "create_ticket"
    ISOLATE_HOST = "isolate_host"

class Condition(str, Enum):
    EQUALS = "equals"
    NOT_EQUALS = "not_equals"
    CONTAINS = "contains"
    GREATER_THAN = "greater_than"
    LESS_THAN = "less_than"
    REGEX = "regex"

class PlaybookStep(BaseModel):
    id: str
    name: str
    description: Optional[str]
    action: ActionType
    parameters: Dict[str, Any]
    conditions: Optional[List[Dict]]  # Conditional execution
    on_success: Optional[str]  # Next step ID
    on_failure: Optional[str]  # Alternative step ID
    timeout: int = 300  # seconds
    retry_count: int = 3
    auto_approve: bool = False  # Requires human approval if False

class PlaybookBuilder:
    """Build and execute complex automation playbooks."""
    
    def __init__(self):
        self.steps = []
        self.variables = {}
        
    def add_step(self, step: PlaybookStep) -> 'PlaybookBuilder':
        """Add a step to the playbook."""
        self.steps.append(step)
        return self
        
    def add_conditional_branch(
        self,
        condition: str,
        if_true: List[PlaybookStep],
        if_false: List[PlaybookStep]
    ):
        """Add conditional branching logic."""
        # Add conditional logic
        return self
        
    def generate_playbook(self) -> Dict:
        """Generate playbook JSON."""
        return {
            'version': '1.0',
            'steps': [step.dict() for step in self.steps],
            'variables': self.variables,
        }

# Example: Advanced malware containment playbook
malware_playbook = PlaybookBuilder() \
    .add_step(PlaybookStep(
        id="step1",
        name="Enrich Indicators",
        description="Enrich IPs and hashes with threat intel",
        action=ActionType.ENRICH_IOC,
        parameters={
            "ioc_list": "{{event.indicators}}",
            "sources": ["virustotal", "misp", "otx"]
        },
        auto_approve=True
    )) \
    .add_step(PlaybookStep(
        id="step2",
        name="Block Malicious IPs",
        description="Block identified malicious IPs at firewall",
        action=ActionType.BLOCK_IP,
        parameters={
            "ips": "{{step1.malicious_ips}}",
            "duration": "24h",
            "reason": "Malware C2 communication"
        },
        conditions=[{
            "field": "step1.malicious_count",
            "operator": Condition.GREATER_THAN,
            "value": 0
        }],
        auto_approve=False  # Requires approval
    )) \
    .add_step(PlaybookStep(
        id="step3",
        name="Isolate Affected Host",
        description="Network isolate the compromised host",
        action=ActionType.ISOLATE_HOST,
        parameters={
            "host": "{{event.source_host}}",
            "reason": "Malware infection",
            "preserve_evidence": True
        },
        auto_approve=False
    )) \
    .add_step(PlaybookStep(
        id="step4",
        name="Collect Forensic Evidence",
        description="Gather memory dump and disk image",
        action=ActionType.COLLECT_EVIDENCE,
        parameters={
            "host": "{{event.source_host}}",
            "types": ["memory", "disk", "network_logs"],
            "preserve_chain_of_custody": True
        },
        on_success="step5"
    )) \
    .add_step(PlaybookStep(
        id="step5",
        name="Create Investigation Ticket",
        description="Create JIRA ticket for investigation",
        action=ActionType.CREATE_TICKET,
        parameters={
            "title": "Malware Incident - {{event.source_host}}",
            "priority": "{{event.severity}}",
            "assignee": "{{oncall_analyst}}"
        }
    ))
```

### 2. Approval Workflow System

```python
# backend/incident-response/app/services/approval_service.py

from datetime import datetime, timedelta
from typing import List, Optional
from enum import Enum

class ApprovalStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    ESCALATED = "escalated"
    TIMEOUT = "timeout"

class ApprovalRequest:
    """Represents an approval request for sensitive actions."""
    
    def __init__(
        self,
        action_id: str,
        action_type: str,
        incident_id: int,
        requested_by: int,
        parameters: Dict,
        justification: str,
        approval_level: int = 1,
        timeout_minutes: int = 30
    ):
        self.id = str(uuid.uuid4())
        self.action_id = action_id
        self.action_type = action_type
        self.incident_id = incident_id
        self.requested_by = requested_by
        self.parameters = parameters
        self.justification = justification
        self.approval_level = approval_level
        self.status = ApprovalStatus.PENDING
        self.created_at = datetime.now()
        self.timeout = timedelta(minutes=timeout_minutes)
        self.approvals = []
        self.rejections = []
        
    def approve(self, approver_id: int, comment: str = None):
        """Approve the request."""
        self.approvals.append({
            'approver_id': approver_id,
            'comment': comment,
            'timestamp': datetime.now()
        })
        
        # Check if enough approvals
        if len(self.approvals) >= self.approval_level:
            self.status = ApprovalStatus.APPROVED
            
    def reject(self, approver_id: int, reason: str):
        """Reject the request."""
        self.status = ApprovalStatus.REJECTED
        self.rejections.append({
            'approver_id': approver_id,
            'reason': reason,
            'timestamp': datetime.now()
        })
        
    def escalate(self, reason: str = "No response"):
        """Escalate if timeout reached."""
        self.status = ApprovalStatus.ESCALATED
        
    def is_expired(self) -> bool:
        """Check if approval request has expired."""
        return datetime.now() > (self.created_at + self.timeout)

class ApprovalService:
    """Manage approval workflows for sensitive actions."""
    
    # Actions requiring approval
    SENSITIVE_ACTIONS = {
        'block_ip': {'level': 1, 'timeout': 15},
        'isolate_host': {'level': 2, 'timeout': 10},
        'disable_account': {'level': 2, 'timeout': 30},
        'reset_password': {'level': 2, 'timeout': 30},
        'collect_evidence': {'level': 1, 'timeout': 60},
        'notify_executive': {'level': 3, 'timeout': 120},
    }
    
    def __init__(self, db: Session):
        self.db = db
        self.pending_requests = {}
        
    async def request_approval(
        self,
        action_type: str,
        incident_id: int,
        requested_by: int,
        parameters: Dict,
        justification: str
    ) -> ApprovalRequest:
        """Request approval for a sensitive action."""
        
        if action_type not in self.SENSITIVE_ACTIONS:
            # Auto-approve non-sensitive actions
            return self._create_auto_approved_request(action_type, parameters)
            
        config = self.SENSITIVE_ACTIONS[action_type]
        
        request = ApprovalRequest(
            action_id=str(uuid.uuid4()),
            action_type=action_type,
            incident_id=incident_id,
            requested_by=requested_by,
            parameters=parameters,
            justification=justification,
            approval_level=config['level'],
            timeout_minutes=config['timeout']
        )
        
        self.pending_requests[request.id] = request
        
        # Get approvers based on approval level
        approvers = await self._get_approvers(config['level'])
        
        # Send notification to approvers
        await self._notify_approvers(request, approvers)
        
        # Start timeout timer
        asyncio.create_task(self._monitor_timeout(request.id))
        
        return request
        
    async def approve_action(
        self,
        request_id: str,
        approver_id: int,
        comment: Optional[str] = None
    ):
        """Approve a pending request."""
        request = self.pending_requests.get(request_id)
        
        if not request:
            raise ValueError(f"Request {request_id} not found")
            
        request.approve(approver_id, comment)
        
        if request.status == ApprovalStatus.APPROVED:
            # Execute the action
            await self._execute_action(request)
            
    async def reject_action(
        self,
        request_id: str,
        approver_id: int,
        reason: str
    ):
        """Reject a pending request."""
        request = self.pending_requests.get(request_id)
        
        if not request:
            raise ValueError(f"Request {request_id} not found")
            
        request.reject(approver_id, reason)
        
        # Notify requester
        await self._notify_rejection(request)
        
    async def _execute_action(self, request: ApprovalRequest):
        """Execute the approved action."""
        action_executor = ActionExecutor()
        
        execution_result = await action_executor.execute(
            request.action_type,
            request.parameters
        )
        
        # Log execution
        await self._log_execution(request, execution_result)
        
        return execution_result
```

### 3. Integration Hub

Connect external systems:

```python
# backend/integrations/action_executor.py

class ActionExecutor:
    """Execute automated response actions."""
    
    def __init__(self):
        self.integrations = {
            'firewall': FirewallIntegration(),
            'endpoint': EndpointIntegration(),
            'siem': SIEMIntegration(),
            'ticketing': TicketingIntegration(),
            'communication': CommunicationIntegration(),
        }
        
    async def execute(self, action_type: str, parameters: Dict) -> Dict:
        """Execute an action based on type."""
        
        execution_map = {
            'block_ip': self._block_ip,
            'unblock_ip': self._unblock_ip,
            'isolate_host': self._isolate_host,
            'unisolate_host': self._unisolate_host,
            'disable_account': self._disable_account,
            'enable_account': self._enable_account,
            'reset_password': self._reset_password,
            'collect_evidence': self._collect_evidence,
            'run_scan': self._run_scan,
            'create_ticket': self._create_ticket,
            'send_notification': self._send_notification,
        }
        
        executor = execution_map.get(action_type)
        if not executor:
            raise ValueError(f"Unknown action type: {action_type}")
            
        return await executor(parameters)
        
    async def _block_ip(self, params: Dict) -> Dict:
        """Block an IP address at the firewall."""
        firewall = self.integrations['firewall']
        
        result = await firewall.block_ip(
            ip=params['ip'],
            duration=params.get('duration', '24h'),
            reason=params.get('reason', 'Security event'),
            rule_name=f"block_{params['ip']}_{datetime.now().strftime('%Y%m%d')}"
        )
        
        return {
            'status': 'success',
            'action': 'block_ip',
            'ip': params['ip'],
            'rule_id': result['rule_id'],
            'timestamp': datetime.now().isoformat()
        }
        
    async def _isolate_host(self, params: Dict) -> Dict:
        """Isolate a host from the network."""
        endpoint = self.integrations['endpoint']
        
        result = await endpoint.isolate(
            host=params['host'],
            isolation_type=params.get('type', 'network'),
            preserve_evidence=params.get('preserve_evidence', True)
        )
        
        return {
            'status': 'success',
            'action': 'isolate_host',
            'host': params['host'],
            'isolation_id': result['isolation_id'],
            'evidence_preserved': result['evidence_preserved']
        }
```

---

## Threat Intelligence Integration

### Extend MISP Integration

```python
# backend/threat-intel/misp_client.py

class EnhancedMISPClient:
    """Enhanced MISP integration with auto-correlation."""
    
    async def search_and_correlate(self, observables: List[Dict]) -> Dict:
        """Search MISP and correlate with events."""
        results = []
        
        for observable in observables:
            # Search MISP for this observable
            events = await self.search_observable(observable)
            
            # Calculate confidence
            confidence = self._calculate_confidence(events)
            
            # Extract MITRE ATT&CK techniques
            techniques = self._extract_attack_techniques(events)
            
            results.append({
                'observable': observable,
                'misp_events': events,
                'confidence': confidence,
                'attack_techniques': techniques,
                'related_campaigns': self._get_campaigns(events),
                'actor_info': self._get_actor_info(events)
            })
            
        return self._aggregate_results(results)
```

---

## Next Steps

1. **Choose a feature to implement first**
2. **I'll provide detailed implementation code**
3. **We'll add tests and documentation**
4. **Integrate with existing platform**

Which feature interests you most?