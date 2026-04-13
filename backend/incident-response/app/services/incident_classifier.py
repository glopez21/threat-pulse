#!/usr/bin/env python3
"""
================================================================================
INCIDENT CLASSIFIER
================================================================================
Automatically classify and categorize security incidents using NLP.

Uses machine learning to:
- Categorize incident type (malware, phishing, brute force, etc.)
- Assess severity
- Assign priority
- Recommend playbook
- Enable auto-response

Trained on historical incident data.
================================================================================
"""

import os
import joblib
import numpy as np
from typing import Dict, List, Tuple, Optional, Any
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
from datetime import datetime


class IncidentClassifier:
    """
    ML-powered incident classification system.

    Categories:
    - malware: Malware/virus infections
    - phishing: Phishing emails/websites
    - brute_force: Brute force attacks
    - data_breach: Data exfiltration/breaches
    - ddos: DDoS attacks
    - insider_threat: Malicious insider activity
    - ransomware: Ransomware attacks
    - web_attack: Web application attacks
    - network_intrusion: Network intrusions
    - privilege_escalation: Privilege escalation
    - data_exfiltration: Data exfiltration
    - apt: Advanced persistent threats
    """

    CATEGORIES = [
        "malware",
        "phishing",
        "brute_force",
        "data_breach",
        "ddos",
        "insider_threat",
        "ransomware",
        "web_attack",
        "network_intrusion",
        "privilege_escalation",
        "data_exfiltration",
        "apt",
    ]

    SEVERITY_LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]

    PRIORITY_LEVELS = [1, 2, 3, 4, 5]  # 1=highest, 5=lowest

    # Category to playbook mapping
    PLAYBOOK_MAP = {
        "malware": "malware_containment",
        "phishing": "phishing_response",
        "brute_force": "brute_force_response",
        "data_breach": "data_breach_response",
        "ddos": "ddos_mitigation",
        "insider_threat": "insider_threat_investigation",
        "ransomware": "ransomware_response",
        "web_attack": "web_attack_response",
        "network_intrusion": "network_intrusion_response",
        "privilege_escalation": "privilege_escalation_response",
        "data_exfiltration": "data_exfiltration_response",
        "apt": "apt_response",
    }

    # Category to severity mapping
    SEVERITY_MAP = {
        "ransomware": "CRITICAL",
        "data_breach": "CRITICAL",
        "apt": "CRITICAL",
        "data_exfiltration": "CRITICAL",
        "malware": "HIGH",
        "privilege_escalation": "HIGH",
        "network_intrusion": "HIGH",
        "insider_threat": "HIGH",
        "phishing": "MEDIUM",
        "brute_force": "MEDIUM",
        "ddos": "MEDIUM",
        "web_attack": "MEDIUM",
    }

    # Keywords for quick classification
    CATEGORY_KEYWORDS = {
        "malware": [
            "malware",
            "virus",
            "trojan",
            "worm",
            "backdoor",
            "rootkit",
            "spyware",
            "adware",
        ],
        "phishing": [
            "phishing",
            "spoofed",
            "fake email",
            "credential harvest",
            "fake website",
        ],
        "brute_force": [
            "brute force",
            "password spray",
            "credential stuffing",
            "failed login",
            "authentication attempt",
        ],
        "data_breach": [
            "data breach",
            "exfiltration",
            "unauthorized access",
            "data theft",
            "sensitive data",
        ],
        "ddos": ["ddos", "denial of service", "flood", "amplification", "volumetric"],
        "insider_threat": [
            "insider",
            "employee",
            "contractor",
            "malicious insider",
            "data theft by",
        ],
        "ransomware": [
            "ransomware",
            "encryption",
            "bitlocker",
            "wannacry",
            "ryuk",
            "lockbit",
        ],
        "web_attack": [
            "sql injection",
            "xss",
            "cross-site",
            "csrf",
            "webshell",
            "defacement",
        ],
        "network_intrusion": [
            "intrusion",
            "lateral movement",
            "c2",
            "command and control",
            "persistence",
        ],
        "privilege_escalation": [
            "privilege escalation",
            "admin",
            "root",
            "escalate",
            "unauthorized privilege",
        ],
        "data_exfiltration": [
            "exfiltration",
            "data leak",
            "sensitive data",
            "intellectual property",
            "confidential",
        ],
        "apt": [
            "apt",
            "advanced persistent",
            "nation state",
            "targeted attack",
            "sophisticated",
        ],
    }

    def __init__(self, model_path: str = None):
        """
        Initialize classifier.

        Args:
            model_path: Path to saved model (optional)
        """
        self.category_model = None
        self.severity_model = None

        if model_path and os.path.exists(model_path):
            self.load(model_path)
        else:
            self._create_models()

    def _create_models(self):
        """Create ML models."""
        # Category classification model
        self.category_model = Pipeline(
            [
                (
                    "tfidf",
                    TfidfVectorizer(
                        max_features=2000,
                        ngram_range=(1, 2),
                        stop_words="english",
                        min_df=2,
                        max_df=0.95,
                    ),
                ),
                ("classifier", MultinomialNB(alpha=0.1)),
            ]
        )

        # Severity classification model (can be same or different)
        self.severity_model = Pipeline(
            [
                (
                    "tfidf",
                    TfidfVectorizer(
                        max_features=1500, ngram_range=(1, 2), stop_words="english"
                    ),
                ),
                (
                    "classifier",
                    RandomForestClassifier(
                        n_estimators=100, max_depth=10, random_state=42
                    ),
                ),
            ]
        )

    def train(
        self, incidents: List[Dict], test_size: float = 0.2, verbose: bool = True
    ) -> Dict[str, Any]:
        """
        Train the classifier on historical incidents.

        Args:
            incidents: List of incident dictionaries with 'title', 'description', 'category'
            test_size: Fraction of data for testing
            verbose: Print training metrics

        Returns:
            Training statistics
        """
        # Prepare data
        texts = []
        categories = []
        severities = []

        for incident in incidents:
            # Combine title and description
            text = f"{incident['title']} {incident.get('description', '')} {incident.get('metadata', '')}"
            texts.append(text)
            categories.append(incident["category"])
            severities.append(incident.get("severity", "MEDIUM"))

        # Split data
        X_train, X_test, y_train_cat, y_test_cat, y_train_sev, y_test_sev = (
            train_test_split(
                texts,
                categories,
                severities,
                test_size=test_size,
                random_state=42,
                stratify=categories,
            )
        )

        # Train category model
        if verbose:
            print("[*] Training category classifier...")
        self.category_model.fit(X_train, y_train_cat)

        # Train severity model
        if verbose:
            print("[*] Training severity classifier...")
        self.severity_model.fit(X_train, y_train_sev)

        # Evaluate
        y_pred_cat = self.category_model.predict(X_test)
        y_pred_sev = self.severity_model.predict(X_test)

        if verbose:
            print("\n[*] Category Classification Report:")
            print(classification_report(y_test_cat, y_pred_cat))

            print("\n[*] Severity Classification Report:")
            print(classification_report(y_test_sev, y_pred_sev))

        # Return statistics
        cat_accuracy = (y_pred_cat == y_test_cat).mean()
        sev_accuracy = (y_pred_sev == y_test_sev).mean()

        return {
            "category_accuracy": cat_accuracy,
            "severity_accuracy": sev_accuracy,
            "train_size": len(X_train),
            "test_size": len(X_test),
            "categories": list(set(categories)),
            "timestamp": datetime.now().isoformat(),
        }

    def classify(
        self, incident_data: Dict, return_probabilities: bool = True
    ) -> Dict[str, Any]:
        """
        Classify an incident.

        Args:
            incident_data: Dictionary with incident details
            return_probabilities: Whether to return probability distribution

        Returns:
            Classification result with category, severity, priority, and recommendations
        """
        # Combine relevant fields
        text = self._prepare_text(incident_data)

        # Quick keyword-based classification for high confidence
        quick_result = self._quick_classify(text)
        if quick_result and quick_result["confidence"] > 0.9:
            return self._format_result(
                quick_result, incident_data, return_probabilities
            )

        # ML-based classification
        category_probs = self.category_model.predict_proba([text])[0]
        category_idx = category_probs.argmax()
        category = self.category_model.named_steps["classifier"].classes_[category_idx]
        category_confidence = category_probs[category_idx]

        severity_probs = self.severity_model.predict_proba([text])[0]
        severity_idx = severity_probs.argmax()
        severity = self.severity_model.named_steps["classifier"].classes_[severity_idx]
        severity_confidence = severity_probs[severity_idx]

        # Determine priority based on category and severity
        priority = self._calculate_priority(category, severity)

        # Get recommended playbook
        playbook = self.PLAYBOOK_MAP.get(category, "generic_response")

        result = {
            "category": category,
            "category_confidence": float(category_confidence),
            "severity": severity,
            "severity_confidence": float(severity_confidence),
            "priority": priority,
            "recommended_playbook": playbook,
            "auto_response_capable": self._can_auto_response(category, severity),
            "estimated_resolution_time": self._estimate_resolution_time(
                category, severity
            ),
            "keywords_matched": quick_result.get("keywords_matched", [])
            if quick_result
            else [],
        }

        if return_probabilities:
            result["all_probabilities"] = {
                "category": {
                    cat: float(prob)
                    for cat, prob in zip(
                        self.category_model.named_steps["classifier"].classes_,
                        category_probs,
                    )
                },
                "severity": {
                    sev: float(prob)
                    for sev, prob in zip(
                        self.severity_model.named_steps["classifier"].classes_,
                        severity_probs,
                    )
                },
            }

        return result

    def _prepare_text(self, incident_data: Dict) -> str:
        """Prepare text for classification."""
        fields = [
            incident_data.get("title", ""),
            incident_data.get("description", ""),
            incident_data.get("metadata", ""),
            " ".join(incident_data.get("tags", [])),
            str(incident_data.get("observables", [])),
        ]
        return " ".join(filter(None, fields))

    def _quick_classify(self, text: str) -> Optional[Dict]:
        """Quick keyword-based classification."""
        text_lower = text.lower()

        matches = {}
        for category, keywords in self.CATEGORY_KEYWORDS.items():
            matched = [kw for kw in keywords if kw in text_lower]
            if matched:
                matches[category] = matched

        if not matches:
            return None

        # Get best match
        best_category = max(matches.items(), key=lambda x: len(x[1]))
        confidence = len(best_category[1]) / len(
            self.CATEGORY_KEYWORDS[best_category[0]]
        )

        return {
            "category": best_category[0],
            "confidence": min(confidence + 0.5, 1.0),  # Boost confidence
            "keywords_matched": best_category[1],
            "method": "keyword",
        }

    def _calculate_priority(self, category: str, severity: str) -> int:
        """Calculate incident priority (1=highest, 5=lowest)."""
        severity_priority = {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4}

        category_priority = {
            "ransomware": 1,
            "data_breach": 1,
            "apt": 1,
            "malware": 2,
            "network_intrusion": 2,
            "privilege_escalation": 2,
            "phishing": 3,
            "brute_force": 3,
            "ddos": 3,
            "web_attack": 3,
        }

        sev_score = severity_priority.get(severity, 3)
        cat_score = category_priority.get(category, 3)

        return max(sev_score, cat_score)

    def _can_auto_response(self, category: str, severity: str) -> bool:
        """Check if incident can be auto-responded."""
        # Auto-response allowed for lower severity known categories
        auto_categories = {
            "brute_force": ["LOW", "MEDIUM"],
            "phishing": ["LOW", "MEDIUM"],
            "ddos": ["LOW", "MEDIUM"],
        }

        return category in auto_categories and severity in auto_categories[category]

    def _estimate_resolution_time(self, category: str, severity: str) -> Dict[str, int]:
        """Estimate resolution time."""
        base_times = {
            "brute_force": 30,
            "phishing": 60,
            "malware": 240,
            "ddos": 180,
            "web_attack": 120,
            "ransomware": 1440,  # 24 hours
            "data_breach": 480,
            "apt": 2880,  # 48 hours
        }

        severity_multipliers = {"CRITICAL": 3.0, "HIGH": 2.0, "MEDIUM": 1.0, "LOW": 0.5}

        base_minutes = base_times.get(category, 60)
        multiplier = severity_multipliers.get(severity, 1.0)

        return {
            "minimum": int(base_minutes * multiplier * 0.5),
            "estimated": int(base_minutes * multiplier),
            "maximum": int(base_minutes * multiplier * 2.0),
        }

    def _format_result(
        self, quick_result: Dict, incident_data: Dict, return_probabilities: bool
    ) -> Dict[str, Any]:
        """Format classification result."""
        category = quick_result["category"]
        severity = self.SEVERITY_MAP.get(category, "MEDIUM")
        priority = self._calculate_priority(category, severity)

        result = {
            "category": category,
            "category_confidence": quick_result["confidence"],
            "severity": severity,
            "severity_confidence": 0.85,
            "priority": priority,
            "recommended_playbook": self.PLAYBOOK_MAP.get(category, "generic_response"),
            "auto_response_capable": self._can_auto_response(category, severity),
            "estimated_resolution_time": self._estimate_resolution_time(
                category, severity
            ),
            "keywords_matched": quick_result["keywords_matched"],
        }

        if return_probabilities:
            result["all_probabilities"] = {
                "category": {category: quick_result["confidence"]},
                "severity": {severity: 0.85},
            }

        return result

    def save(self, filepath: str):
        """Save trained models."""
        joblib.dump(
            {
                "category_model": self.category_model,
                "severity_model": self.severity_model,
            },
            filepath,
        )

    def load(self, filepath: str):
        """Load trained models."""
        data = joblib.load(filepath)
        self.category_model = data["category_model"]
        self.severity_model = data["severity_model"]


def create_training_data() -> Tuple[List[Dict], List[Dict]]:
    """Create sample training data."""
    incidents = [
        # Malware
        {
            "title": "Trojan detected on workstation",
            "category": "malware",
            "severity": "HIGH",
        },
        {
            "title": "Ransomware infection on server",
            "description": "Files encrypted, ransom note found",
            "category": "ransomware",
            "severity": "CRITICAL",
        },
        {
            "title": "Virus found in email attachment",
            "category": "malware",
            "severity": "MEDIUM",
        },
        {
            "title": "Backdoor detected on web server",
            "category": "malware",
            "severity": "HIGH",
        },
        # Phishing
        {
            "title": "Phishing email reported",
            "description": "Spoofed email requesting credentials",
            "category": "phishing",
            "severity": "MEDIUM",
        },
        {
            "title": "Credential harvesting site detected",
            "category": "phishing",
            "severity": "HIGH",
        },
        {
            "title": "Spear phishing attack targeting finance",
            "category": "phishing",
            "severity": "HIGH",
        },
        # Brute Force
        {
            "title": "Brute force attack detected",
            "description": "Multiple failed login attempts",
            "category": "brute_force",
            "severity": "MEDIUM",
        },
        {
            "title": "Password spray attack",
            "category": "brute_force",
            "severity": "HIGH",
        },
        {
            "title": "SSH brute force from external IP",
            "category": "brute_force",
            "severity": "MEDIUM",
        },
        # Data Breach
        {
            "title": "Data breach detected",
            "description": "Sensitive data exfiltrated to external server",
            "category": "data_breach",
            "severity": "CRITICAL",
        },
        {
            "title": "Unauthorized database access",
            "category": "data_breach",
            "severity": "HIGH",
        },
        {
            "title": "Customer data leaked on dark web",
            "category": "data_breach",
            "severity": "CRITICAL",
        },
        # DDoS
        {
            "title": "DDoS attack in progress",
            "description": "Volumetric attack targeting web services",
            "category": "ddos",
            "severity": "HIGH",
        },
        {"title": "Network flood detected", "category": "ddos", "severity": "MEDIUM"},
        # Insider Threat
        {
            "title": "Suspicious employee activity",
            "description": "Unauthorized data access by employee",
            "category": "insider_threat",
            "severity": "HIGH",
        },
        {
            "title": "Contractor data theft",
            "category": "insider_threat",
            "severity": "CRITICAL",
        },
        # Web Attack
        {
            "title": "SQL injection attempt",
            "description": "Web application vulnerability exploited",
            "category": "web_attack",
            "severity": "HIGH",
        },
        {
            "title": "XSS vulnerability detected",
            "category": "web_attack",
            "severity": "MEDIUM",
        },
        {
            "title": "Webshell uploaded",
            "category": "web_attack",
            "severity": "CRITICAL",
        },
        # Network Intrusion
        {
            "title": "Network intrusion detected",
            "description": "Unauthorized access to internal network",
            "category": "network_intrusion",
            "severity": "HIGH",
        },
        {
            "title": "C2 communication detected",
            "category": "network_intrusion",
            "severity": "CRITICAL",
        },
        {
            "title": "Lateral movement observed",
            "category": "network_intrusion",
            "severity": "HIGH",
        },
        # Privilege Escalation
        {
            "title": "Privilege escalation attempt",
            "description": "User escalated to admin privileges",
            "category": "privilege_escalation",
            "severity": "HIGH",
        },
        {
            "title": "Root access obtained without authorization",
            "category": "privilege_escalation",
            "severity": "CRITICAL",
        },
        # Data Exfiltration
        {
            "title": "Data exfiltration detected",
            "description": "Large data transfer to external IP",
            "category": "data_exfiltration",
            "severity": "CRITICAL",
        },
        {
            "title": "Sensitive files uploaded to cloud",
            "category": "data_exfiltration",
            "severity": "HIGH",
        },
        # APT
        {
            "title": "APT activity detected",
            "description": "Nation state sponsored attack",
            "category": "apt",
            "severity": "CRITICAL",
        },
        {
            "title": "Targeted attack with persistence",
            "category": "apt",
            "severity": "CRITICAL",
        },
    ]

    return incidents


def main():
    """Demo the incident classifier."""
    print("=" * 60)
    print("Incident Classifier Demo")
    print("=" * 60)

    # Create sample data
    print("\n[1] Creating training data...")
    incidents = create_training_data()
    print(f"Generated {len(incidents)} training incidents")

    # Train classifier
    print("\n[2] Training classifier...")
    classifier = IncidentClassifier()
    stats = classifier.train(incidents, verbose=False)

    print(f"Category accuracy: {stats['category_accuracy']:.2%}")
    print(f"Severity accuracy: {stats['severity_accuracy']:.2%}")

    # Test classification
    print("\n[3] Testing classification...")
    test_incidents = [
        {
            "title": "Ransomware attack detected on file server",
            "description": "Multiple files encrypted with .encrypted extension",
            "severity": "CRITICAL",
        },
        {
            "title": "Brute force SSH login attempts",
            "description": "500 failed login attempts from IP 192.168.1.100",
            "severity": "MEDIUM",
        },
        {
            "title": "Phishing email with credential harvest link",
            "description": "Email contains link to fake login page",
            "severity": "HIGH",
        },
    ]

    for incident in test_incidents:
        result = classifier.classify(incident)
        print(f"\nIncident: {incident['title']}")
        print(f"  Category: {result['category']} ({result['category_confidence']:.2%})")
        print(f"  Severity: {result['severity']} ({result['severity_confidence']:.2%})")
        print(f"  Priority: {result['priority']}")
        print(f"  Playbook: {result['recommended_playbook']}")
        print(f"  Auto-response: {result['auto_response_capable']}")

    # Save model
    print("\n[4] Saving model...")
    classifier.save("incident_classifier.pkl")
    print("Model saved to incident_classifier.pkl")

    print("\n" + "=" * 60)
    print("Demo complete!")
    print("=" * 60)


if __name__ == "__main__":
    main()
