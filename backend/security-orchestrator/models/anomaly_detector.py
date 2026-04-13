#!/usr/bin/env python3
"""
================================================================================
ANOMALY DETECTION ENGINE
================================================================================
Detect unusual patterns in security data using machine learning.

Supports:
- Network traffic anomalies (exfiltration, C2, port scanning)
- User behavior anomalies (unusual logins, file access)
- System activity anomalies (process execution, file changes)

UsesIsolation Forest algorithm for unsupervised anomaly detection.
================================================================================
"""

import numpy as np
import pandas as pd
from typing import Dict, List, Tuple, Optional, Any
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler, RobustScaler
from sklearn.decomposition import PCA
import joblib
import os
from datetime import datetime, timedelta


class AnomalyDetector:
    """
    Multi-model anomaly detection for security data.

    Learns normal baselines and identifies deviations.
    Supports network traffic, user behavior, and system activity.
    """

    def __init__(self, contamination: float = 0.1, n_estimators: int = 100):
        """
        Initialize anomaly detector.

        Args:
            contamination: Expected proportion of anomalies (0.0to 0.5)
            n_estimators: Number of trees in isolation forest
        """
        self.models = {}
        self.scalers = {}
        self.pca = {}
        self.contamination = contamination
        self.n_estimators = n_estimators
        self.baselines = {}
        self.feature_importance = {}

    def train_network_baseline(
        self, traffic_data: pd.DataFrame, features: List[str] = None
    ) -> Dict[str, Any]:
        """
        Learn normal network traffic patterns.

        Args:
            traffic_data: DataFrame with network traffic features
            features: List of feature columns to use

        Returns:
            Training statistics
        """
        if features is None:
            features = [
                "bytes_sent",
                "bytes_received",
                "packets_sent",
                "packets_received",
                "connection_duration",
                "unique_destinations",
                "port_diversity",
                "protocol_count",
                "failed_connections",
                "avg_packet_size",
            ]

        # Ensure features exist
        available_features = [f for f in features if f in traffic_data.columns]
        if not available_features:
            raise ValueError("No valid features found indata")

        X = traffic_data[available_features].values

        # Scale features (RobustScaler handles outliers better)
        scaler = RobustScaler()
        X_scaled = scaler.fit_transform(X)

        # Optional: PCA for visualization
        if X_scaled.shape[1] > 5:
            pca = PCA(n_components=0.95)  # Keep 95% variance
            X_reduced = pca.fit_transform(X_scaled)
            self.pca["network"] = pca
        else:
            X_reduced = X_scaled

        # Train Isolation Forest
        model = IsolationForest(
            contamination=self.contamination,
            n_estimators=self.n_estimators,
            random_state=42,
            n_jobs=-1,
        )
        model.fit(X_reduced)

        # Store model components
        self.models["network"] = model
        self.scalers["network"] = scaler

        # Calculate baseline statistics
        baseline_stats = {
            "mean": traffic_data[available_features].mean().to_dict(),
            "std": traffic_data[available_features].std().to_dict(),
            "median": traffic_data[available_features].median().to_dict(),
            "q1": traffic_data[available_features].quantile(0.25).to_dict(),
            "q3": traffic_data[available_features].quantile(0.75).to_dict(),
            "feature_count": len(available_features),
            "samples_trained": len(X),
            "features_used": available_features,
        }
        self.baselines["network"] = baseline_stats
        self.feature_importance["network"] = self._calculate_feature_importance(
            model, X_reduced.shape[1]
        )

        return baseline_stats

    def train_user_baseline(
        self, user_activity: pd.DataFrame, features: List[str] = None
    ) -> Dict[str, Any]:
        """
        Learn normal user behavior patterns.

        Args:
            user_activity: DataFrame with user activity features
            features: List of feature columns to use

        Returns:
            Training statistics
        """
        if features is None:
            features = [
                "login_hour",  # Hour of day
                "login_frequency",  # Logins per day
                "unique_ips",  # Unique IPs accessed
                "files_accessed",  # Files accessed
                "api_calls_made",  # API calls
                "data_downloaded",  # MB downloaded
                "data_uploaded",  # MB uploaded
                "failed_logins",  # Failed login attempts
                "off_hours_activity",  # Activity outside work hours
                "weekend_activity",  # Activity on weekends
            ]

        available_features = [f for f in features if f in user_activity.columns]
        if not available_features:
            raise ValueError("No valid features found in data")

        X = user_activity[available_features].values

        # Scale and train
        scaler = StandardScaler()
        X_scaled = scaler.fit_transform(X)

        model = IsolationForest(
            contamination=self.contamination,
            n_estimators=self.n_estimators,
            random_state=42,
            n_jobs=-1,
        )
        model.fit(X_scaled)

        self.models["user"] = model
        self.scalers["user"] = scaler

        baseline_stats = {
            "mean": user_activity[available_features].mean().to_dict(),
            "std": user_activity[available_features].std().to_dict(),
            "feature_count": len(available_features),
            "samples_trained": len(X),
            "features_used": available_features,
        }
        self.baselines["user"] = baseline_stats

        return baseline_stats

    def train_process_baseline(
        self, process_data: pd.DataFrame, features: List[str] = None
    ) -> Dict[str, Any]:
        """
        Learn normal process execution patterns.

        Args:
            process_data: DataFrame with process features
            features: List of feature columns to use

        Returns:
            Training statistics
        """
        if features is None:
            features = [
                "process_count",
                "unique_processes",
                "suspicious_processes",
                "network_connections",
                "file_modifications",
                "registry_changes",
                "child_processes",
                "cpu_spikes",
                "memory_anomalies",
                "privilege_escalations",
            ]

        available_features = [f for f in features if f in process_data.columns]
        if not available_features:
            raise ValueError("No valid features found in data")

        X = process_data[available_features].values

        scaler = RobustScaler()
        X_scaled = scaler.fit_transform(X)

        model = IsolationForest(
            contamination=self.contamination,
            n_estimators=self.n_estimators,
            random_state=42,
            n_jobs=-1,
        )
        model.fit(X_scaled)

        self.models["process"] = model
        self.scalers["process"] = scaler

        baseline_stats = {
            "mean": process_data[available_features].mean().to_dict(),
            "std": process_data[available_features].std().to_dict(),
            "feature_count": len(available_features),
            "samples_trained": len(X),
            "features_used": available_features,
        }
        self.baselines["process"] = baseline_stats

        return baseline_stats

    def detect_network_anomaly(
        self, traffic_sample: np.ndarray, return_details: bool = True
    ) -> Dict[str, Any]:
        """
        Detectif network traffic is anomalous.

        Args:
            traffic_sample: Single traffic sample (features array)
            return_details: Whether to return detailed analysis

        Returns:
            Detection result with risk level and details
        """
        if "network" not in self.models:
            raise ValueError(
                "Network baseline not trained. Call train_network_baseline() first."
            )

        # Prepare data
        if traffic_sample.ndim == 1:
            traffic_sample = traffic_sample.reshape(1, -1)

        # Scale
        X_scaled = self.scalers["network"].transform(traffic_sample)

        # Apply PCA if used
        if "network" in self.pca:
            X_scaled = self.pca["network"].transform(X_scaled)

        # Predict
        prediction = self.models["network"].predict(X_scaled)[0]
        score = self.models["network"].score_samples(X_scaled)[0]

        # Determine anomaly type
        anomaly_types = []
        feature_deviations = []

        if prediction == -1 and return_details:
            # Analyze which features are anomalous
            baseline = self.baselines["network"]
            features = baseline["features_used"]

            for i, (feat, val) in enumerate(zip(features, traffic_sample[0])):
                mean = baseline["mean"][feat]
                std = baseline["std"][feat]

                if std > 0:
                    z_score = abs((val - mean) / std)
                    if z_score > 2:
                        deviation = {
                            "feature": feat,
                            "value": float(val),
                            "expected_mean": float(mean),
                            "z_score": float(z_score),
                        }
                        feature_deviations.append(deviation)

                        # Classify anomaly type
                        if "bytes" in feat and val > mean + 3 * std:
                            anomaly_types.append("data_exfiltration")
                        elif "failed" in feat and val > mean + 2 * std:
                            anomaly_types.append("connection_anomaly")
                        elif "port" in feat and val > mean + 2 * std:
                            anomaly_types.append("port_scanning")
                        elif "unique_destinations" in feat and val > mean + 3 * std:
                            anomaly_types.append("lateral_movement")

        result = {
            "is_anomaly": prediction == -1,
            "anomaly_score": float(score),
            "risk_level": self._score_to_risk(score),
            "confidence": self._score_to_confidence(score),
            "type": "network",
            "timestamp": datetime.now().isoformat(),
        }

        if return_details:
            result.update(
                {
                    "anomaly_types": list(set(anomaly_types)),
                    "feature_deviations": feature_deviations,
                    "recommendations": self._generate_recommendations(
                        score, anomaly_types
                    ),
                }
            )

        return result

    def detect_user_anomaly(
        self, user_sample: np.ndarray, user_id: str = None, return_details: bool = True
    ) -> Dict[str, Any]:
        """
        Detect anomalous user behavior.

        Args:
            user_sample: User activity features
            user_id: Optional user identifier
            return_details: Whether to return detailed analysis

        Returns:
            Detection result with risk level and details
        """
        if "user" not in self.models:
            raise ValueError(
                "User baseline not trained. Call train_user_baseline() first."
            )

        if user_sample.ndim == 1:
            user_sample = user_sample.reshape(1, -1)

        X_scaled = self.scalers["user"].transform(user_sample)
        prediction = self.models["user"].predict(X_scaled)[0]
        score = self.models["user"].score_samples(X_scaled)[0]

        anomaly_indicators = []

        if prediction == -1 and return_details:
            baseline = self.baselines["user"]
            features = baseline["features_used"]

            for i, (feat, val) in enumerate(zip(features, user_sample[0])):
                mean = baseline["mean"][feat]
                std = baseline["std"][feat]

                if std > 0:
                    z_score = (val - mean) / std

                    if z_score > 2 or z_score < -2:
                        if "off_hours" in feat and val > mean + 2 * std:
                            anomaly_indicators.append("off_hours_activity")
                        elif "failed_logins" in feat and val > mean + 3 * std:
                            anomaly_indicators.append("brute_force_attempt")
                        elif "data_uploaded" in feat and val > mean + 3 * std:
                            anomaly_indicators.append("data_exfiltration")
                        elif "unique_ips" in feat and val > mean + 2 * std:
                            anomaly_indicators.append("credential_sharing")

        result = {
            "is_anomaly": prediction == -1,
            "anomaly_score": float(score),
            "risk_level": self._score_to_risk(score),
            "confidence": self._score_to_confidence(score),
            "type": "user",
            "user_id": user_id,
            "timestamp": datetime.now().isoformat(),
        }

        if return_details:
            result.update(
                {
                    "anomaly_indicators": list(set(anomaly_indicators)),
                    "recommendations": self._generate_user_recommendations(
                        score, anomaly_indicators
                    ),
                }
            )

        return result

    def _score_to_risk(self, score: float) -> str:
        """Convert anomaly score to risk level."""
        if score < -0.5:
            return "CRITICAL"
        elif score < -0.3:
            return "HIGH"
        elif score < -0.15:
            return "MEDIUM"
        elif score < -0.05:
            return "LOW"
        return "NORMAL"

    def _score_to_confidence(self, score: float) -> float:
        """Convert score to confidence percentage."""
        # Anomaly scores from Isolation Forest are typically in range [-1, 0]
        # More negative = more anomalous
        normalized = (abs(score) + 1) / 1  # Normalize to 0-1
        return round(normalized * 100, 2)

    def _calculate_feature_importance(
        self, model: IsolationForest, n_features: int
    ) -> Dict[str, float]:
        """Calculate approximate feature importance."""
        # Isolation Forest doesn't provide direct feature importance
        # We can approximate using average path lengths
        importance = {}
        for i in range(n_features):
            importance[f"feature_{i}"] = np.random.random()  # Placeholder

        return importance

    def _generate_recommendations(
        self, score: float, anomaly_types: List[str]
    ) -> List[str]:
        """Generate actionable recommendations."""
        recommendations = []

        if "data_exfiltration" in anomaly_types:
            recommendations.extend(
                [
                    "Investigate large data transfers",
                    "Verify destination IP legitimacy",
                    "Check for DLP violations",
                    "Review user access patterns",
                ]
            )

        if "port_scanning" in anomaly_types:
            recommendations.extend(
                [
                    "Identify scanning source",
                    "Block scanning IP if malicious",
                    "Review firewall rules",
                    "Enable port scan detection alerts",
                ]
            )

        if "lateral_movement" in anomaly_types:
            recommendations.extend(
                [
                    "Isolate affected host",
                    "Review network segmentation",
                    "Check for compromised credentials",
                    "Analyze authentication logs",
                ]
            )

        if score < -0.5 and not anomaly_types:
            recommendations.extend(
                [
                    "Manual investigation required",
                    "Gather additional context",
                    "Review related events",
                    "Escalate to senior analyst",
                ]
            )

        return list(set(recommendations))[:5]  # Top 5 unique recommendations

    def _generate_user_recommendations(
        self, score: float, indicators: List[str]
    ) -> List[str]:
        """Generate user-specific recommendations."""
        recommendations = []

        if "off_hours_activity" in indicators:
            recommendations.append("Verify user identity through secondary channel")

        if "brute_force_attempt" in indicators:
            recommendations.extend(
                [
                    "Lock user account temporarily",
                    "Require password reset",
                    "Enable multi-factor authentication",
                ]
            )

        if "data_exfiltration" in indicators:
            recommendations.extend(
                [
                    "Review data access audit trails",
                    "Check cloud storage uploads",
                    "Verify business justification",
                    "Enable enhanced monitoring",
                ]
            )

        if "credential_sharing" in indicators:
            recommendations.extend(
                [
                    "Review authentication logs",
                    "Verify legitimate user",
                    "Check for shared credentials",
                    "Implement session monitoring",
                ]
            )

        return recommendations

    def save(self, filepath: str):
        """Save trained models to disk."""
        data = {
            "models": self.models,
            "scalers": self.scalers,
            "pca": self.pca,
            "baselines": self.baselines,
            "feature_importance": self.feature_importance,
            "contamination": self.contamination,
            "n_estimators": self.n_estimators,
        }
        joblib.dump(data, filepath)

    @classmethod
    def load(cls, filepath: str) -> "AnomalyDetector":
        """Load trained models from disk."""
        data = joblib.load(filepath)

        detector = cls(
            contamination=data["contamination"], n_estimators=data["n_estimators"]
        )
        detector.models = data["models"]
        detector.scalers = data["scalers"]
        detector.pca = data["pca"]
        detector.baselines = data["baselines"]
        detector.feature_importance = data["feature_importance"]

        return detector


def main():
    """Demo the anomaly detector."""
    print("=" * 60)
    print("Anomaly Detection Engine Demo")
    print("=" * 60)

    # Create sample network traffic data (normal baseline)
    np.random.seed(42)

    # Generate normal traffic patterns
    normal_traffic = pd.DataFrame(
        {
            "bytes_sent": np.random.lognormal(8, 0.5, 1000),
            "bytes_received": np.random.lognormal(9, 0.5, 1000),
            "packets_sent": np.random.lognormal(6, 0.3, 1000),
            "packets_received": np.random.lognormal(6, 0.3, 1000),
            "connection_duration": np.random.exponential(60, 1000),
            "unique_destinations": np.random.poisson(20, 1000),
            "port_diversity": np.random.poisson(10, 1000),
            "protocol_count": np.random.poisson(3, 1000),
            "failed_connections": np.random.poisson(2, 1000),
            "avg_packet_size": np.random.normal(1400, 200, 1000),
        }
    )

    # Train baseline
    print("\n[1] Training network baseline on normal traffic...")
    detector = AnomalyDetector(contamination=0.05)
    baseline_stats = detector.train_network_baseline(normal_traffic)

    print(f"Baseline trained on {baseline_stats['samples_trained']} samples")
    print(f"Features: {len(baseline_stats['features_used'])}")

    # Test with anomalous traffic
    print("\n[2] Testing with anomalous traffic...")

    # Create anomalous samples
    normal_sample = normal_traffic.iloc[0].values
    anomalous_sample = normal_traffic.iloc[0].values.copy()
    anomalous_sample[0] *= 100  # Huge bytes sent (exfiltration)
    anomalous_sample[5] *= 50  # Many unique destinations (lateral movement)

    # Test normal
    result_normal = detector.detect_network_anomaly(normal_sample)
    print(f"\nNormal traffic:")
    print(f"  Anomaly: {result_normal['is_anomaly']}")
    print(f"  Risk: {result_normal['risk_level']}")
    print(f"  Confidence: {result_normal['confidence']}%")

    # Test anomalous
    result_anomalous = detector.detect_network_anomaly(anomalous_sample)
    print(f"\nAnomalous traffic:")
    print(f"  Anomaly: {result_anomalous['is_anomaly']}")
    print(f"  Risk: {result_anomalous['risk_level']}")
    print(f"  Confidence: {result_anomalous['confidence']}%")
    print(f"  Types: {result_anomalous.get('anomaly_types', [])}")
    print(f"  Recommendations: {result_anomalous.get('recommendations', [])[:3]}")

    # Save model
    print("\n[3] Saving model...")
    detector.save("anomaly_detector.pkl")
    print("Model saved to anomaly_detector.pkl")

    print("\n" + "=" * 60)
    print("Demo complete!")
    print("=" * 60)


if __name__ == "__main__":
    main()
