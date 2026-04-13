#!/usr/bin/env python3
"""
================================================================================
SECURITY AI MODEL (CUSTOM)
================================================================================
Phase 2a: Build a custom security-focused AI model from scratch.

This module implements a simple neural network for security analysis
without relying on external AI services like Ollama.

Architecture:
- Simple Feedforward Neural Network using numpy
- Pre-trained on security vulnerability patterns
- Can analyze and classify security findings

This is a learning exercise to understand how AI models work under the hood.

================================================================================
"""

import numpy as np
import json
import os
from typing import List, Dict, Tuple, Optional


class SimpleNeuralNetwork:
    """
    Simple feedforward neural network from scratch.

    Architecture:
    - Input layer: Vulnerability features
    - Hidden layers: Feature processing
    - Output layer: Risk classification

    This is a simplified implementation for educational purposes.
    """

    def __init__(self, layer_sizes: List[int]):
        """
        Initialize the neural network.

        Args:
            layer_sizes: List of neuron counts for each layer
        """
        self.layer_sizes = layer_sizes
        self.weights = []
        self.biases = []

        # Initialize weights with Xavier initialization
        for i in range(len(layer_sizes) - 1):
            # Xavier initialization for better gradient flow
            w = np.random.randn(layer_sizes[i], layer_sizes[i + 1]) * np.sqrt(
                2.0 / layer_sizes[i]
            )
            b = np.zeros((1, layer_sizes[i + 1]))

            self.weights.append(w)
            self.biases.append(b)

    def sigmoid(self, x):
        """Sigmoid activation function."""
        return 1 / (1 + np.exp(-np.clip(x, -500, 500)))

    def sigmoid_derivative(self, x):
        """Derivative of sigmoid."""
        return x * (1 - x)

    def relu(self, x):
        """ReLU activation function."""
        return np.maximum(0, x)

    def relu_derivative(self, x):
        """Derivative of ReLU."""
        return (x > 0).astype(float)

    def forward(self, X: np.ndarray) -> np.ndarray:
        """
        Forward propagation through the network.

        Args:
            X: Input features

        Returns:
            Predicted output
        """
        self.activations = [X]

        for i in range(len(self.weights)):
            # Linear transformation
            z = np.dot(self.activations[-1], self.weights[i]) + self.biases[i]

            # Activation (use ReLU for hidden, Sigmoid for output)
            if i < len(self.weights) - 1:
                a = self.relu(z)
            else:
                a = self.sigmoid(z)

            self.activations.append(a)

        return self.activations[-1]

    def backward(self, X: np.ndarray, y: np.ndarray, learning_rate: float = 0.01):
        """
        Backpropagation to train the network.

        Args:
            X: Input features
            y: True labels
            learning_rate: Learning rate for gradient descent
        """
        m = X.shape[0]  # Number of samples

        # Full forward pass
        output = self.forward(X)

        # Calculate output error
        error = y - output

        # Backpropagate through layers
        for i in range(len(self.weights) - 1, -1, -1):
            # Calculate gradients
            if i == len(self.weights) - 1:
                delta = error * self.sigmoid_derivative(self.activations[i + 1])
            else:
                delta = np.dot(delta, self.weights[i + 1].T) * self.relu_derivative(
                    self.activations[i + 1]
                )

            # Update weights and biases
            self.weights[i] += learning_rate * np.dot(self.activations[i].T, delta) / m
            self.biases[i] += learning_rate * np.sum(delta, axis=0, keepdims=True) / m

    def train(
        self,
        X: np.ndarray,
        y: np.ndarray,
        epochs: int = 1000,
        learning_rate: float = 0.01,
    ):
        """
        Train the neural network.

        Args:
            X: Training features
            y: Training labels
            epochs: Number of training epochs
            learning_rate: Learning rate
        """
        losses = []

        for epoch in range(epochs):
            # Forward pass
            output = self.forward(X)

            # Calculate loss (MSE)
            loss = np.mean((y - output) ** 2)
            losses.append(loss)

            # Backpropagation
            self.backward(X, y, learning_rate)

            if epoch % 100 == 0:
                print(f"Epoch {epoch}: Loss = {loss:.4f}")

        print(f"Training complete! Final loss: {losses[-1]:.4f}")
        return losses

    def predict(self, X: np.ndarray) -> np.ndarray:
        """
        Make predictions.

        Args:
            X: Input features

        Returns:
            Predicted probabilities
        """
        return self.forward(X)


class SecurityRiskClassifier:
    """
    Security-focused risk classifier using the custom neural network.

    This classifier analyzes vulnerability findings and predicts:
    - Critical risk (0.75-1.0)
    - High risk (0.5-0.75)
    - Medium risk (0.25-0.5)
    - Low risk (0.0-0.25)
    """

    # Feature extraction patterns
    VULN_FEATURES = {
        "remote_code": ["rce", "remote code", "exec", "command injection"],
        "sql_injection": ["sql", "injection", "union select", "' or '1'='1"],
        "xss": ["xss", "script", "javascript:", "<script>"],
        "auth_bypass": ["bypass", "auth", "credential", "password"],
        "info_disclosure": ["disclosure", "exposure", "sensitive", "leak"],
        "crypto_weak": ["weak crypto", "md5", "sha1", "ssl", "tls 1.0"],
        "default_creds": ["default", "admin:admin", "root:root"],
        "missing_patch": ["unpatched", "cve-", "vulnerability"],
    }

    def __init__(self, model_path: Optional[str] = None):
        """
        Initialize the security classifier.

        Args:
            model_path: Path to saved model
        """
        # Initialize network: 9 input features -> 16 hidden -> 8 hidden -> 1 output
        self.nn = SimpleNeuralNetwork([9, 16, 8, 1])

        self.model_path = model_path or "security_model.pkl"
        self.is_trained = False

    def _extract_features(self, vuln_text: str) -> np.ndarray:
        """
        Extract features from vulnerability description.

        Args:
            vuln_text: Vulnerability description

        Returns:
            Feature vector (normalized 0-1)
        """
        text_lower = vuln_text.lower()

        features = []

        # Check each vulnerability type
        for vuln_type, keywords in self.VULN_FEATURES.items():
            # Count keyword matches
            matches = sum(1 for kw in keywords if kw in text_lower)
            # Normalize to 0-1
            features.append(min(matches / 3.0, 1.0))

        # Add text length as feature (longer = more detailed = usually more serious)
        features.append(min(len(vuln_text) / 500.0, 1.0))

        return np.array(features).reshape(1, -1)

    def train(self, training_data: List[Dict]):
        """
        Train the classifier on labeled data.

        Args:
            training_data: List of {"text": str, "risk_level": float}
        """
        print("[*] Training Security Risk Classifier...")

        X = []
        y = []

        for item in training_data:
            features = self._extract_features(item["text"])
            X.append(features[0])
            y.append([item["risk_level"]])

        X = np.array(X)
        y = np.array(y)

        # Train
        self.nn.train(X, y, epochs=500, learning_rate=0.1)
        self.is_trained = True

        self._save_model()

    def predict(self, vuln_text: str) -> Dict:
        """
        Predict risk level for a vulnerability.

        Args:
            vuln_text: Vulnerability description

        Returns:
            Prediction result
        """
        if not self.is_trained:
            # Return default if not trained
            return {
                "risk_score": 0.5,
                "risk_level": "medium",
                "confidence": 0.0,
                "message": "Model not trained - using default",
            }

        features = self._extract_features(vuln_text)
        risk_score = self.nn.predict(features)[0][0]

        # Determine risk level
        if risk_score >= 0.75:
            level = "critical"
        elif risk_score >= 0.5:
            level = "high"
        elif risk_score >= 0.25:
            level = "medium"
        else:
            level = "low"

        return {
            "risk_score": float(risk_score),
            "risk_level": level,
            "confidence": abs(risk_score - 0.5) * 2,
            "message": f"Analysis: {self._analyze_findings(vuln_text)}",
        }

    def _analyze_findings(self, text: str) -> str:
        """Generate analysis message based on findings."""
        text_lower = text.lower()
        findings = []

        if "remote" in text_lower or "exec" in text_lower:
            findings.append("remote execution risk")
        if "sql" in text_lower:
            findings.append("database exposure risk")
        if "auth" in text_lower or "credential" in text_lower:
            findings.append("authentication concerns")
        if "crypto" in text_lower or "md5" in text_lower:
            findings.append("cryptographic weaknesses")

        if findings:
            return "Detected: " + ", ".join(findings)
        return "General security review needed"

    def _save_model(self):
        """Save model weights (simple JSON export)."""
        model_data = {
            "weights": [w.tolist() for w in self.nn.weights],
            "biases": [b.tolist() for b in self.nn.biases],
            "layer_sizes": self.nn.layer_sizes,
        }

        with open(self.model_path, "w") as f:
            json.dump(model_data, f)

        print(f"[*] Model saved to {self.model_path}")

    def load_model(self):
        """Load saved model."""
        if os.path.exists(self.model_path):
            with open(self.model_path, "r") as f:
                model_data = json.load(f)

            self.nn.layer_sizes = model_data["layer_sizes"]
            self.nn.weights = [np.array(w) for w in model_data["weights"]]
            self.nn.biases = [np.array(b) for b in model_data["biases"]]
            self.is_trained = True
            print(f"[*] Model loaded from {self.model_path}")
            return True

        return False


def generate_training_data() -> List[Dict]:
    """Generate synthetic training data for the classifier."""
    training_data = [
        # Critical
        {
            "text": "Remote code execution vulnerability allows attackers to execute arbitrary commands on the server",
            "risk_level": 0.95,
        },
        {
            "text": "SQL injection in login form allows attackers to bypass authentication and access database",
            "risk_level": 0.9,
        },
        {
            "text": "Command injection through user input field allows OS command execution",
            "risk_level": 0.92,
        },
        # High
        {
            "text": "Cross-site scripting (XSS) vulnerability in search field allows cookie theft",
            "risk_level": 0.75,
        },
        {
            "text": "Authentication bypass through improper session handling",
            "risk_level": 0.7,
        },
        {
            "text": "Path traversal vulnerability allows reading system files",
            "risk_level": 0.72,
        },
        # Medium
        {
            "text": "Information disclosure through verbose error messages",
            "risk_level": 0.45,
        },
        {"text": "Missing secure flags on cookies", "risk_level": 0.4},
        {"text": "Clickjacking vulnerability in iframe embedding", "risk_level": 0.35},
        # Low
        {"text": "Server version disclosure in HTTP headers", "risk_level": 0.2},
        {"text": "TRACE method enabled on server", "risk_level": 0.15},
        {"text": "Verbose debug information in response", "risk_level": 0.25},
    ]

    # Augment with variations
    augmented = []
    for item in training_data:
        # Add some variations
        augmented.append(item)
        augmented.append(
            {
                "text": item["text"]
                .replace("vulnerability", "issue")
                .replace("allows", "could allow"),
                "risk_level": item["risk_level"] * 0.9,
            }
        )

    return augmented


def demo():
    """Demo the security classifier."""
    print("=" * 60)
    print("Security AI Model (Custom - Phase 2a) Demo")
    print("=" * 60)

    # Initialize classifier
    classifier = SecurityRiskClassifier()

    # Try to load existing model
    if not classifier.load_model():
        print("\n[*] Generating training data...")
        training_data = generate_training_data()

        print("[*] Training model...")
        classifier.train(training_data)

    # Test predictions
    print("\n[*] Testing predictions...\n")

    test_cases = [
        "SQL injection vulnerability in the login form allows attackers to bypass authentication",
        "Server returns version number in HTTP Server header",
        "Remote code execution through unsanitized user input",
        "Missing HttpOnly flag on session cookie",
    ]

    for test in test_cases:
        result = classifier.predict(test)
        print(f"Input: {test[:60]}...")
        print(f"  Risk: {result['risk_level'].upper()} ({result['risk_score']:.2f})")
        print(f"  Analysis: {result['message']}\n")


if __name__ == "__main__":
    demo()
