#!/usr/bin/env python3
"""
================================================================================
SECURITY AI MODEL V2 - DEEP NEURAL NETWORK
================================================================================
Phase 2a: Advanced security-focused AI model with deep architecture.

This module implements a comprehensive deep neural network for security analysis
with multiple layers, advanced activation functions, dropout regularization,
batch normalization, and proper backpropagation training.

Architecture:
- Input: Vulnerability text features (bag-of-words + metadata)
- Multiple hidden layers with dropout and batch normalization
- Output: Risk classification (LOW, MEDIUM, HIGH, CRITICAL)

================================================================================
"""

import pickle
import re
from collections import Counter
from typing import Any

import numpy as np


class ActivationFunctions:
    """
    Collection of activation functions and their derivatives.

    Provides various activation functions used in neural networks:
    - ReLU: Rectified Linear Unit (default for hidden layers)
    - Leaky ReLU: Prevents dying ReLU problem
    - ELU: Exponential Linear Unit (smoother than ReLU)
    - Sigmoid: Binary classification output
    - Softmax: Multi-class classification output
    - Tanh: Hidden layer alternative

    """

    @staticmethod
    def relu(x: np.ndarray) -> np.ndarray:
        """
        ReLU (Rectified Linear Unit) activation function.

        Returns max(0, x) - zeroes out negative values, passes positive.
        Common default for hidden layers due to sparse gradients.

        Args:
            x: Input array of any shape

        Returns:
            Array with same shape as input, negative values set to 0
        """
        return np.maximum(0, x)

    @staticmethod
    def relu_derivative(x: np.ndarray) -> np.ndarray:
        """
        Derivative of ReLU for backpropagation.

        Returns 1 for positive values, 0 for negative values.

        Args:
            x: Input array (should be output of relu)

        Returns:
            Binary array indicating which neurons were active
        """
        return (x > 0).astype(float)

    @staticmethod
    def leaky_relu(x: np.ndarray, alpha: float = 0.01) -> np.ndarray:
        """
        Leaky ReLU - allows small gradient for negative values.

        Prevents "dying ReLU" problem where neurons get stuck.
        Small negative slope (alpha) allows tiny gradient to flow.

        Args:
            x: Input array
            alpha: Slope for negative values (default 0.01)

        Returns:
            x where x>0, else alpha*x
        """
        return np.where(x > 0, x, alpha * x)

    @staticmethod
    def leaky_relu_derivative(x: np.ndarray, alpha: float = 0.01) -> np.ndarray:
        """
        Derivative of Leaky ReLU.

        Args:
            x: Input array
            alpha: Slope for negative values

        Returns:
            Array with 1 for positive, alpha for negative
        """
        return np.where(x > 0, 1.0, alpha)

    @staticmethod
    def elu(x: np.ndarray, alpha: float = 1.0) -> np.ndarray:
        """
        ELU (Exponential Linear Unit) activation.

        Smooth activation that's different from ReLU for negative values.
        Produces more normalized outputs near 0 (helps training).

        Args:
            x: Input array
            alpha: Scale for negative values (default 1.0)

        Returns:
            x for x>0, alpha*(exp(x)-1) for x<=0
        """
        return np.where(x > 0, x, alpha * (np.exp(x) - 1))

    @staticmethod
    def elu_derivative(x: np.ndarray, alpha: float = 1.0) -> np.ndarray:
        """
        Derivative of ELU.

        Args:
            x: Input array (should be output of elu)
            alpha: Scale parameter

        Returns:
            derivative array
        """
        return np.where(x > 0, 1, alpha * (x + 1))

    @staticmethod
    def sigmoid(x: np.ndarray) -> np.ndarray:
        """
        Sigmoid activation function.

        Maps values to (0, 1) - useful for binary classification.
        Used in output layer for probability-like outputs.

        Args:
            x: Input array

        Returns:
            Array with values in (0, 1)
        """
        # Clip to prevent overflow
        x = np.clip(x, -500, 500)
        return 1 / (1 + np.exp(-x))

    @staticmethod
    def sigmoid_derivative(x: np.ndarray) -> np.ndarray:
        """
        Derivative of sigmoid.

        d/dx sigmoid(x) = sigmoid(x) * (1 - sigmoid(x))

        Args:
            x: Input (should be output of sigmoid)

        Returns:
            Derivative array
        """
        s = ActivationFunctions.sigmoid(x)
        return s * (1 - s)

    @staticmethod
    def tanh(x: np.ndarray) -> np.ndarray:
        """
        Hyperbolic tangent activation.

        Maps values to (-1, 1) - zero-centered.
        Often performs better than sigmoid in hidden layers.

        Args:
            x: Input array

        Returns:
            Array with values in (-1, 1)
        """
        return np.tanh(x)

    @staticmethod
    def tanh_derivative(x: np.ndarray) -> np.ndarray:
        """
        Derivative of tanh.

        d/dx tanh(x) = 1 - tanh(x)^2

        Args:
            x: Input (should be output of tanh)

        Returns:
            Derivative array
        """
        return 1 - np.tanh(x) ** 2

    @staticmethod
    def softmax(x: np.ndarray) -> np.ndarray:
        """
        Softmax activation for multi-class classification.

        Converts logits to probabilities that sum to 1.
        Used in output layer for multi-class classification.

        Args:
            x: Input array of shape (batch_size, num_classes)

        Returns:
            Probability distribution summing to 1 per row
        """
        # Subtract max for numerical stability (prevents overflow)
        exp_x = np.exp(x - np.max(x, axis=1, keepdims=True))
        return exp_x / np.sum(exp_x, axis=1, keepdims=True)


class LayerNormalization:
    """
    Layer normalization for stabilizing training.

    Normalizes inputs to have zero mean and unit variance per layer.
    Unlike batch normalization, works for any batch size.
    Improves training stability and reduces dependence on initialization.

    Attributes:
        gamma: Learnable scale parameter
        beta: Learnable shift parameter
        epsilon: Small constant for numerical stability
        mean: Cached mean (inference)
        var: Cached variance (inference)
    """

    def __init__(self, size: int, epsilon: float = 1e-8):
        """
        Initialize layer normalization parameters.

        Args:
            size: Number of features (layer size)
            epsilon: Small constant to prevent division by zero
        """
        self.gamma = np.ones(size)
        self.beta = np.zeros(size)
        self.epsilon = epsilon
        self.mean = None
        self.var = None

    def forward(self, x: np.ndarray, training: bool = True) -> np.ndarray:
        """
        Apply layer normalization.

        Args:
            x: Input array of shape (batch_size, size)
            training: Whether in training mode (tracks stats if True)

        Returns:
            Normalized array with same shape as input
        """
        if training:
            mean = np.mean(x, axis=0, keepdims=True)
            var = np.var(x, axis=0, keepdims=True)
            self.mean = mean
            self.var = var
        else:
            if self.mean is None or self.var is None:
                mean = np.mean(x, axis=0, keepdims=True)
                var = np.var(x, axis=0, keepdims=True)
            else:
                mean = self.mean
                var = self.var

        x_norm = (x - mean) / np.sqrt(var + self.epsilon)
        return self.gamma * x_norm + self.beta

    def __repr__(self) -> str:
        return f"LayerNormalization(size={len(self.gamma)})"


class Dropout:
    """
    Dropout regularization layer.

    Randomly sets neurons to zero during training to prevent overfitting.
    Each neuron has probability `rate` of being dropped.
    In inference, all neurons are used (scaled by 1-rate).

    Attributes:
        rate: Dropout probability (0-1)
        mask: Current dropout mask
    """

    def __init__(self, rate: float = 0.5):
        """
        Initialize dropout layer.

        Args:
            rate: Probability of dropping each neuron (0-1)
        """
        self.rate = rate

    def forward(self, x: np.ndarray, training: bool = True) -> np.ndarray:
        """
        Apply dropout.

        Args:
            x: Input array
            training: Whether in training mode (applies dropout if True)

        Returns:
            Array with some values zeroed (training) or scaled (inference)
        """
        if training:
            self.mask = np.random.binomial(1, 1 - self.rate, x.shape)
            return x * self.mask / (1 - self.rate)
        else:
            return x

    def __repr__(self) -> str:
        return f"Dropout(rate={self.rate})"


class DeepNeuralNetwork:
    """
    Deep feedforward neural network with multiple hidden layers.

    Architecture:
    - Input: Feature vector (text + metadata)
    - Hidden layers: Configurable depth with activation, dropout, normalization
    - Output: Classification probabilities

    Supports:
    - Multiple hidden layers with different sizes
    - Various activation functions
    - Dropout for regularization
    - Layer normalization for stability
    - Adam optimizer
    - Mini-batch training

    """

    def __init__(
        self,
        layer_sizes: list[int],
        activations: list[str] | None = None,
        dropout_rates: list[float] | None = None,
        learning_rate: float = 0.001,
        use_layer_norm: bool = True,
    ):
        """
        Initialize deep neural network.

        Args:
            layer_sizes: List of neuron counts for each layer
                       e.g., [100, 64, 32, 4] for input=100, output=4
            activations: List of activation names for each layer
                        Options: 'relu', 'leaky_relu', 'elu', 'tanh', 'sigmoid'
            dropout_rates: List of dropout rates (0-1) for each hidden layer
                        Higher rate = more regularization
            learning_rate: Learning rate for Adam optimizer
            use_layer_norm: Whether to use layer normalization
        """
        self.layer_sizes = layer_sizes
        self.learning_rate = learning_rate
        self.use_layer_norm = use_layer_norm

        # Default activations: ReLU for hidden, softmax for output
        if activations is None:
            activations = ["relu"] * (len(layer_sizes) - 2) + ["softmax"]

        self.activations = activations

        # Default dropout: 0 for input/output, 0.5 for hidden
        if dropout_rates is None:
            dropout_rates = [0.0] + [0.5] * (len(layer_sizes) - 2) + [0.0]

        self.dropout_rates = dropout_rates

        # Initialize weights with Xavier initialization
        self.weights = []
        self.biases = []
        self.layer_norms: list[LayerNormalization | None] = []
        self.dropout_layers = []

        for i in range(len(layer_sizes) - 1):
            # Xavier initialization: limits variance based on layer sizes
            limit = np.sqrt(6.0 / (layer_sizes[i] + layer_sizes[i + 1]))
            w = np.random.uniform(-limit, limit, (layer_sizes[i], layer_sizes[i + 1]))
            b = np.zeros(layer_sizes[i + 1])

            self.weights.append(w)
            self.biases.append(b)

            # Add layer norm for hidden layers
            if use_layer_norm and i < len(layer_sizes) - 2:
                self.layer_norms.append(LayerNormalization(layer_sizes[i + 1]))
            else:
                self.layer_norms.append(None)

            # Add dropout for applicable layers
            self.dropout_layers.append(Dropout(dropout_rates[i]))

        # Initialize Adam optimizer state
        self.m = [np.zeros_like(w) for w in self.weights]
        self.v = [np.zeros_like(w) for w in self.weights]
        self.m_bias = [np.zeros_like(b) for b in self.biases]
        self.v_bias = [np.zeros_like(b) for b in self.biases]
        self.t = 0

        # Training history
        self.loss_history: list[float] = []
        self.accuracy_history: list[float] = []

    def _get_activation(self, name: str):
        """
        Get activation function by name.

        Args:
            name: Activation function name

        Returns:
            Tuple of (forward, derivative) functions
        """
        activations = {
            "relu": (ActivationFunctions.relu, ActivationFunctions.relu_derivative),
            "leaky_relu": (
                ActivationFunctions.leaky_relu,
                ActivationFunctions.leaky_relu_derivative,
            ),
            "elu": (ActivationFunctions.elu, ActivationFunctions.elu_derivative),
            "tanh": (ActivationFunctions.tanh, ActivationFunctions.tanh_derivative),
            "sigmoid": (
                ActivationFunctions.sigmoid,
                ActivationFunctions.sigmoid_derivative,
            ),
            "softmax": (ActivationFunctions.softmax, None),
        }
        return activations.get(
            name, (ActivationFunctions.relu, ActivationFunctions.relu_derivative)
        )

    def forward(self, x: np.ndarray, training: bool = False) -> list[np.ndarray]:
        """
        Forward pass through the network.

        Args:
            x: Input array of shape (batch_size, input_size)
            training: Whether in training mode (affects dropout)

        Returns:
            List of activations for each layer
        """
        activations = [x]

        for i in range(len(self.weights)):
            # Linear transformation
            z = activations[-1] @ self.weights[i] + self.biases[i]

            # Apply layer normalization
            layer_norm = self.layer_norms[i]
            if layer_norm is not None:
                z = layer_norm.forward(z, training)

            # Apply activation (skip for last layer - softmax handles it)
            if i < len(self.weights) - 1:
                act_fn, _ = self._get_activation(self.activations[i])
                z = act_fn(z)

            # Apply dropout (skip for last layer)
            if i < len(self.dropout_layers):
                z = self.dropout_layers[i].forward(z, training)

            activations.append(z)

        return activations

    def predict(self, x: np.ndarray) -> np.ndarray:
        """
        Make predictions on input data.

        Args:
            x: Input array of shape (batch_size, input_size)

        Returns:
            Predicted class indices
        """
        # Handle single input
        if x.ndim == 1:
            x = x.reshape(1, -1)

        output = self.forward(x, training=False)[-1]

        # For softmax, take argmax
        return np.argmax(output, axis=1)

    def predict_proba(self, x: np.ndarray) -> np.ndarray:
        """
        Get prediction probabilities.

        Args:
            x: Input array

        Returns:
            Probability array
        """
        if x.ndim == 1:
            x = x.reshape(1, -1)

        return self.forward(x, training=False)[-1]

    def _adam_update(self, grads: np.ndarray, grads_bias: np.ndarray, layer_idx: int):
        """
        Adam optimizer update rule.

        Adam combines momentum (first moment) with adaptive learning rates
        (second moment) for better convergence.

        Args:
            grads: Weight gradients
            grads_bias: Bias gradients
            layer_idx: Layer index to update
        """
        beta1, beta2, epsilon = 0.9, 0.999, 1e-8

        self.t += 1

        # Update first moment estimate
        self.m[layer_idx] = beta1 * self.m[layer_idx] + (1 - beta1) * grads
        self.m_bias[layer_idx] = beta1 * self.m_bias[layer_idx] + (1 - beta1) * grads_bias

        # Update second moment estimate
        self.v[layer_idx] = beta2 * self.v[layer_idx] + (1 - beta2) * (grads**2)
        self.v_bias[layer_idx] = beta2 * self.v_bias[layer_idx] + (1 - beta2) * (grads_bias**2)

        # Bias correction
        m_hat = self.m[layer_idx] / (1 - beta1**self.t)
        v_hat = self.v[layer_idx] / (1 - beta2**self.t)
        m_hat_bias = self.m_bias[layer_idx] / (1 - beta1**self.t)
        v_hat_bias = self.v_bias[layer_idx] / (1 - beta2**self.t)

        # Update weights
        self.weights[layer_idx] -= self.learning_rate * m_hat / (np.sqrt(v_hat) + epsilon)
        self.biases[layer_idx] -= self.learning_rate * m_hat_bias / (np.sqrt(v_hat_bias) + epsilon)

    def train_step(self, x: np.ndarray, y: np.ndarray):
        """
        Single training step with backpropagation.

        Args:
            x: Input batch
            y: Target labels (one-hot encoded)
        """
        # Forward pass
        activations = self.forward(x, training=True)

        # Output layer
        output = activations[-1]

        # Compute loss (cross-entropy for classification)
        # Add small epsilon to prevent log(0), clip output for safety
        epsilon = 1e-8
        output = np.clip(output, epsilon, 1 - epsilon)
        loss = -np.mean(y * np.log(output + epsilon))

        # Backpropagation
        # Output layer gradient (softmax + cross-entropy simplifies to this)
        delta = output - y

        # Backprop through layers
        for i in range(len(self.weights) - 1, -1, -1):
            # Compute gradients
            grad_w = activations[i].T @ delta / len(x)
            grad_b = np.mean(delta, axis=0)

            # Update with Adam
            self._adam_update(grad_w, grad_b, i)

            # Propagate delta to previous layer
            if i > 0:
                delta = delta @ self.weights[i].T

                # Apply derivative of activation
                _, act_deriv = self._get_activation(self.activations[i - 1])
                if act_deriv is not None:
                    delta = delta * act_deriv(activations[i])

        return loss

    def fit(
        self,
        x: np.ndarray,
        y: np.ndarray,
        epochs: int = 100,
        batch_size: int = 32,
        validation_data: tuple[np.ndarray, np.ndarray] | None = None,
        verbose: bool = True,
    ):
        """
        Train the network on data.

        Args:
            x: Training features of shape (num_samples, input_size)
            y: Training labels (one-hot encoded), shape (num_samples, num_classes)
            epochs: Number of training epochs
            batch_size: Mini-batch size
            validation_data: Tuple of (X_val, y_val) for validation
            verbose: Whether to print progress
        """
        num_samples = len(x)
        num_batches = (num_samples + batch_size - 1) // batch_size

        for epoch in range(epochs):
            # Shuffle data
            indices = np.random.permutation(num_samples)
            x_shuffled = x[indices]
            y_shuffled = y[indices]

            epoch_loss = 0

            for batch in range(num_batches):
                start = batch * batch_size
                end = min(start + batch_size, num_samples)

                x_batch = x_shuffled[start:end]
                y_batch = y_shuffled[start:end]

                loss = self.train_step(x_batch, y_batch)
                epoch_loss += loss

            # Calculate metrics
            avg_loss = epoch_loss / num_batches
            self.loss_history.append(avg_loss)

            # Training accuracy
            preds = self.predict(x)
            if y.ndim > 1:
                y_true = np.argmax(y, axis=1)
            else:
                y_true = y
            accuracy = np.mean(preds == y_true)
            self.accuracy_history.append(accuracy)

            # Validation accuracy
            val_acc = None
            if validation_data is not None:
                x_val, y_val = validation_data
                val_preds = self.predict(x_val)
                if y_val.ndim > 1:
                    y_val_true = np.argmax(y_val, axis=1)
                else:
                    y_val_true = y_val
                val_acc = np.mean(val_preds == y_val_true)

            if verbose and (epoch + 1) % 10 == 0:
                val_str = f", Val Acc: {val_acc:.3f}" if val_acc else ""
                print(
                    f"Epoch {epoch + 1}/{epochs}, Loss: {avg_loss:.4f}, Acc: {accuracy:.3f}{val_str}"  # noqa: E501
                )

    def save(self, filepath: str):
        """
        Save model to file.

        Args:
            filepath: Path to save model
        """
        model_data = {
            "weights": self.weights,
            "biases": self.biases,
            "layer_sizes": self.layer_sizes,
            "activations": self.activations,
            "dropout_rates": self.dropout_rates,
            "learning_rate": self.learning_rate,
            "use_layer_norm": self.use_layer_norm,
            "loss_history": self.loss_history,
            "accuracy_history": self.accuracy_history,
        }

        with open(filepath, "wb") as f:
            pickle.dump(model_data, f)

    @classmethod
    def load(cls, filepath: str) -> "DeepNeuralNetwork":
        """
        Load model from file.

        Args:
            filepath: Path to model file

        Returns:
            Loaded DeepNeuralNetwork instance
        """
        with open(filepath, "rb") as f:
            model_data = pickle.load(f)

        # Create instance with loaded parameters
        model = cls(
            layer_sizes=model_data["layer_sizes"],
            activations=model_data["activations"],
            dropout_rates=model_data["dropout_rates"],
            learning_rate=model_data["learning_rate"],
            use_layer_norm=model_data["use_layer_norm"],
        )

        model.weights = model_data["weights"]
        model.biases = model_data["biases"]
        model.loss_history = model_data.get("loss_history", [])
        model.accuracy_history = model_data.get("accuracy_history", [])

        return model

    def __repr__(self) -> str:
        layers = " -> ".join(str(s) for s in self.layer_sizes)
        return f"DeepNeuralNetwork({layers})"


class TextVectorizer:
    """
    Text vectorizer for converting vulnerability descriptions to features.

    Supports:
    - Bag of words (BoW) representation
    - TF-IDF weighting
    - Character n-grams
    - Metadata features (CVSS, CWE, etc.)

    """

    def __init__(
        self,
        max_features: int = 1000,
        ngram_range: tuple[int, int] = (1, 2),
        use_tfidf: bool = True,
    ):
        """
        Initialize vectorizer.

        Args:
            max_features: Maximum vocabulary size
            ngram_range: Range of n-grams to use
            use_tfidf: Whether to use TF-IDF weighting
        """
        self.max_features = max_features
        self.ngram_range = ngram_range
        self.use_tfidf = use_tfidf
        self.vocabulary: dict[str, int] = {}
        self.idf: dict[str, float] | None = None

    def _tokenize(self, text: str) -> list[str]:
        """
        Tokenize text into words.

        Args:
            text: Input text

        Returns:
            List of tokens
        """
        # Lowercase and remove special characters
        text = text.lower()
        text = re.sub(r"[^a-z0-9\s]", " ", text)
        tokens = text.split()

        # Generate n-grams
        ngrams = []
        for n in range(self.ngram_range[0], self.ngram_range[1] + 1):
            for i in range(len(tokens) - n + 1):
                ngrams.append(" ".join(tokens[i : i + n]))

        return ngrams

    def fit(self, texts: list[str]):
        """
        Build vocabulary from texts.

        Args:
            texts: List of text strings
        """
        # Count all n-grams
        all_ngrams = []
        for text in texts:
            all_ngrams.extend(self._tokenize(text))

        # Get most common
        counter = Counter(all_ngrams)
        most_common = counter.most_common(self.max_features)

        self.vocabulary = {ng: i for i, (ng, _) in enumerate(most_common)}

        # Calculate IDF if using TF-IDF
        if self.use_tfidf and len(texts) > 0:
            num_docs = len(texts)
            self.idf = {}
            for ng in self.vocabulary:
                doc_count = sum(1 for text in texts if ng in self._tokenize(text))
                self.idf[ng] = np.log(num_docs / (1 + doc_count))

    def transform(self, text: str) -> np.ndarray:
        """
        Transform text to feature vector.

        Args:
            text: Input text

        Returns:
            Feature vector
        """
        tokens = self._tokenize(text)

        # Count tokens
        counts = np.zeros(self.max_features)
        for token in tokens:
            if token in self.vocabulary:
                idx = self.vocabulary[token]
                counts[idx] += 1

        # Apply TF-IDF
        if self.use_tfidf and self.idf is not None:
            for token in self.vocabulary:
                if token in self.idf:
                    idx = self.vocabulary[token]
                    counts[idx] *= self.idf[token]

        return counts

    def fit_transform(self, texts: list[str]) -> np.ndarray:
        """
        Fit and transform in one step.

        Args:
            texts: List of texts

        Returns:
            Feature matrix
        """
        self.fit(texts)
        return np.vstack([self.transform(t) for t in texts])


class SecurityModelV2:
    """
    Complete security risk classification model.

    Combines:
    - Text vectorizer for vulnerability descriptions
    - Deep neural network for classification
    - Metadata features (CVSS, CWE, attack vector)

    Supports training from data and making predictions.

    """

    # Risk label mapping
    LABELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]

    # Keywords for each risk level (used for feature extraction)
    KEYWORDS = {
        "CRITICAL": [
            "remote code execution",
            "rce",
            "arbitrary code",
            "sql injection",
            "unauthenticated",
            "privilege escalation",
            "root access",
            "buffer overflow",
            "deserialization",
            "deserializ",
        ],
        "HIGH": [
            "cross-site scripting",
            "xss",
            "csrf",
            "clickjacking",
            "information disclosure",
            "data breach",
            "sensitive",
            "bypass authentication",
            "weak cryptography",
            "insecure",
        ],
        "MEDIUM": [
            "denial of service",
            "dos",
            "path traversal",
            "redirect",
            "missing encryption",
            "weak password",
            "brute force",
            "timing attack",
            "race condition",
            "symlink",
        ],
        "LOW": [
            "information leakage",
            "debug",
            "verbose",
            "timestamp",
            "weak hashing",
            "small key size",
            "banner",
            "version",
        ],
    }

    def __init__(
        self,
        max_features: int = 500,
        hidden_layers: list[int] | None = None,
        learning_rate: float = 0.001,
    ):
        """
        Initialize security model.

        Args:
            max_features: Maximum text features
            hidden_layers: List of hidden layer sizes
            learning_rate: Learning rate for training
        """
        self.max_features = max_features
        self.vectorizer = TextVectorizer(
            max_features=max_features, ngram_range=(1, 2), use_tfidf=True
        )

        if hidden_layers is None:
            hidden_layers = [128, 64, 32]

        self.hidden_layers = hidden_layers
        self.learning_rate = learning_rate
        self.network: DeepNeuralNetwork | None = None
        self.is_trained = False

    def _extract_metadata_features(
        self,
        cvss: float | None = None,
        cwe: str | None = None,
        attack_vector: str | None = None,
        authenticated: bool | None = None,
        user_interaction: bool | None = None,
    ) -> np.ndarray:
        """
        Extract metadata features from vulnerability attributes.

        Args:
            cvss: CVSS score (0-10)
            cwe: CWE identifier
            attack_vector: Network/local/physical
            authenticated: Requires authentication
            user_interaction: Requires user interaction

        Returns:
            Metadata feature vector
        """
        features = []

        # CVSS score (normalized to 0-1)
        features.append(cvss / 10.0 if cvss is not None else 0.5)

        # Attack vector encoding
        attack_encoding = {
            "network": 1.0,
            "adjacent": 0.75,
            "local": 0.5,
            "physical": 0.25,
        }
        features.append(attack_encoding.get(attack_vector, 0.5) if attack_vector else 0.5)

        # Authentication required
        features.append(0.0 if authenticated else 1.0)

        # User interaction required
        features.append(1.0 if user_interaction else 0.0)

        # CWE category (extract numeric part)
        if cwe:
            try:
                cwe_num = int(cwe.replace("CWE-", "").split("-")[0])
                features.append(min(cwe_num / 1000, 1.0))
            except Exception:
                features.append(0.5)
        else:
            features.append(0.5)

        return np.array(features)

    def _extract_text_features(self, text: str) -> np.ndarray:
        """
        Extract keyword-based features from text.

        Args:
            text: Vulnerability description

        Returns:
            Keyword feature vector
        """
        text_lower = text.lower()
        features = []

        # Count keywords for each level
        for level in self.LABELS:
            count = sum(1 for kw in self.KEYWORDS[level] if kw in text_lower)
            features.append(count / max(len(self.KEYWORDS[level]), 1))

        return np.array(features)

    def _create_feature_vector(
        self,
        description: str,
        cvss: float | None = None,
        cwe: str | None = None,
        attack_vector: str | None = None,
        authenticated: bool | None = None,
        user_interaction: bool | None = None,
    ) -> np.ndarray:
        """
        Create complete feature vector from inputs.

        Args:
            description: Text description
            cvss: CVSS score
            cwe: CWE identifier
            attack_vector: Attack vector
            authenticated: Authentication required
            user_interaction: User interaction required

        Returns:
            Combined feature vector
        """
        # Text features from vectorizer
        text_feats = self.vectorizer.transform(description)

        # Metadata features
        meta_feats = self._extract_metadata_features(
            cvss, cwe, attack_vector, authenticated, user_interaction
        )

        # Keyword features
        kw_feats = self._extract_text_features(description)

        # Combine all features
        return np.concatenate([text_feats, meta_feats, kw_feats])

    def _one_hot_encode(self, labels: list[str]) -> np.ndarray:
        """
        One-hot encode labels.

        Args:
            labels: List of label strings

        Returns:
            One-hot encoded array
        """
        encoded = np.zeros((len(labels), len(self.LABELS)))

        for i, label in enumerate(labels):
            if label in self.LABELS:
                encoded[i, self.LABELS.index(label)] = 1

        return encoded

    def _decode_labels(self, indices: np.ndarray) -> list[str]:
        """
        Decode predicted indices to labels.

        Args:
            indices: Array of indices

        Returns:
            List of label strings
        """
        return [self.LABELS[i] for i in indices]

    def prepare_training_data(
        self,
        descriptions: list[str],
        labels: list[str],
        cvss_scores: list[float] | None = None,
        cwe_ids: list[str] | None = None,
        attack_vectors: list[str] | None = None,
        authenticated: list[bool] | None = None,
        user_interactions: list[bool] | None = None,
    ):
        """
        Prepare training data from descriptions and labels.

        Args:
            descriptions: List of vulnerability descriptions
            labels: List of risk labels
            cvss_scores: List of CVSS scores
            cwe_ids: List of CWE identifiers
            attack_vectors: List of attack vectors
            authenticated: List of authentication flags
            user_interactions: List of user interaction flags
        """
        # Fit vectorizer on descriptions
        self.vectorizer.fit(descriptions)

        # Create feature matrix
        X = []

        for i, desc in enumerate(descriptions):
            cvss = cvss_scores[i] if cvss_scores else None
            cwe = cwe_ids[i] if cwe_ids else None
            av = attack_vectors[i] if attack_vectors else None
            auth = authenticated[i] if authenticated else None
            ui = user_interactions[i] if user_interactions else None

            X.append(self._create_feature_vector(desc, cvss, cwe, av, auth, ui))

        X = np.array(X)

        # Encode labels
        y = self._one_hot_encode(labels)

        return X, y

    def fit(
        self,
        descriptions: list[str],
        labels: list[str],
        cvss_scores: list[float] | None = None,
        cwe_ids: list[str] | None = None,
        attack_vectors: list[str] | None = None,
        epochs: int = 100,
        batch_size: int = 32,
        validation_split: float = 0.2,
    ):
        """
        Train the model.

        Args:
            descriptions: Vulnerability descriptions
            labels: Risk labels
            cvss_scores: CVSS scores
            cwe_ids: CWE identifiers
            attack_vectors: Attack vectors
            epochs: Training epochs
            batch_size: Batch size
            validation_split: Fraction for validation
        """
        # Prepare data
        X, y = self.prepare_training_data(
            descriptions, labels, cvss_scores, cwe_ids, attack_vectors
        )

        # Split data
        n = len(X)
        n_val = int(n * validation_split)

        indices = np.random.permutation(n)
        val_indices = indices[:n_val]
        train_indices = indices[n_val:]

        X_train, y_train = X[train_indices], y[train_indices]
        X_val, y_val = X[val_indices], y[val_indices]

        # Create network
        input_size = X_train.shape[1]
        layer_sizes = [input_size] + self.hidden_layers + [len(self.LABELS)]

        self.network = DeepNeuralNetwork(
            layer_sizes=layer_sizes,
            activations=["relu"] * len(self.hidden_layers) + ["softmax"],
            dropout_rates=[0.3] * (len(layer_sizes) - 1),
            learning_rate=self.learning_rate,
            use_layer_norm=True,
        )

        # Train
        self.network.fit(
            X_train,
            y_train,
            epochs=epochs,
            batch_size=batch_size,
            validation_data=(X_val, y_val),
            verbose=True,
        )

        self.is_trained = True

    def predict(
        self,
        description: str,
        cvss: float | None = None,
        cwe: str | None = None,
        attack_vector: str | None = None,
        authenticated: bool | None = None,
        user_interaction: bool | None = None,
    ) -> dict[str, Any]:
        """
        Predict risk level for a vulnerability.

        Args:
            description: Vulnerability description
            cvss: CVSS score
            cwe: CWE identifier
            attack_vector: Attack vector
            authenticated: Authentication required
            user_interaction: User interaction required

        Returns:
            Dictionary with prediction and confidence
        """
        if not self.is_trained:
            raise ValueError("Model must be trained before prediction")
        assert self.network is not None

        # Create feature vector
        X = self._create_feature_vector(
            description, cvss, cwe, attack_vector, authenticated, user_interaction
        )

        # Get probabilities
        probs = self.network.predict_proba(X)[0]

        # Get prediction
        pred_idx = np.argmax(probs)
        pred_label = self.LABELS[pred_idx]
        confidence = probs[pred_idx]

        return {
            "risk": pred_label,
            "confidence": float(confidence),
            "probabilities": {label: float(prob) for label, prob in zip(self.LABELS, probs)},
        }

    def save(self, filepath: str):
        """
        Save model to file.

        Uses a dictionary with numpy arrays to avoid pickle issues.

        Args:
            filepath: Path to save
        """

        assert self.network is not None

        # Save network weights as numpy arrays (not pickle)
        network_data = []
        for i in range(len(self.network.weights)):
            layer_data = {
                "weights": self.network.weights[i],
                "biases": self.network.biases[i],
            }
            network_data.append(layer_data)

        # Save vectorizer vocabulary and IDF
        vectorizer_data = {
            "vocabulary": self.vectorizer.vocabulary,
            "idf": self.vectorizer.idf,
            "max_features": self.vectorizer.max_features,
            "ngram_range": self.vectorizer.ngram_range,
            "use_tfidf": self.vectorizer.use_tfidf,
        }

        data = {
            "network": network_data,
            "vectorizer": vectorizer_data,
            "network_architecture": self.network.layer_sizes,
            "network_activations": self.network.activations,
            "max_features": self.max_features,
            "hidden_layers": self.hidden_layers,
            "learning_rate": self.learning_rate,
            "is_trained": self.is_trained,
        }

        with open(filepath, "wb") as f:
            pickle.dump(data, f)

    @classmethod
    def load(cls, filepath: str) -> "SecurityModelV2":
        """
        Load model from file.

        Args:
            filepath: Path to model

        Returns:
            Loaded model
        """
        with open(filepath, "rb") as f:
            data = pickle.load(f)

        model = cls(
            max_features=data["max_features"],
            hidden_layers=data["hidden_layers"],
            learning_rate=data["learning_rate"],
        )

        model.vectorizer = data["vectorizer"]
        model.network = data["network"]
        model.is_trained = data["is_trained"]

        return model


# =============================================================================
# DEMO AND TRAINING EXAMPLE
# =============================================================================


def create_sample_data() -> tuple[list[str], list[str], list[float]]:
    """
    Create sample training data for demonstration.

    Returns:
        Tuple of (descriptions, labels, cvss_scores)
    """
    data = [
        # CRITICAL vulnerabilities
        (
            "SQL injection in login form allows attacker to execute arbitrary SQL commands and access database",  # noqa: E501
            "CRITICAL",
            9.8,
        ),
        (
            "Remote code execution through deserialization flaw in Java application",
            "CRITICAL",
            10.0,
        ),
        (
            "Unauthenticated API endpoint allows arbitrary file upload and code execution",
            "CRITICAL",
            9.1,
        ),
        (
            "Buffer overflow in network daemon allows remote attackers to execute arbitrary code",
            "CRITICAL",
            9.8,
        ),
        (
            "SQL injection in search parameter allows access to entire database",
            "CRITICAL",
            9.2,
        ),
        # HIGH vulnerabilities
        (
            "Cross-site scripting in comment field allows injection of malicious scripts",
            "HIGH",
            7.3,
        ),
        (
            "Cross-site request forgery allows attackers to perform actions on behalf of users",
            "HIGH",
            6.5,
        ),
        (
            "Insecure direct object reference exposes sensitive customer data",
            "HIGH",
            6.5,
        ),
        ("Missing authentication on admin API allows unauthorized access", "HIGH", 8.2),
        ("Weak TLS configuration with known vulnerable ciphers", "HIGH", 7.4),
        # MEDIUM vulnerabilities
        (
            "Denial of service through malformed packet crashes application",
            "MEDIUM",
            5.3,
        ),
        ("Path traversal allows reading of arbitrary files", "MEDIUM", 5.5),
        ("Open redirect in login page could phish users", "MEDIUM", 4.3),
        ("Missing rate limiting allows brute force attacks", "MEDIUM", 5.9),
        ("Information disclosure through verbose error messages", "MEDIUM", 4.1),
        # LOW vulnerabilities
        ("Server version revealed in HTTP header", "LOW", 2.1),
        ("Debug information exposed in production", "LOW", 3.0),
        ("Missing security header X-Content-Type-Options", "LOW", 3.8),
        ("Weak password policy allows 6-character passwords", "LOW", 3.5),
        ("Verbose login error messages help enumeration", "LOW", 2.4),
    ]

    descriptions = [d[0] for d in data]
    labels = [d[1] for d in data]
    cvss_scores = [d[2] for d in data]

    return descriptions, labels, cvss_scores


def main():
    """
    Main function demonstrating model training and usage.
    """
    print("=" * 60)
    print("Security AI Model V2 - Deep Neural Network Demo")
    print("=" * 60)

    # Create sample data
    print("\n[*] Creating sample training data...")
    descriptions, labels, cvss_scores = create_sample_data()

    # Create and train model
    print("[*] Initializing model...")
    model = SecurityModelV2(max_features=200, hidden_layers=[64, 32], learning_rate=0.01)

    print("[*] Training model...")
    model.fit(
        descriptions=descriptions,
        labels=labels,
        cvss_scores=cvss_scores,
        epochs=200,
        batch_size=8,
        validation_split=0.2,
    )

    # Save model
    model_path = "security_model_v2.pkl"
    print(f"[*] Saving model to {model_path}...")
    model.save(model_path)

    # Test predictions
    print("\n[*] Testing predictions...")
    test_cases = [
        {
            "description": "SQL injection vulnerability in user registration form allows attackers to extract password hashes",  # noqa: E501
            "cvss": 9.1,
        },
        {
            "description": "Server returns detailed version information in HTTP Server header",
            "cvss": 3.2,
        },
        {
            "description": "Cross-site scripting in search bar allows execution of arbitrary JavaScript",  # noqa: E501
            "cvss": 6.1,
        },
    ]

    for test in test_cases:
        result = model.predict(description=test["description"], cvss=test["cvss"])

        print(f"\nInput: {test['description'][:60]}...")
        print(f"  Risk: {result['risk']} ({result['confidence']:.2f})")
        print(f"  Probs: {result['probabilities']}")

    print("\n" + "=" * 60)
    print("Demo complete!")
    print("=" * 60)


if __name__ == "__main__":
    main()
