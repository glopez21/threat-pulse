# Custom Neural Network - Training & Improvement Guide

## Current State

- Simple 3-layer feedforward neural network (input → hidden → output)
- Built from scratch using numpy only
- Pre-trained on basic security vulnerability patterns
- Accuracy: ~70-80% (needs improvement)

---

## Data Sources for Training

### Free CVE Datasets

1. **NVD CVE & CWE Dataset (1999-2025)**
   - URL: https://huggingface.co/datasets/stasvinokur/cve-and-cwe-dataset-1999-2025
   - Size: 100K-1M records
   - Contains: CVE ID, CVSS scores, CWE, descriptions
   - Best for: Severity classification

2. **CIRCL/vulnerability-scores**
   - URL: https://huggingface.co/datasets/CIRCL/vulnerability-scores
   - Size: 678,594 vulnerabilities
   - Contains: CVSS v2/v3, CWE, CSAF advisories
   - Best for: Training VLAI model

3. **CVE Chat Multi-Turn Dataset**
   - URL: https://huggingface.co/datasets/ansulev/All-CVE-Chat-MultiTurn-1999-2025-Dataset
   - Size: ~300K CVE records
   - Format: Chat-style conversations
   - Best for: LLM fine-tuning

4. **CVE KeyPhrases**
   - URL: https://huggingface.co/datasets/yahoo-inc/cve-impacts
   - Size: ~230K CVEs
   - Contains: Extracted key risk phrases
   - Best for: NER and classification

5. **VulnTrain**
   - URL: https://github.com/vulnerability-lookup/VulnTrain
   - Size: 1M+ records
   - Features: Dataset generation CLI, model training
   - Best for: End-to-end pipeline

6. **CVEfixes Dataset**
   - URL: https://zenodo.org/records/4476563
   - Size: 12,107 vulnerability fixes
   - Contains: Source code before/after
   - Best for: Patch analysis

7. **CVE LLM Dataset**
   - URL: https://github.com/morpheuslord/CVE-llm_dataset
   - Size: All CVEs since 1999
   - Format: Llama2 and OpenAI fine-tuning
   - Best for: LLM training

### How to Download

```bash
# Method 1: Hugging Face datasets
uv add datasets
python -c "
from datasets import load_dataset
ds = load_dataset('CIRCL/vulnerability-scores', split='train')
print(ds[0])
"

# Method 2: Direct CSV download
wget https://huggingface.co/datasets/stasvinokur/cve-and-cwe-dataset-1999-2025/resolve/main/CVE_CWE_2025.csv

# Method 3: Vulnerability-Lookup
pipx install Vulntrain
vulntrain-dataset-generation --output dataset.json
```

### Recommended Data Format

```json
{
  "description": "SQL injection in login form allows attacker...",
  "cvss": 9.8,
  "cwe": "CWE-89",
  "attack_vector": "NETWORK",
  "authenticated": false,
  "user_interaction": false,
  "severity": "CRITICAL"
}
```

---

## Phase 1: Collect More Training Data

### 1.1 Expand the Dataset

Current data is minimal (~20 samples). Collect more:

```python
# Add more vulnerability examples with labels
TRAINING_DATA = [
    ("SQL injection in login form", "CRITICAL"),
    ("XSS in comment section", "HIGH"),
    ("Weak TLS configuration", "MEDIUM"),
    ("Exposed debug endpoints", "HIGH"),
    ("Missing rate limiting", "MEDIUM"),
    ("Insecure file upload", "CRITICAL"),
    ("Hardcoded credentials", "CRITICAL"),
    ("Outdated OpenSSL version", "HIGH"),
    ("CORS misconfiguration", "MEDIUM"),
    ("Missing security headers", "LOW"),
    # ... add 100+ more examples
]
```

### 1.2 Add More Features

Current features are basic keywords. Add:

- **CVSS score** (0-10)
- **Exploitability** (1-10)
- **Attack vector** (network/local/physical)
- **Authentication required** (yes/no)
- **User interaction required** (yes/no)
- **Scope change** (yes/no)

---

## Phase 2: Improve Architecture

### 2.1 Add More Layers

```python
# Current: [input, 16, output]
# Improved: [input, 32, 16, 8, output]
network = SimpleNeuralNetwork([50, 64, 32, 16, 3])
```

### 2.2 Add Activation Functions

Add more sophisticated activations:

```python
def relu(x):
    return np.maximum(0, x)

def leaky_relu(x, alpha=0.01):
    return np.where(x > 0, x, alpha * x)

def elu(x, alpha=1.0):
    return np.where(x > 0, x, alpha * (np.exp(x) - 1))

def softmax(x):
    exp_x = np.exp(x - np.max(x, axis=1, keepdims=True))
    return exp_x / np.sum(exp_x, axis=1, keepdims=True)
```

### 2.3 Add Dropout (Regularization)

```python
def dropout(x, rate=0.5):
    mask = np.random.binomial(1, 1 - rate, x.shape)
    return x * mask / (1 - rate)
```

### 2.4 Add Batch Normalization

```python
class BatchNorm:
    def __init__(self, size):
        self.gamma = np.ones(size)
        self.beta = np.zeros(size)
        self.epsilon = 1e-8
        
    def forward(self, x, training=True):
        if training:
            mean = np.mean(x, axis=0)
            var = np.var(x, axis=0)
        else:
            mean = self.mean
            var = self.var
        
        x_norm = (x - mean) / np.sqrt(var + self.epsilon)
        return self.gamma * x_norm + self.beta
```

---

## Phase 3: Train with Backpropagation

### 3.1 Implement Gradient Descent

```python
def train(self, X, y, epochs=1000, learning_rate=0.01):
    for epoch in range(epochs):
        # Forward pass
        activations = self.forward(X)
        
        # Calculate loss
        loss = self.calculate_loss(activations[-1], y)
        
        # Backward pass
        deltas = [None] * len(self.layer_sizes)
        deltas[-1] = activations[-1] - y
        
        for i in range(len(self.layer_sizes) - 2, -1, -1):
            deltas[i] = (deltas[i + 1] @ self.weights[i + 1].T) * self.activation_derivatives[i](activations[i])
        
        # Update weights
        for i in range(len(self.weights)):
            self.weights[i] -= learning_rate * (activations[i].T @ deltas[i]) / len(X)
            self.biases[i] -= learning_rate * np.sum(deltas[i], axis=0) / len(X)
        
        if epoch % 100 == 0:
            print(f"Epoch {epoch}, Loss: {loss:.4f}")
```

### 3.2 Add Optimizers

**Adam Optimizer:**

```python
class Adam:
    def __init__(self, lr=0.001, beta1=0.9, beta2=0.999):
        self.lr = lr
        self.beta1 = beta1
        self.beta2 = beta2
        self.m = {}
        self.v = {}
        self.t = 0
    
    def update(self, param, grad, name):
        self.t += 1
        if name not in self.m:
            self.m[name] = np.zeros_like(param)
            self.v[name] = np.zeros_like(param)
        
        self.m[name] = self.beta1 * self.m[name] + (1 - self.beta1) * grad
        self.v[name] = self.beta2 * self.v[name] + (1 - self.beta2) * (grad ** 2)
        
        m_hat = self.m[name] / (1 - self.beta1 ** self.t)
        v_hat = self.v[name] / (1 - self.beta2 ** self.t)
        
        return param - self.lr * m_hat / (np.sqrt(v_hat) + 1e-8)
```

---

## Phase 4: Real Training Steps

### Step 1: Create Training Script

```bash
cat > train_model.py << 'EOF'
import numpy as np
import json
from models.security_model import SimpleNeuralNetwork

# Load training data
with open("training_data.json") as f:
    data = json.load(f)

X = np.array([d["features"] for d in data])
y = np.array([d["label"] for d in data])

# One-hot encode labels
classes = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
y_encoded = np.zeros((len(y), len(classes)))
for i, label in enumerate(y):
    y_encoded[i, classes.index(label)] = 1

# Create and train network
model = SimpleNeuralNetwork([X.shape[1], 64, 32, len(classes)])
model.train(X, y_encoded, epochs=5000, learning_rate=0.01)

# Save model
model.save("security_model_v2.pkl")
print("Model trained and saved!")
EOF
```

### Step 2: Run Training

```bash
uv run python train_model.py
```

### Step 3: Evaluate

```bash
uv run python -c "
import pickle
with open('security_model_v2.pkl', 'rb') as f:
    model = pickle.load(f)

# Test accuracy
correct = 0
for test_input, expected in test_data:
    pred = model.predict([test_input])
    if pred == expected:
        correct += 1

print(f'Accuracy: {correct / len(test_data) * 100:.1f}%')
"
```

---

## Phase 5: Production Improvements

### 5.1 Use PyTorch/TensorFlow

Current numpy implementation is educational. For production:

```bash
uv add torch
# or
uv add tensorflow
```

### 5.2 Transformer Architecture

For better NLP understanding:

```python
import torch
import torch.nn as nn

class SecurityBERT(nn.Module):
    def __init__(self, vocab_size, hidden_dim=256, num_heads=8):
        super().__init__()
        self.embedding = nn.Embedding(vocab_size, hidden_dim)
        self.transformer = nn.TransformerEncoder(
            nn.TransformerEncoderLayer(hidden_dim, num_heads),
            num_layers=4
        )
        self.classifier = nn.Linear(hidden_dim, 4)  # LOW/MEDIUM/HIGH/CRITICAL
    
    def forward(self, x):
        x = self.embedding(x)
        x = self.transformer(x)
        return self.classifier(x.mean(dim=1))
```

### 5.3 Fine-tune Existing Models

Use pre-trained models and fine-tune:

```bash
# Install transformers
uv add transformers torch

# Fine-tune BERT for security
from transformers import BertTokenizer, BertForSequenceClassification
model = BertForSequenceClassification.from_pretrained(
    "bert-base-uncased",
    num_labels=4
)
```

---

## Quick Wins

1. **Collect 100+ examples** → +10-15% accuracy
2. **Add CVSS scores as features** → +5-10% accuracy  
3. **Use 4-layer network** → +5% accuracy
4. **Add more activation functions** → +3-5% accuracy
5. **Train for more epochs** → reaching convergence

---

## Next Steps

1. Start with Phase 1 - collect more training data
2. Move to Phase 2 - improve architecture 
3. Implement Phase 3 - proper backpropagation
4. Evaluate and iterate