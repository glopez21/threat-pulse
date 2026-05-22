# Graph Neural Network for Next-Move Prediction

**Status:** Research  
**Priority:** Low  
**Owner:** ML/AI Team  
**Dependencies:** Neo4j graph database, PyTorch Geometric, CUDA compute node

---

## 1. Objective

Train a Relational Graph Convolutional Network (RGCN) on the attack graph stored in Neo4j to predict an attacker's next probable move. This enables proactive defense: pre-blocking likely lateral movement paths, privilege escalation targets, and data exfiltration points.

---

## 2. Architecture

```
┌──────────────┐     ┌────────────────┐     ┌──────────────────┐
│ Neo4j        │────>│ Graph Featur-  │────>│ RGCN Model       │
│ Attack Graph │     │ ization        │     │ (PyG)            │
└──────────────┘     └────────────────┘     └──────────────────┘
       │                      │                       │
       v                      v                       v
┌──────────────┐     ┌────────────────┐     ┌──────────────────┐
│ Historical   │    │ Node/Edge      │    │ Link Prediction  │
│ Attack       │    │ Features       │    │ Head             │
│ Timelines    │    │ (embeddings)   │    │ (dot product)    │
└──────────────┘     └────────────────┘     └──────────────────┘
                                                    │
                                                    v
                                          ┌──────────────────┐
                                          │ Next-Move        │
                                          │ Rankings         │
                                          └──────────────────┘
                                                    │
                                                    v
                                          ┌──────────────────┐
                                          │ Blast Radius     │
                                          │ Engine           │
                                          └──────────────────┘
```

### 2.1 Attack Graph Schema (Neo4j)

**Nodes:**

| Label | Properties |
|-------|------------|
| `Host` | hostname, ip, os, criticality (0–1), patch_level, domain, is_server, num_users |
| `Process` | pid, name, path, user, command_line, hash, parent_pid |
| `NetworkConnection` | src_ip, dst_ip, src_port, dst_port, protocol, bytes_sent, bytes_rcv |
| `File` | path, hash, entropy, size, is_executable, signed_by |
| `User` | username, domain, is_admin, last_logon, mfa_enabled |
| `Vulnerability` | cve_id, cvss_score, exploit_available, weaponized |
| `Alert` | alert_id, rule_name, severity, timestamp, mitre_technique_id |
| `Session` | session_id, logon_type, timestamp, duration |

**Relationships:**

| Type | Description |
|------|-------------|
| `PROCESS_SPAWNED` | Process → Process |
| `PROCESS_NETWORK` | Process → NetworkConnection |
| `FILE_CREATED` | Process → File |
| `FILE_MODIFIED` | Process → File |
| `FILE_READ` | Process → File |
| `AUTHENTICATED` | Session → User → Host |
| `CONNECTS_TO` | NetworkConnection → Host |
| `EXPLOITS` | Alert → Vulnerability → Host |
| `HAS_SESSION` | User → Session |

---

## 3. Model Architecture

### 3.1 RGCN Definition

```
Input:  Node features X ∈ ℝ^(N × d_in)
        Edge types R (|R| relation types)
        Adjacency list per relation type

Layer 1: RGCNConv(d_in, 256, num_relations)
         ReLU
         Dropout(0.3)

Layer 2: RGCNConv(256, 128, num_relations)
         ReLU
         Dropout(0.3)

Layer 3: RGCNConv(128, 64, num_relations)
         ReLU

Output:  Node embeddings Z ∈ ℝ^(N × 64)
```

### 3.2 Link Prediction Head

For a candidate edge (u, r, v) where r is the relation type:

```
score(u, r, v) = σ( MLP_r( [Z_u ∥ Z_v] ) )
```

- `MLP_r` is a relation-type-specific 2-layer MLP (64 → 32 → 1)
- σ is sigmoid for probability ∈ [0, 1]
- Negative sampling: corrupt either u or v to create negative edges (1:1 ratio)

### 3.3 Next-Move Ranking

Given observed attack path `[node_0, node_1, ..., node_t]`:

1. Compute embeddings for all nodes at time t
2. For each attacker-reachable node v, compute `score(node_t, r_i, v)` for each valid relation type
3. Rank all candidate (r, v) pairs by score
4. Return top-K predictions with relation type and confidence

---

## 4. Node & Edge Features

### 4.1 Node Features

**Host:**
- OS type one-hot (3-dim: Windows/Linux/macOS)
- criticality (float, normalized 0–1)
- is_server (binary)
- num_users (int, log-normalized)
- patch_age_days (float, normalized)
- mfa_ratio (float)

**Process:**
- Process name embedding (pre-trained fastText on process name corpus, 50-dim)
- is_suspicious_path (binary)
- parent_is_suspicious (binary)
- entropy (float, normalized)
- hash reputation (int: −1 unknown, 0 benign, 1 malware)

**NetworkConnection:**
- dst_port embedded (100-dim learned embedding)
- protocol one-hot (3-dim)
- bytes_total (float, log-normalized)
- is_known_bad_dst (binary)
- is_internal (binary)

**User:**
- is_admin (binary)
- last_logon_recency (float, days since, normalized)
- num_failed_logons_last_24h (int, normalized)
- mfa_enabled (binary)

### 4.2 Edge Features

- timestamp_delta (seconds since last edge on same path, normalized)
- num_occurrences_last_24h (int, normalized)
- is_unusual_for_user (binary — flagged by UEBA)
- edge type embedding (learned, |R|-dim)

---

## 5. Training

### 5.1 Data

- Historical attack timelines from red team exercises, pen tests, and confirmed incidents
- Synthetic attacks from AI vs AI simulation (see doc 12)
- Public datasets: DARPA TC5, UNM, CIC-IDS2017 (reconstructed as graph sequences)
- **Split:** 70% train, 15% val, 15% test (temporal split — no future leaks)

### 5.2 Procedure

```
for each epoch:
  for each batch of attack timelines:
    1. Sample subgraph around current attack path (k-hop, k=2)
    2. Compute node embeddings via RGCN forward pass
    3. Sample positive edges = actual next moves
    4. Sample negative edges = corruptions (replace u or v)
    5. Compute link prediction loss: Binary Cross-Entropy
    6. Backprop + AdamW optimizer (lr=1e-3, weight_decay=1e-5)
    7. Update model parameters

Evaluation metrics:
  - Hits@K (K=1, 3, 5, 10): is correct next move in top-K?
  - MRR (Mean Reciprocal Rank)
  - AUC-ROC
  - Precision@K
```

### 5.3 Training Config

| Hyperparameter | Value |
|----------------|-------|
| Batch size | 64 timelines |
| Epochs | 200 (early stop if val MRR does not improve for 20 epochs) |
| Learning rate | 1e-3 (cosine decay) |
| Hidden dim | 256 |
| Output dim | 64 |
| RGCN layers | 3 |
| Dropout | 0.3 |
| Negative samples | 1:1 (positive:negative) |
| k-hop sampling | 2 |
| GPU | 1x NVIDIA A10G or better |

---

## 6. Integration with Blast Radius Engine

The blast radius engine (existing component) currently computes reachable assets from a compromised host. GNN integration adds **probabilistic next-move prediction**:

```
Input:  current compromise path → Node embeddings → Next-move scores
Output: list of (node, relation, probability) for top-K predicted next moves

Blast radius enhancement:
  - Rank all blast-radius-reachable nodes by GNN probability
  - Highlight high-probability attack paths in the graph UI
  - Suggest containment actions: block predicted lateral movement path
  - Dynamic scoring: re-run GNN predictions whenever a new alert fires
```

---

## 7. Evaluation Plan

| Metric | Target | Notes |
|--------|--------|-------|
| Hits@1 | > 25% | Exact next move in top 1 |
| Hits@3 | > 50% | Exact next move in top 3 |
| Hits@10 | > 75% | Exact next move in top 10 |
| MRR | > 0.45 | Mean Reciprocal Rank |
| AUC-ROC | > 0.85 | Link prediction ROC |
| Inference latency | < 50ms | Per alert on 10k-node graph |
| Training time | < 12 hrs | Single GPU |

---

## 8. Risks & Mitigations

| Risk | Mitigation |
|------|-----------|
| Graph too large to fit in GPU memory | Minibatch sampling with NeighborLoader; partition graph across subgraphs |
| Temporal leakage | Strict temporal train/val/test split; no future edges in training |
| Cold start (no historical data) | Bootstrap with synthetic attacks from AI vs AI simulation |
| Concept drift | Periodically retrain (weekly); monitor MRR drift; alert on degradation |
| Adversarial attacks on GNN | Input perturbation detection; ensemble with rule-based fallback |

---

## 9. Open Questions

- Should edge types share parameters via basis decomposition or be fully independent?
- How to incorporate temporal dynamics — add T-GCN (temporal GCN) or treat time as edge feature?
- Should we predict exact next node or next technique (MITRE ATT&CK)?
