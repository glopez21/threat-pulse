# Blockchain Chain-of-Custody

**Status:** Research  
**Priority:** Low  
**Owner:** Forensics Team  
**Dependencies:** forensics-service, evidence storage (S3/FS), hash function library

---

## 1. Objective

Implement a cryptographic chain-of-custody for digital evidence using a hash-chain data structure. Every action taken on evidence — acquisition, transfer, analysis, access — is cryptographically signed and linked to the previous action, producing an immutable audit trail that can be independently verified without a full blockchain node.

---

## 2. Architecture

```
┌─────────────────────────────────────────────────────┐
│               Evidence Lifecycle                      │
│                                                       │
│  Seize ─> Acquire ─> Store ─> Analyze ─> Archive      │
│    │         │         │         │          │          │
│    v         v         v         v          v          │
│  ┌──────────────────────────────────────────────┐    │
│  │         Chain of Custody Ledger              │    │
│  │  (hash chain, one per evidence item)          │    │
│  └──────────────────────────────────────────────┘    │
│                                                       │
│  ┌──────────────────────────────────────────────┐    │
│  │         verify_chain() integrity check        │    │
│  └──────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────┘
```

### 2.1 Chain Structure

Each evidence item has its own hash chain. Each block in the chain is a JSON object containing:

```
Block[n] = {
  "index":        n,
  "timestamp":    ISO8601,
  "evidence_id":  UUID,
  "action":       string,
  "actor_id":     string,
  "actor_role":   string,
  "previous_hash":  SHA256_hex,
  "data_hash":    SHA256_hex of the evidence itself,
  "signature":    RSA_SHA256(block_without_signature),
  "metadata": {
    "tool":       string,
    "location":   string,
    "notes":      string,
    "file_path":  string,
    "size_bytes": int
  }
}
```

- **genesis block** (index=0): `previous_hash` = 64 zeros
- **data_hash**: SHA-256 hash of the evidence file at that point in time
- **signature**: Digital signature by the actor who performed the action, covering the entire block (minus the signature field itself). Uses actor's private key.
- **previous_hash**: SHA-256 hash of the previous block (entire previous block JSON, excluding the signature of the previous block)

---

## 3. Python Implementation

### 3.1 Core Data Structures

```python
import hashlib
import json
import time
import uuid
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.exceptions import InvalidSignature
from typing import Optional
from dataclasses import dataclass, asdict

@dataclass
class CustodyBlock:
    index: int
    timestamp: str
    evidence_id: str
    action: str
    actor_id: str
    actor_role: str
    previous_hash: str
    data_hash: str
    metadata: dict
    signature: Optional[str] = None

    def serialize(self, include_signature: bool = True) -> bytes:
        d = asdict(self)
        if not include_signature:
            d.pop("signature", None)
        return json.dumps(d, sort_keys=True, ensure_ascii=False).encode("utf-8")

    def compute_hash(self) -> str:
        return hashlib.sha256(self.serialize(include_signature=False)).hexdigest()
```

### 3.2 Chain Manager

```python
class CustodyChain:
    def __init__(self, evidence_id: str):
        self.evidence_id = evidence_id
        self.blocks: list[CustodyBlock] = []

    @classmethod
    def create_genesis(cls, evidence_id: str, actor_id: str, actor_role: str,
                       data_hash: str, metadata: dict, private_key) -> "CustodyChain":
        chain = cls(evidence_id)
        genesis = CustodyBlock(
            index=0,
            timestamp=now_iso(),
            evidence_id=evidence_id,
            action="EVIDENCE_CREATED",
            actor_id=actor_id,
            actor_role=actor_role,
            previous_hash="0" * 64,
            data_hash=data_hash,
            metadata=metadata,
        )
        signature = _sign_block(genesis, private_key)
        genesis.signature = signature
        chain.blocks.append(genesis)
        return chain

    def add_block(self, action: str, actor_id: str, actor_role: str,
                  data_hash: str, metadata: dict, private_key) -> CustodyBlock:
        prev_hash = self.blocks[-1].compute_hash()
        block = CustodyBlock(
            index=len(self.blocks),
            timestamp=now_iso(),
            evidence_id=self.evidence_id,
            action=action,
            actor_id=actor_id,
            actor_role=actor_role,
            previous_hash=prev_hash,
            data_hash=data_hash,
            metadata=metadata,
        )
        block.signature = _sign_block(block, private_key)
        self.blocks.append(block)
        return block

    def to_json(self) -> str:
        return json.dumps(
            [asdict(b) for b in self.blocks],
            indent=2, ensure_ascii=False
        )

    @classmethod
    def from_json(cls, data: str) -> "CustodyChain":
        blocks_data = json.loads(data)
        chain = cls(blocks_data[0]["evidence_id"])
        chain.blocks = [CustodyBlock(**b) for b in blocks_data]
        return chain
```

### 3.3 Signing & Verification

```python
def _sign_block(block: CustodyBlock, private_key) -> str:
    data = block.serialize(include_signature=False)
    signature = private_key.sign(
        data,
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    return signature.hex()

def verify_block(block: CustodyBlock, public_key_pem: bytes) -> bool:
    public_key = serialization.load_pem_public_key(public_key_pem)
    data = block.serialize(include_signature=False)
    try:
        public_key.verify(
            bytes.fromhex(block.signature),
            data,
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
        return True
    except InvalidSignature:
        return False
```

### 3.4 Chain Verification

```python
def verify_chain(blocks: list[CustodyBlock],
                 public_keys: dict[str, bytes]) -> tuple[bool, list[str]]:
    errors = []

    for i, block in enumerate(blocks):
        # Verify structure
        if block.index != i:
            errors.append(f"Block {i}: index mismatch (expected {i}, got {block.index})")

        # Verify previous hash
        if i == 0:
            if block.previous_hash != "0" * 64:
                errors.append(f"Block 0: genesis previous_hash should be 64 zeros")
        else:
            computed_prev = blocks[i - 1].compute_hash()
            if block.previous_hash != computed_prev:
                errors.append(
                    f"Block {i}: previous_hash mismatch "
                    f"(expected {computed_prev}, got {block.previous_hash})"
                )

        # Verify signature
        actor_pub_key = public_keys.get(block.actor_id)
        if actor_pub_key is None:
            errors.append(f"Block {i}: no public key for actor {block.actor_id}")
        elif not verify_block(block, actor_pub_key):
            errors.append(f"Block {i}: signature invalid for {block.actor_id}")

        # Verify evidence_id is consistent
        if block.evidence_id != blocks[0].evidence_id:
            errors.append(
                f"Block {i}: evidence_id mismatch "
                f"({block.evidence_id} vs {blocks[0].evidence_id})"
            )

    return len(errors) == 0, errors
```

---

## 4. Action Types

| Action | Description | Required Signer |
|--------|-------------|-----------------|
| `EVIDENCE_CREATED` | Initial seizure/acquisition | First responder / tool |
| `EVIDENCE_TRANSFERRED` | Physical/digital transfer | Sender + receiver |
| `EVIDENCE_STORED` | Moved to evidence locker | Custodian |
| `EVIDENCE_ACCESSED` | Read/view by analyst | Analyst |
| `EVIDENCE_ANALYZED` | Tool run / forensic analysis | Analyst |
| `EVIDENCE_COPIED` | Duplicate for analysis | Analyst |
| `EVIDENCE_RETURNED` | Returned to owner | Custodian |
| `EVIDENCE_DESTROYED` | Secure deletion / physical destruction | Authorizer |
| `CHAIN_MERGED` | Sub-chain merged into main chain | Supervisor |
| `VERIFICATION_CHECK` | Periodic integrity check | System (automated) |

---

## 5. Integration with forensics-service

The existing `forensics-service` manages evidence lifecycle. Integration adds chain-of-custody as a wrapper:

```python
class ForensicsService:
    def acquire_evidence(self, path: str, actor_id: str) -> Evidence:
        # 1. Hash the evidence file
        data_hash = hash_file(path)

        # 2. Create evidence record (existing)
        evidence = Evidence(path=path, hash=data_hash)

        # 3. Create custody chain (new)
        chain = CustodyChain.create_genesis(
            evidence_id=evidence.id,
            actor_id=actor_id,
            actor_role="first_responder",
            data_hash=data_hash,
            metadata={"tool": "forensics-acquire v1.0", "source_path": path},
            private_key=get_private_key(actor_id),
        )

        # 4. Store chain alongside evidence
        evidence_store.save(f"chains/{evidence.id}.json", chain.to_json())

        return evidence

    def access_evidence(self, evidence_id: str, actor_id: str) -> EvidenceFile:
        evidence = evidence_store.load(evidence_id)
        chain = self.load_chain(evidence_id)

        # Verify chain integrity before access
        is_valid, errors = verify_chain(chain.blocks, get_all_public_keys())
        if not is_valid:
            raise ChainIntegrityError(errors)

        # Add access block
        new_hash = hash_file(evidence.current_path)  # re-hash to verify
        chain.add_block(
            action="EVIDENCE_ACCESSED",
            actor_id=actor_id,
            actor_role="analyst",
            data_hash=new_hash,
            metadata={"access_method": "api", "ip": get_client_ip()},
            private_key=get_private_key(actor_id),
        )

        evidence_store.save(f"chains/{evidence_id}.json", chain.to_json())

        return evidence.open()
```

### 5.1 API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/v1/forensics/{id}/chain` | GET | Return full custody chain |
| `/api/v1/forensics/{id}/chain/verify` | GET | Run verify_chain(), return result |
| `/api/v1/forensics/{id}/chain/export` | GET | Export chain as JSON for court |
| `/api/v1/forensics/{id}/chain/export/pdf` | GET | Human-readable PDF report |

---

## 6. Key Management

- Each authorized actor (investigator, analyst, supervisor) has an RSA-2048 key pair
- Public keys stored in a central key server (HSM-backed in production)
- Private keys stored on hardware tokens (YubiKey) or encrypted keystore
- Key revocation: `verify_chain()` accepts an optional `revoked_keys` parameter
- System-level keys for automated actions (e.g., `VERIFICATION_CHECK`)

```python
def verify_chain(blocks, public_keys, revoked_keys=None):
    # ... same as above but also check:
    if block.actor_id in (revoked_keys or {}):
        if block.timestamp > revoked_keys[block.actor_id]:
            errors.append(f"Block {i}: signed with revoked key for {block.actor_id}")
```

---

## 7. Verification Report

```python
def generate_verification_report(evidence_id: str) -> dict:
    chain = load_chain(evidence_id)
    is_valid, errors = verify_chain(chain.blocks, get_all_public_keys())

    return {
        "evidence_id": evidence_id,
        "verified": is_valid,
        "chain_length": len(chain.blocks),
        "errors": errors,
        "integrity_score": "PASS" if is_valid else "FAIL",
        "verified_at": now_iso(),
        "verifier": "system",
        "chain_summary": [
            {
                "index": b.index,
                "action": b.action,
                "actor": b.actor_id,
                "timestamp": b.timestamp,
                "data_hash_valid": b.data_hash == compute_current_data_hash(b.evidence_id),
            }
            for b in chain.blocks
        ]
    }
```

---

## 8. Evidence Integrity Checks

- **Periodic verification:** Cron job runs `verify_chain()` on all evidence items daily
- **On-demand verification:** Triggered before any evidence access
- **Tamper detection:** If `verify_chain()` fails, the evidence is quarantined and an alert is raised
- **Data hash verification:** `data_hash` in each block is compared against current file hash; mismatch indicates file tampering

---

## 9. Court Readiness

- Export chain as PDF with:
  - Full block list with signatures rendered as hex
  - Verification report signed by a "court officer" key
  - Chain of custody timeline visualization
  - Explanation of hash chain for non-technical readers
- Qualified for evidence admissibility under:
  - **Federal Rule of Evidence 901** (authentication)
  - **Daubert standard** (scientific validity)
  - **ISO 27037** (digital evidence handling)

---

## 10. Limitations

| Limitation | Explanation |
|------------|-------------|
| No distributed consensus | This is a hash chain, not a blockchain; there is no decentralized validation |
| Key compromise risk | If an actor's private key is compromised, blocks signed after compromise are untrustworthy |
| No smart contracts | All validation is off-chain in Python; no automatic enforcement |
| Scaling | Each evidence item maintains its own chain; not designed for high-throughput |

---

## 11. Open Questions

- Should we use a public blockchain anchor (e.g., timestamping on Bitcoin/Ethereum) for additional immutability?
- How to handle evidence that is split into multiple files (disk image + memory dump)?
- Should the chain include geographic GPS/proximity data for physical evidence?
