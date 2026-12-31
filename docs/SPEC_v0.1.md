# AntWire Specification v0.1.1 (Draft RFC)

**Status:** Open Discussion Draft  
**Author:** Ivan Andrescov  
**License:** Apache-2.0

---

## 1. Scope & Non-Goals

**AntWire** defines a deterministic, cryptographically verifiable wire protocol and total admission policy layer for heterogeneous multi-model AI systems.

- **In Scope:**
  - Canonical wire envelope (`AntPacket`) for stateless inter-model messaging (`protocol_version = "antwire/0.1"`).
  - Root-CA attested `AgentIdentity` certificates binding public keys to `(role, model_family, model_card_sha256)`.
  - Epistemic state tracking (`EXPANDING`, `HOLD`, `FALSE_RESOLUTION`, `RESOLVED`) grounded in Expanding Uncertainty Theory (EUT) and Layered Self-Regulation (LSR).
  - Role-bound monotonic pipeline stages (`UNTRUSTED -> SANITIZED -> ORTHOGONALLY_VERIFIED -> ADMITTED`) with mandatory `EvidenceCertificate` and mandatory `GATE` Ed25519 signature.
  - Cross-family AND source independence checks (`same_family_verified`, `shared_source_overlap`), TTL expiry, key revocation, and packet replay protection.
  - Total, decidable declarative Policy DSL (`permit` / `forbid`, linear $O(R \cdot C)$ termination).
- **Explicit Non-Goals (v0.1.1):**
  - AntWire is **not** a general-purpose programming language or machine-code compiler.
  - AntWire is **not** a prompt-level syntax that LLMs must generate raw text in.
  - AntWire does **not** prove empirical truth of real-world claims; it proves that governance, provenance, independence, and admission invariants were cryptographically enforced before any gated action.
  - Full receiver-side Forward Secrecy (FS) / Post-Compromise Security (PCS) is out of scope for v0.1.1 (see `docs/CRYPTO_AND_ENCRYPTION.md` for MLS RFC 9420 / HPKE RFC 9180 layering).

---

## 2. Canonical Wire Format

All signed payloads, certificates, and attestations are serialized using deterministic UTF-8 canonical JSON (lexicographically sorted keys, compact separators `","` / `":"`, rejecting `NaN`/`Infinity`), aligned with RFC 8785 (JCS) semantics for standard JSON types.

### 2.1 Root-Attested `AgentIdentity`

| Field | Type | Description |
|---|---|---|
| `agent_id` | `string` | Unique identifier of the enclave/agent |
| `role` | `enum` | `PRODUCER` \| `SANITIZER` \| `VERIFIER` \| `GATE` \| `CONSUMER` |
| `model_family` | `string` | Canonical model family tag attested by the deployment root |
| `model_card_sha256` | `string` | SHA-256 digest of the model card / artifact provenance metadata |
| `ed25519_pubkey_hex` | `string` | 32-byte Ed25519 public signing key (hex) |
| `x25519_pubkey_hex` | `string` | 32-byte X25519 public encryption key (hex) |
| `root_issuer_id` | `string` | Deployment Trust Root identifier |
| `root_signature_ed25519_hex` | `string` | Root-CA Ed25519 signature over all identity fields above |

### 2.2 `EvidenceCertificate` (Mandatory on `VERIFY`)

| Field | Type | Description |
|---|---|---|
| `method` | `string` | Verification method (e.g., `"isolated_sandbox_exec"`, `"independent_llm_audit"`) |
| `oracle_version` | `string` | Version identifier of the verification engine/model |
| `evidence_digest_sha256` | `string` | SHA-256 digest of the verification transcript/execution proof |
| `source_ids` | `list[string]` | Non-empty list of independent source/oracle identifiers consulted |
| `limitations` | `string` | Explicit scope limits or assumptions |

### 2.3 Role-Bound Monotonic Transitions

```text
UNTRUSTED [PRODUCER]
   --> SANITIZED [SANITIZER]
   --> ORTHOGONALLY_VERIFIED [VERIFIER + EvidenceCertificate]
   --> ADMITTED [GATE + Replay Check + Total Policy DSL]
```

Every transition checks BOTH the signer's Ed25519 signature AND that the signer's Root-attested `role` matches the required stage role.

---

## 3. Independence Invariants

1. **Cross-Family Orthogonality:** `producer_family` MUST NOT appear among the Root-attested `signer_family` values of `VERIFIER` attestations (`same_family_verified == false`).
2. **Source Independence:** `source_ids` cited by any verifier MUST NOT overlap with `producer_source_ids` or with another verifier's `source_ids` (`shared_source_overlap == false`), preventing single-source echo chambers from masquerading as independent confirmations.

---

## 4. Policy DSL Grammar & Decidability

AntWire Policy DSL is inspired by **AWS Cedar (CNCF)** — **total, decidable, non-Turing-complete** (no recursion, no loops, guaranteed termination in linear $O(R \cdot C)$ time where $R$ is rule count and $C$ is clauses per rule):

```ebnf
policy     := { statement } ;
statement  := effect action "when" condition ";" ;
effect     := "permit" | "forbid" ;
action     := "READ" | "SANITIZE" | "VERIFY" | "ADMIT" | "ACT_IRREVERSIBLE" ;
condition  := clause { "and" clause } ;
clause     := field op literal ;
op         := "==" | "!=" | ">=" | "<=" | ">" | "<" ;
literal    := STRING | NUMBER | "true" | "false" ;
```

**Evaluation semantics (Deny-Overrides, Fail-Closed):**
1. If any matching `forbid` rule triggers → **`DENY`**.
2. Else if at least one matching `permit` rule triggers → **`ALLOW`**.
3. Else → **`DENY`** (default fail-closed).
