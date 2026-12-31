# AntLang Specification v0.1 (Draft RFC)

**Status:** Open Discussion Draft  
**Author:** Ivan Andrescov  
**License:** Apache-2.0

---

## 1. Scope & Non-Goals

**AntLang** defines a deterministic, cryptographically verifiable communication and admission layer for heterogeneous multi-model AI systems.

- **In Scope:**
  - Canonical wire envelope (`AntPacket`) for stateless agent-to-agent messaging.
  - Epistemic state tracking (`EXPANDING`, `HOLD`, `FALSE_RESOLUTION`, `RESOLVED`) inspired by Expanding Uncertainty Theory (EUT) and Layered Self-Regulation (LSR).
  - Linear pipeline typestate (`UNTRUSTED -> SANITIZED -> ORTHOGONALLY_VERIFIED -> ADMITTED`).
  - Asymmetric signing (`Ed25519`), optional authenticated payload encryption (`X25519 + HKDF-SHA256 + AES-256-GCM`), TTL expiration, and key revocation.
  - A total, non-Turing-complete declarative Policy DSL (`permit` / `forbid`).
- **Explicit Non-Goals:**
  - AntLang is **not** a general-purpose programming language or machine-code compiler.
  - AntLang is **not** a prompt-level syntax that LLMs must emit raw text in; LLM boundaries continue to use standard JSON Schema or target-language ASTs.
  - AntLang does **not** prove empirical truth of real-world statements; it proves that *governance, provenance, orthogonality, and admission invariants* were strictly enforced before any gated action occurs.

---

## 2. Canonical Wire Format

All signed payloads and attestations are serialized using deterministic canonical JSON (UTF-8, lexicographically sorted object keys, compact separators `","` and `":"`, no non-finite floats), compatible with RFC 8785 (JCS) semantics for standard JSON types.

### 2.1 `AgentIdentity`

| Field | Type | Description |
|---|---|---|
| `agent_id` | `string` | Unique identifier of the enclave/agent instance |
| `role` | `string` | Functional role (`PRODUCER`, `SANITIZER`, `VERIFIER`, `GATE`, `CONSUMER`) |
| `model_family` | `string` | Canonical model family tag (e.g., `"family_alpha"`, `"deterministic_ast"`) |
| `ed25519_pubkey_hex` | `string` | 32-byte Ed25519 public verification key (hex) |
| `x25519_pubkey_hex` | `string` | 32-byte X25519 public encryption key (hex) |

### 2.2 `AntPacket[Stage]`

| Field | Type | Description |
|---|---|---|
| `protocol_version` | `string` | `"antlang/0.1"` |
| `packet_id` | `string` | Unique message identifier |
| `producer_id` | `string` | `agent_id` of the originating producer |
| `producer_family` | `string` | `model_family` of the originating producer |
| `recipient_id` | `string` | Target agent or `"*"` for broadcast (non-encrypted) |
| `stage` | `enum` | `UNTRUSTED` \| `SANITIZED` \| `ORTHOGONALLY_VERIFIED` \| `ADMITTED` |
| `eut_state` | `enum` | `EXPANDING` \| `HOLD` \| `FALSE_RESOLUTION` \| `RESOLVED` |
| `created_at` | `float` | Unix timestamp (UTC seconds) |
| `ttl_seconds` | `float` | Strict time-to-live; packet is invalid once `now > created_at + ttl_seconds` |
| `payload` | `object` | Structured public/metadata payload (canonical JSON) |
| `encrypted_payload` | `EncryptedBlob \| null` | Optional E2E-encrypted confidential payload |
| `attestations` | `list[Attestation]` | Ordered chain of Ed25519-signed stage transitions |

---

## 3. Epistemic States & Linear Pipeline Typestate

### 3.1 Epistemic States (EUT)

- **`EXPANDING`:** Open investigation, candidate generation, or hypothesis formation. Cannot directly trigger gated actions.
- **`HOLD`:** Insufficient or conflicting evidence; requires additional orthogonal verification before resolution.
- **`FALSE_RESOLUTION`:** Detected unsupported certainty, policy violation, or contradiction; strictly forbidden from admission.
- **`RESOLVED`:** Required independent verification criteria are satisfied under the active policy contract.

### 3.2 Monotonic Stage Transitions

```text
UNTRUSTED  --[Sanitizer Ed25519]-->  SANITIZED  --[Orthogonal Verifier Ed25519]-->  ORTHOGONALLY_VERIFIED  --[Policy Engine]-->  ADMITTED
```

Skipping stages or mutating payload fields after signing invalidates the cryptographic attestation chain and causes immediate rejection.

---

## 4. Cross-Family Orthogonality Invariant

To mitigate shared blind spots and echo-chamber confirmation bias across homogeneous models, AntLang enforces a structural verification invariant:

```text
producer_family ∉ { a.signer_family | a ∈ packet.attestations, a.stage == "ORTHOGONALLY_VERIFIED" }
```

Any verification attestation signed by an agent whose `model_family` matches `packet.producer_family` triggers `same_family_verified == true`, which the default policy unconditionally forbids from admission.

---

## 5. Policy DSL Grammar (v0.1)

AntLang Policy DSL is intentionally **total and non-Turing-complete** (no recursion, no loops, no dynamic code execution):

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

### Evaluation Semantics (Deny-Overrides)
1. Evaluate all rules matching `action` against the verified packet context.
2. If **any** `forbid` rule matches → decision is **`DENY`** (regardless of `permit` rules).
3. Else if **at least one** `permit` rule matches → decision is **`ALLOW`**.
4. Else (default-deny / fail-closed) → decision is **`DENY`**.

Because every rule is a finite conjunction of primitive comparisons over bounded context fields, policy evaluation terminates in $O(R \cdot C)$ time and can be translated mechanically into SMT (`Z3`) formulas to prove global safety invariants (e.g., `∀p: p.eut_state != RESOLVED ⇒ deny(ADMIT, p)`).
