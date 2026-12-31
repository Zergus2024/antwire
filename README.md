# AntLang (v0.1 — Open RFC & Reference Prototype)

**AntLang** is an open specification and reference runtime for **cryptographically attested, end-to-end encrypted, epistemic-typed communication between AI models**.

> **Status:** Open discussion RFC & Phase-0 Python reference implementation (Apache-2.0).  
> **Author:** Ivan Andrescov  
> **Conceptual Foundations:** Expanding Uncertainty Theory (EUT) and Layered Self-Regulation (LSR).

---

## Why AntLang?

Most multi-agent AI systems coordinate models by passing **unbounded, unsigned free-text chat transcripts** (`messages = [{"role": "system", ...}, {"role": "user", ...}]`) from one model to another. That creates four structural weaknesses:

1. **No cryptographic provenance:** A plain text claim (`"All tests passed, urgent!"`) or an unsigned hash cannot prove *which* agent or verifier actually produced or checked a payload.
2. **No confidentiality between specialized agents:** Intermediate routers, logs, or untrusted workers see every payload in plaintext.
3. **Self-certification blind spots:** Nothing prevents an agent from having its own output Rubber-Stamped by another instance of the exact same model family.
4. **Prompt-injection & rhetorical drift:** Mixing natural-language reasoning history with control metadata allows untrusted payloads to hijack downstream models.

**AntLang takes a different approach.** It is **not** a new general-purpose systems compiler, and it is **not** a custom text syntax that LLMs are asked to write by hand. Instead, AntLang is a **typed wire protocol, cryptographic envelope, and total decidable policy DSL** that sits *between* AI models (wrapping standard JSON/AST outputs at the model boundary).

---

## Core Design Pillars

| Pillar | Mechanism in AntLang v0.1 | Security / Engineering Role |
|---|---|---|
| **1. Stateless Typed Envelopes** | Immutable canonical JSON (`AntPacket[Stage]`) with TTL | Removes multi-turn free-text chat history and rhetorical pressure between agents |
| **2. Asymmetric Attestation** | **Ed25519** enclave signatures + public-key registry + key revocation | Workers hold only public keys and **cannot forge** verifier or gate attestations |
| **3. End-to-End Payload Encryption** | **X25519 ECDH + HKDF-SHA256 + AES-256-GCM** (with packet metadata bound as AAD) | Confidential payloads remain unreadable to untrusted relays/buses and tamper-evident |
| **4. Cross-Family Orthogonality** | Structural invariant: `producer_family not in verifier_families` | Prevents same-family echo chambers and shared blind-spot self-certification |
| **5. Epistemic Typestate (EUT/LSR)** | `EXPANDING`, `HOLD`, `FALSE_RESOLUTION`, `RESOLVED` + linear pipeline stages | Separates open exploration from gated admission (`reasoning unrestricted, action gated`) |
| **6. Total Policy DSL** | Loop-free `permit` / `forbid` rules (`forbid` always overrides `permit`) | Guaranteed $O(1)$ termination per rule; designed for future SMT/Z3 formal proofs |
| **7. Signed Inter-Model Traceability** | Hash-chained, Ed25519-signed `TraceSpan` JSONL export (`InterModelTracer`) | Privacy-preserving audit trail (keeps E2E payloads encrypted) designed for EU AI Act Art. 12 logging readiness |

---

## Hypothetical Efficiency & Speedup *(Unverified — Pending Benchmarks)*

> **Important disclaimer:** All performance, token-saving, and throughput projections below are **working hypotheses**, not yet measured production benchmarks. We plan to evaluate them empirically in upcoming open A/B/C tests (see [docs/BENCHMARK_PLAN.md](docs/BENCHMARK_PLAN.md)).

- **GPU compute reality:** In any LLM pipeline, model inference accounts for the vast majority of wall-clock latency, whereas cryptographic signing, encryption, and policy checks add sub-millisecond overhead. Replacing JSON/Python orchestration with a faster runtime does **not** magically speed up GPU matrix multiplications.
- **Where real end-to-end speedup (hypothesized 2×–4×) may come from:**
  1. **Projected 60–85% token reduction vs. free-text multi-turn debate:** Agents exchange compact typed payloads and digests instead of verbose natural-language transcripts and repeated conversation histories.
  2. **Microsecond fail-fast gating before GPU dispatch:** Packets with invalid signatures, expired TTLs, revoked keys, `HOLD`/`FALSE_RESOLUTION` states, or same-family self-verification are rejected in microseconds *before* invoking downstream LLM inference.
  3. **Zero wasted runs from silent schema drift:** Strict typed transitions catch malformed inter-agent payloads immediately rather than silently corrupting multi-step pipelines.

---

## Quickstart

```bash
pip install -e .
python -m unittest discover -s tests -v
python examples/demo_inter_model_bus.py
```

### Minimal Example (Signed + E2E Encrypted Inter-Model Packet)

```python
from antlang import (
    AntBus,
    AgentKeyRegistry,
    EnclaveKeyPair,
    EutState,
    PolicyEngine,
    DEFAULT_POLICY_DSL,
    encrypt_payload,
    decrypt_payload,
)

# 1. Each model enclave holds private Ed25519 (signing) + X25519 (encryption) keys
registry = AgentKeyRegistry()
producer = EnclaveKeyPair.generate("agent_producer_a", role="PRODUCER", model_family="family_alpha")
verifier = EnclaveKeyPair.generate("agent_verifier_b", role="VERIFIER", model_family="family_beta")
consumer = EnclaveKeyPair.generate("agent_consumer_c", role="CONSUMER", model_family="family_gamma")

for agent in (producer, verifier, consumer):
    registry.register(agent.public_identity())

bus = AntBus(registry=registry, policy=PolicyEngine.from_dsl(DEFAULT_POLICY_DSL))

# 2. Encrypt confidential payload specifically for Consumer (X25519 + HKDF-SHA256 + AES-256-GCM)
encrypted = encrypt_payload(
    plaintext=b'{"formula": "E = mc^2", "source": "verified_ref"}',
    recipient_x25519_pub=consumer.x25519_public_bytes(),
    aad=b"pkt-001|agent_producer_a|agent_consumer_c",
)

# 3. Producer creates an EXPANDING packet -> orthogonal Verifier attests RESOLVED -> Policy admits
pkt = bus.create_packet(
    packet_id="pkt-001",
    producer=producer,
    recipient_id=consumer.agent_id,
    payload={"digest": encrypted.ciphertext_sha256},
    encrypted_payload=encrypted,
)
sanitized = bus.sanitize(pkt, sanitizer=verifier)
verified = bus.verify(sanitized, verifier=verifier, eut_state=EutState.RESOLVED)
admitted = bus.admit(verified)

# 4. Only the intended Consumer can decrypt the confidential payload
plaintext = decrypt_payload(
    admitted.encrypted_payload,
    recipient_x25519_priv=consumer.x25519_private_key,
    aad=b"pkt-001|agent_producer_a|agent_consumer_c",
)
```

---

## Policy DSL Preview

AntLang includes a small, **non-Turing-complete** policy language (`forbid` always overrides `permit`, guaranteed termination):

```text
# Default AntLang v0.1 Admission Policy
permit ADMIT when stage == "ORTHOGONALLY_VERIFIED" and eut_state == "RESOLVED" and verifier_count >= 1;
forbid ADMIT when same_family_verified == true;
forbid ADMIT when expired == true;
forbid ADMIT when any_signer_revoked == true;
forbid ADMIT when eut_state == "EXPANDING";
forbid ADMIT when eut_state == "HOLD";
forbid ADMIT when eut_state == "FALSE_RESOLUTION";
```

---

## Documentation & Roadmap

- [docs/SPEC_v0.1.md](docs/SPEC_v0.1.md) — Wire format, typestate machine, orthogonality invariant, and Policy DSL grammar.
- [docs/CRYPTO_AND_ENCRYPTION.md](docs/CRYPTO_AND_ENCRYPTION.md) — Threat model, Ed25519 attestation, X25519 + AES-256-GCM E2E encryption, and hash-chained audit ledger.
- [docs/TRACEABILITY_EU_AI_ACT.md](docs/TRACEABILITY_EU_AI_ACT.md) — Privacy-preserving inter-model `TraceSpan` export and EU AI Act Art. 12 / Art. 14 technical readiness notes.
- [docs/BENCHMARK_PLAN.md](docs/BENCHMARK_PLAN.md) — Planned open A/B/C benchmarks (Free-Text Chat vs. Unsigned Stateless JSON vs. AntLang v0.1).
- [examples/demo_inter_model_bus.py](examples/demo_inter_model_bus.py) — Runnable multi-model demonstration (valid flow + forgery rejection + same-family rejection + E2E decryption).

### Planned Evolution
- **Phase 0 (Current):** Pure-Python reference protocol + Ed25519/X25519/AES-GCM crypto + total Policy DSL + test suite.
- **Phase 1 (Next):** Open A/B/C efficiency and security benchmarks across heterogeneous LLM families (`docs/BENCHMARK_PLAN.md`).
- **Phase 2 (Future):** Optional Rust core (`PyO3` + `ed25519-dalek` + `x25519-dalek` + `aes-gcm`) and automated SMT (`Z3`) invariant verification for AntLang policies.

---

## Contributing & Open Discussion

Feedback, critiques of the threat model, protocol edge cases, and formal verification ideas are very welcome via GitHub Issues and Discussions.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
