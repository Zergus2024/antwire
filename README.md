# AntWire — The Communication Fabric for Multi-Agent Intelligence

**AntWire (`v0.1.1` — Open RFC & Reference Prototype)** is an open **Epistemic Wire Protocol & Total Policy DSL** enabling cryptographically attested, end-to-end encrypted, verifiable communication between heterogeneous AI models, deterministic tools, services, and sensors.

> **One-line positioning:** *FIPA epistemic semantics + Root-attested enclave cryptography + Cedar-style total admission policy with cross-family & source independence.*  
> **Status:** Open discussion RFC & Phase-0 Python reference implementation (`Apache-2.0`).  
> **Author:** Ivan Andrescov  
> **Conceptual Foundations:** Expanding Uncertainty Theory (EUT) and Layered Self-Regulation (LSR).

---

## Why AntWire?

Most multi-agent AI systems coordinate models by passing **unbounded, unsigned free-text chat transcripts** (`messages = [{"role": "system", ...}, {"role": "user", ...}]`) from one model to another. That creates four structural weaknesses:

1. **No Root-attested provenance:** A plain text claim (`"All tests passed, urgent!"`) or an unsigned SHA-256 hash cannot prove *which* enclave or model family actually produced or verified a payload.
2. **No confidentiality between specialized agents:** Intermediate routers, log collectors, or untrusted workers see every payload in plaintext.
3. **Echo chambers & shared blind spots:** Nothing prevents a model from having its own output rubber-stamped by another instance of the exact same model family or from citing the exact same source twice as "independent" evidence.
4. **Prompt-injection & rhetorical drift:** Mixing natural-language reasoning history with control metadata lets untrusted payloads hijack downstream models.

**AntWire** is **not** a general-purpose programming language or compiler, and **not** a custom text syntax for LLMs to write by hand. It is a **typed wire protocol, cryptographic envelope, and total decidable Policy DSL** that sits *between* AI models (wrapping standard JSON/AST outputs at the model boundary).

---

## Core Design Pillars (v0.1.1)

| Pillar | Mechanism in AntWire v0.1.1 | Security / Engineering Role |
|---|---|---|
| **1. Stateless Typed Envelopes** | Immutable canonical JSON (`AntPacket[Stage]`) with TTL + replay guard | Removes unbounded free-text chat history and blocks duplicate admission replays |
| **2. Root-Attested Enclave Identity** | `RootAuthority` signs `AgentIdentity` (`pubkey + role + model_family + model_card_sha256`) | Prevents workers from self-declaring privileged roles (`GATE`/`VERIFIER`) or spoofing model families |
| **3. Role-Bound Ed25519 Transitions** | Strict role check per stage + mandatory `EvidenceCertificate` + mandatory `GATE` signature | Eliminates bare self-declared `RESOLVED` claims and unsigned admissions |
| **4. End-to-End Payload Encryption** | **X25519 (ephemeral-static) + HKDF-SHA256 + AES-256-GCM** with routing AAD | Confidential payloads remain opaque to relays/auditors *(see honest FS/PCS boundary in `docs/CRYPTO_AND_ENCRYPTION.md`)* |
| **5. Family & Source Independence** | Structural invariants: `same_family_verified == false` and `shared_source_overlap == false` | Blocks same-family echo chambers and single-source double counting |
| **6. Total Policy DSL** | Loop-free `permit` / `forbid` rules (`forbid` overrides `permit`), **linear $O(R \cdot C)$ termination** | Decidable, fail-closed admission rules ready for future SMT/Z3 verification |
| **7. Tamper-Evident Traceability** | Hash-chained, Ed25519-signed `TraceSpan` JSONL export (`InterModelTracer`) | Privacy-preserving audit trail aligned with EU AI Act Art. 12 / Art. 14 readiness |

---

## Prior Art & Ecosystem Positioning

AntWire complements — rather than replaces — existing agent transport, tool, identity, and policy standards:

| Prior Art / Standard | What It Solves | What AntWire Adds on Top |
|---|---|---|
| **A2A** (Linux Foundation) | Agent Cards, task delegation, streaming | Content-agnostic; AntWire adds epistemic typestate (`EUT`), `EvidenceCertificate`, and orthogonality-gated admission |
| **MCP** (Model Context Protocol) | Standardized access to tools & external context | AntWire governs whether tool/model outputs are admissible downstream |
| **ANP** (W3C CG) & **AGNTCY SLIM** | DID identity (`did:wba`) & **MLS** group E2E encryption | Transport security without epistemic typestate or cross-family verification gates |
| **AWP** (Agent Web / Agent Witness Protocol) | Web agent manifests & action receipts | AntWire focuses on inter-model epistemic transitions and independence checks before admission |
| **FIPA-ACL / KQML** | Classic agent performatives & mental-state semantics | Historically lacked verifiable sincerity; AntWire replaces self-report with signed `EvidenceCertificate` + policy gates |
| **AWS Cedar** (CNCF) | Decidable `permit`/`forbid` authorization DSL | Direct inspiration for AntWire's policy semantics; AntWire adds epistemic & orthogonality predicates |
| **SPIFFE / in-toto / W3C Trace Context** | Workload identity, supply-chain attestations, trace spans | Natural production backing layers for AntWire's `RootAuthority`, `EvidenceCertificate`, and `InterModelTracer` |

---

## Hypothetical Efficiency & Speedup *(Unverified — Pending Benchmarks)*

> **Important disclaimer:** All token-saving and end-to-end speedup projections below are **working hypotheses**, not yet confirmed production benchmarks. See [docs/BENCHMARK_PLAN.md](docs/BENCHMARK_PLAN.md) and [benchmarks/run_ollama_abc_benchmark.py](benchmarks/run_ollama_abc_benchmark.py).

- **GPU compute reality:** Model inference dominates wall-clock latency; AntWire's Ed25519 + X25519/AES-256-GCM + Policy DSL checks add only a couple milliseconds per packet.
- **Where projected end-to-end gains (hypothesized 2×–4×) may come from:**
  1. **Projected 60–85% token reduction vs. multi-turn free-text debate:** Agents pass compact typed packets and digests instead of verbose chat histories.
  2. **Sub-millisecond fail-fast gating before GPU dispatch:** Forged, expired, replayed, `HOLD`/`FALSE_RESOLUTION`, or same-family/shared-source packets are rejected before invoking downstream LLMs.
  3. **Zero wasted runs from silent schema drift:** Strict typestate and role transitions fail loudly and immediately.

---

## Quickstart

```bash
pip install -e .
python -m unittest discover -s tests -v
python examples/demo_inter_model_bus.py
```

---

## Documentation & Roadmap

- [docs/ARCHITECTURE_v0.1.md](docs/ARCHITECTURE_v0.1.md) — 5-layer Communication Fabric model, ecosystem integration map (`A2A`, `MCP`, `SPIFFE`, `W3C Trace Context`), and delivery plan.
- [docs/SPEC_v0.1.md](docs/SPEC_v0.1.md) — Canonical wire schema, EUT typestate, `EvidenceCertificate`, orthogonality & source independence, Policy DSL EBNF.
- [docs/CRYPTO_AND_ENCRYPTION.md](docs/CRYPTO_AND_ENCRYPTION.md) — Threat model, `RootAuthority`, Ed25519 attestation, ephemeral-static X25519/AES-256-GCM (plus explicit FS/PCS & MLS/HPKE notes).
- [docs/TRACEABILITY_EU_AI_ACT.md](docs/TRACEABILITY_EU_AI_ACT.md) — Signed `TraceSpan` JSONL export and EU AI Act Art. 12 / Art. 14 readiness notes.
- [docs/BENCHMARK_PLAN.md](docs/BENCHMARK_PLAN.md) — Open A/B/C benchmark protocol & falsification criteria.
- [examples/demo_inter_model_bus.py](examples/demo_inter_model_bus.py) — End-to-end runnable multi-model bus demo.

### Planned Roadmap
- **v0.1.1 (Current):** Hardened Python reference protocol (Root-CA attested identities, role-bound transitions, mandatory `EvidenceCertificate` & `GATE` signature, source independence, replay guard, EU AI Act tracer).
- **v0.2 (Next):** Task Lifecycle (`CREATED -> REVIEW -> COMPLETED` orthogonal to EUT state), AgentCard capability discovery, verifiable Context References, full Evidence Independence Graph, and `A2A` / `MCP` / `OpenAI Agents SDK` drop-in connectors.
- **v0.3+ (Future):** Optional Rust core (`PyO3`), MLS/HPKE transport wrapper for full receiver-side FS/PCS, and automated `Z3` SMT policy verification.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
