# AntWire Architecture Specification v0.1 (Communication Fabric)

**Tagline:** *The Communication Fabric for Multi-Agent Intelligence*  
**Status:** Open Discussion RFC (`Apache-2.0`)  
**Author:** Ivan Andrescov

---

## 1. Architectural Thesis

Modern multi-agent AI systems rarely consist of a single homogeneous model. Real deployments mix heterogeneous LLMs, deterministic validators, execution sandboxes, enterprise services, and external sensors across local and distributed hosts.

**AntWire** is designed as the **epistemic communication fabric** connecting these heterogeneous participants—not as a competing replacement for tool or agent-discovery standards, but as the verifiable trust, routing, and admission bus binding them together:

| Existing Standard / Layer | Role in the AntWire Ecosystem |
|---|---|
| **A2A** (Linux Foundation) | Agent discovery, Agent Cards, and task delegation |
| **MCP** (Model Context Protocol) | Standardized access to external tools and context resources |
| **CloudEvents** | Transport-neutral event envelope mapping |
| **SPIFFE / SPIRE** | Production workload identity backing `RootAuthority` |
| **W3C Trace Context** | Distributed `trace_id` / `span_id` correlation backing `InterModelTracer` |
| **MLS (RFC 9420) / HPKE (RFC 9180)** | Optional transport-layer group/forward-secret encryption wrapper |
| **AntWire Core & Policy DSL** | Epistemic typestate (`EUT`), Root-attested Ed25519 provenance, `EvidenceCertificate`, cross-family & source independence, and fail-closed admission |

---

## 2. Five-Layer Logical Model

This is a **logical separation of concerns**—implementations adopt layers incrementally rather than building all five at once:

```text
+-----------------------------------------------------------------------+
| L5 — Coordination & Collective Intelligence                           |
|      Heterogeneous Producers, Verifiers, Consumers, Delegation        |
+-----------------------------------------------------------------------+
| L4 — Governance, Trust & Epistemic Admissibility (EUT / LSR)          |
|      RootAuthority · EvidenceCertificate · Independence · Policy DSL  |
+-----------------------------------------------------------------------+
| L3 — Semantic Envelopes & Verifiable Context                          |
|      AntPacket[Stage] · Epistemic States · Context Refs (v0.2)        |
+-----------------------------------------------------------------------+
| L2 — Transport, Encryption & Auditability                             |
|      Canonical JSON (JCS) · Ed25519 · X25519/AES-256-GCM · TraceSpan  |
+-----------------------------------------------------------------------+
| L1 — Runtime & Connectors                                             |
|      Python (v0.1) · Rust/PyO3 (v0.3) · Ollama · A2A · MCP · Sensors  |
+-----------------------------------------------------------------------+
```

### Design Invariants Across All Layers
1. **Model-agnostic:** Any model family (open weights or hosted APIs), deterministic program, or sensor interacts through the exact same `AntPacket` contract.
2. **Transport-agnostic:** The same canonical packet and Ed25519 attestation chain work identically over in-process calls, local IPC, LAN HTTP/gRPC, or WAN relays.
3. **Zero-trust by default:** A valid cryptographic signature proves *who* emitted a statement under a Root-attested role, **never** that the statement is empirically true.
4. **Decidable governance plane:** Admission policies stay strictly total and loop-free (linear $O(R \cdot C)$ termination)—no Turing-complete scripts inside the trust gate.

---

## 3. Incremental Delivery Plan

- **v0.1.1 (Implemented & Tested):** L2 + L4 foundation in pure Python (`RootAuthority`, `AgentKeyRegistry`, `AntPacket[Stage]`, `EvidenceCertificate`, `AntBus`, `PolicyEngine`, `X25519/AES-256-GCM`, `SignedHashChainLedger`, `InterModelTracer`).
- **v0.2 (Next):** L3 + L1 expansion—Task Lifecycle (decoupled from EUT state), signed `AgentCard` capability discovery, verifiable Context References, Evidence Independence Graph, and drop-in connectors (`Ollama`, `A2A`, `MCP`, `OpenAI Agents SDK`).
- **v0.3+ (Future):** Optional `Rust + PyO3` core, MLS/HPKE transport wrapper for full receiver-side FS/PCS, and automated `Z3` SMT policy verification.
