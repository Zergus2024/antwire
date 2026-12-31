# AntWire Inter-Model Traceability & EU AI Act Readiness (Technical Notes)

> **Legal disclaimer:** AntWire provides *technical engineering primitives* (structured logging, tamper-evident hash chains, Root-attested asymmetric signatures, and policy decision records). Using AntWire alone does **not** constitute legal certification or full compliance with the EU AI Act; legal compliance remains the responsibility of system providers and deployers.

---

## Why Traceability Matters for Multi-Model AI Systems

When an enterprise deploys multiple interacting AI models (e.g., planner, code generator, verifier, action executor), auditors and regulators ask concrete questions:

1. **Which model produced this claim or plan, and when?**
2. **Was it independently verified by a distinct model family or deterministic tool before execution?**
3. **Which policy rule permitted or blocked the transition?**
4. **Can we prove the audit log was not edited after an incident — without leaking encrypted customer secrets into plaintext logs?**

---

## Mapping AntLang Primitives to Technical Audit Requirements

| Governance Area | Relevant EU AI Act Concept | AntWire Technical Primitive |
|---|---|---|
| **Automatic Record-Keeping** | Article 12 (Logging of events across lifecycle) | `InterModelTracer` emits deterministic `TraceSpan` JSONL records with `trace_id`, `parent_span_id`, UTC timestamp, actor IDs, model families, epistemic state, and policy decision reason |
| **Tamper-Evident Provenance** | Post-market monitoring & incident forensics | SHA-256 hash-chained spans + **Ed25519** auditor signatures (`verify_trace()`) detect deletion, reordering, or retroactive editing |
| **Privacy-Preserving Audit** | Confidentiality / GDPR alignment | `TraceSpan` records `core_digest_sha256` and `encrypted_confidential_payload=true`, keeping **X25519 + AES-256-GCM** customer payloads opaque to log collectors |
| **Human Oversight & Stop Gates** | Article 14 (Human oversight & intervention) | Epistemic states (`HOLD`, `FALSE_RESOLUTION`) and `ACT_IRREVERSIBLE` policy rules enforce fail-closed escalation before irreversible actions |

---

## Usage Example

```python
from antwire import InterModelTracer

tracer = InterModelTracer(trace_id="trace-2026-001", auditor=gate_enclave)
s1 = tracer.record(pkt_sanitized, event_type="SANITIZED", decision="ALLOW")
s2 = tracer.record(pkt_admitted, event_type="ADMIT", decision="ALLOW", policy_reason="allowed_by_permit", parent_span_id=s1.span_id)

assert tracer.verify_trace(registry)
jsonl_audit_export = tracer.export_jsonl()
```
