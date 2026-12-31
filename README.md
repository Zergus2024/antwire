# AntWire — The Communication Fabric for Multi-Agent Intelligence

**AntWire (`v0.1.1` — Open RFC & Reference Prototype)** is an open **Epistemic Wire Protocol & Total Policy DSL** enabling Root-CA authenticated, end-to-end encrypted, verifiable communication between heterogeneous AI models, deterministic tools, services, and sensors.

> **One-line positioning:** *FIPA-inspired epistemic semantics + Root-CA identity & Ed25519 attestation + Cedar-inspired total admission policy with cross-family and evidence-source independence controls.*  
> **Name etymology (`Ant` + `Wire`):** Inspired by an anthill where **thousands of specialized agents across distinct roles** coordinate continuously — every agent needs an **authenticated, role-isolated, end-to-end encrypted channel** (`Ed25519` + `X25519/AES-256-GCM`), otherwise spoofing or cross-role eavesdropping plunges the system into chaos and leaves the central coordinator starved of verified inputs or exposed to corrupted signals. **`Wire`** is that cryptographic communication fabric and tamper-evident audit layer *(hardware TEE remote attestation and external Witness head-hash checkpointing remain explicit production extensions; the built-in regex/Unicode sanitizer is a deterministic obfuscation pre-filter, not semantic prompt-injection immunity)*.  
> **Status:** Open discussion RFC & Phase-0 Python reference implementation (`Apache-2.0`).  
> **Author:** Ivan Andrescov  
> **Conceptual Foundations:** Expanding Uncertainty Theory (EUT) and Layered Self-Regulation (LSR).

---

## Why AntWire?

Most multi-agent AI systems coordinate models by passing **unbounded, unsigned free-text chat transcripts** (`messages = [{"role": "system", ...}, {"role": "user", ...}]`) from one model to another. That creates five structural weaknesses:

1. **No Root-CA attested provenance:** A plain text claim (`"All tests passed, urgent!"`) or an unsigned SHA-256 hash cannot prove *which* registered agent or model family actually produced or verified a payload.
2. **No confidentiality between specialized agents:** Intermediate routers, log collectors, or untrusted workers see every payload in plaintext.
3. **Echo chambers & shared blind spots:** Nothing prevents a model from having its own output rubber-stamped by another instance of the exact same model family or from citing the exact same source twice as "independent" evidence.
4. **Prompt-injection & rhetorical drift:** Mixing natural-language reasoning history with control metadata lets untrusted payloads hijack downstream models.
5. **Control-plane & harness drift:** Even with encrypted transport, a compromised router or tool server can replay old packets, skip verification stages, or silently swap tool manifests without explicit state-transition authorization and tamper-evident logging.

**AntWire** is **not** a general-purpose programming language or compiler, and **not** a custom text syntax for LLMs to write by hand. It is a **typed wire protocol, cryptographic envelope, and total decidable Policy DSL** that sits *between* AI models (wrapping standard JSON/AST outputs at the model boundary).

---

## Core Design Pillars (v0.1.1)

| Pillar | Mechanism in AntWire v0.1.1 | Security / Engineering Role |
|---|---|---|
| **1. Stateless Typed Envelopes** | Immutable canonical JSON (`AntPacket[Stage]`) with TTL + stateful Gate replay guard | Removes unbounded free-text chat history and blocks duplicate admission replays |
| **2. Root-CA Authenticated Identity** | `RootAuthority` signs `AgentIdentity` (`pubkey + role + model_family + model_card_sha256`) | Prevents workers from self-declaring privileged roles (`GATE`/`VERIFIER`) or spoofing model families *(software Root CA in v0.1.1; hardware TEE optional in prod)* |
| **3. Role-Bound Ed25519 Transitions** | Strict role check per stage + mandatory `EvidenceCertificate` + mandatory `GATE` signature | Eliminates bare self-declared `RESOLVED` claims and unsigned admissions |
| **4. End-to-End Payload Encryption** | **X25519 (ephemeral-static) + HKDF-SHA256 + AES-256-GCM** with routing AAD | Confidential payloads remain opaque to relays/auditors *(see honest FS/PCS boundary in `docs/CRYPTO_AND_ENCRYPTION.md`)* |
| **5. Family & Source Independence** | Structural invariants: `same_family_verified == false` and `shared_source_overlap == false` | Blocks same-family echo chambers and single-source double counting |
| **6. Total Policy DSL** | Loop-free `permit` / `forbid` rules (`forbid` overrides `permit`), **linear $O(R \cdot C)$ termination** | Decidable, fail-closed admission rules ready for future SMT/Z3 verification |
| **7. Tamper-Evident Traceability** | Hash-chained, Ed25519-signed `TraceSpan` JSONL export (`InterModelTracer`) | Privacy-preserving, EU AI Act-oriented audit trail *(technical logging primitive; not legal compliance certification)* |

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

## Measured Efficiency & Security *(First Live Ollama A/B/C Benchmark)*

> **Live CPU benchmark completed on hardened `AntWire v0.1.1` (`qwen2.5:1.5b` producer + `olmo3-direct:latest` orthogonal verifier, `N=24` clean + `16` Byzantine probes, `mock=False`, `2/2` replications):** see full report, real 40-span signed EU AI Act JSONL trace, and honest caveats in [benchmarks/RESULTS_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/benchmarks/RESULTS_v0.1.md).

- **Tokens (`Arm C` vs `Arm A` 3-turn free-text chat):** **`35,338 → 9,354` (`−73.53%`)** vs capped Arm A, and **`42,567 → 9,354` (`−78.03%`, `4.78×` fewer tokens/correct)** vs the **Matched-Accuracy Arm A control** (`400/512/320` generous turn budgets: `20/24 = 83.3%` clean correct vs Arm C `21/24 = 87.5%`, with `t15` regressing during Round-3 chat revision!)
- **Wall-clock LLM speedup (`Arm A` / `Arm C`):** **`4.68×`** vs capped Arm A (`1,334.4 s → 285.3 s`) and **`3.92×`** vs Matched-Accuracy Arm A (`1,119.3 s` clean-only `→ 285.3 s` incl. 16 Byzantine probes), plus `−5.6%` LLM time vs unsigned stateless JSON (`Arm B`) via pre-LLM fail-fast rejection of control injections.
- **Cryptographic + policy + EU AI Act trace overhead:** **`2.093 ms/packet`** (`0.03%` of total LLM time); **`10,000`-packet CPU stress test:** **`287.0 pkts/s`**, **`p50 = 3.43 ms`**, **`p99 = 4.71 ms`**, `44.73 MB` peak memory, `40,000` ledger entries + `10,000` trace spans verified in `2.23 s`.
- **Byzantine admission (`FAR`, `N=16`):** **`0 / 16 (0.0%, 95% CI [0.0%, 19.4%])`** vs. **`8 / 16 (50.0%)`** in Arms A & B (**exact McNemar `p = 0.0078`** across forged certs, same-family, shared-source, and replay attacks; text-only probes tied `0/8` on `olmo3-direct` — reported transparently in `RESULTS_v0.1.md`).
- **Real signed trace (`40` spans):** [antwire_v011_eu_trace_ollama.jsonl](https://github.com/Zergus2024/antwire/blob/main/benchmarks/results/antwire_v011_eu_trace_ollama.jsonl) — drag & drop directly into [visualizer/antwire_visualizer.html](https://github.com/Zergus2024/antwire/blob/main/visualizer/antwire_visualizer.html)!
- **4-Way Format Ablation (`Pretty JSON` vs `Compact JSON` vs `XML` vs `TOON_GateOwned`, live Ollama on `qwen2.5:1.5b` + `olmo3-direct`):** see [benchmarks/FORMAT_RESULTS_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/benchmarks/FORMAT_RESULTS_v0.1.md).
  - **Single verdict packet (`N=12`):** **Compact JSON** strictly wins (`−3.5%` to `−4.3%` fewer tokens than TOON; `12/12` on both models vs `10/12` for TOON on `olmo3-direct`).
  - **40-row uniform table (`N=16`):** Compact JSON alone cuts `−37.8%` to `−39.6%` tokens vs Pretty JSON with near-zero accuracy drop (`12/16` and `15/16`). Opt-in TOON cuts an *additional* **`−42.2%` to `−45.6%`** tokens (`−64.1%` to `−67.2%` vs Pretty JSON; `1.38×–1.50×` faster CPU prefill; `10/10` silent omissions caught by Gate-owned `[N]`), **at a −12.5 pp (`qwen2.5:1.5b`) to −25.0 pp (`olmo3-direct`) exact-retrieval accuracy trade-off** — therefore **Compact Canonical JSON** remains AntWire's default and TOON stays strictly opt-in.
- **Stagnation, Orthogonal Handoff & 7B-Alone Control (`FeedbackCatchGuard`, live Ollama `N=24` tasks, `max_rounds=5`):** see [benchmarks/FEEDBACK_CATCH_RESULTS_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/benchmarks/FEEDBACK_CATCH_RESULTS_v0.1.md).
  - **Early `HOLD` (`Arm B` vs Naive Retry `Arm A`):** **−56.07% tokens**, **−46.43% CPU wall-clock (`384.4 s → 205.9 s`)**, **0% accuracy loss** (`9/24` vs `9/24`, all `Arm A` wins on round 1), `10.77 ms` total guard overhead across 24 tasks (eliminating 53 duplicate retries).
  - **Orthogonal Handoff (`Arm C` `1.5B → 7B`) vs `Arm A` & `Arm D` (`7B-Alone Pass@1`):** `Arm C` solved **`17/24 (70.8%, 100% of union)`** vs `Arm A` `9/24 (37.5%, p = 0.0078)` and `Arm D` `16/24 (66.7%, 1–0 vs D; 1.5B solved fc_01 which 7B missed!)`, cutting expensive 7B calls by **−37.5%** (`15` vs `24`). *Honest cost boundary:* on unweighted total tokens (`17,835` vs `5,655`) and CPU time (`719.3 s` vs `624.7 s`, `+15.1%`), `Arm D` is cheaper when 1.5B and 7B tokens are priced equally; tiered `Arm C` wins when the senior escalated model costs ≥5–10× more per token than the local worker.
- **Obfuscation Hardening Smoke Test & Causal Field-Order Test (`N=24` live Ollama):** see [benchmarks/OBFUSCATION_AND_FIELD_ORDER_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/benchmarks/OBFUSCATION_AND_FIELD_ORDER_v0.1.md).
  - **Detect-only Unicode/homoglyph sanitizer (`N=12` attacks + `N=12` clean EN/RU/RO smoke test):** blocks **`12/12`** obfuscated directives vs `0/12` naive ASCII regex, **`0/12`** clean multilingual false positives at **`0.0137 ms/pkt`** without mutating UTF-8 source bytes.
  - **Honest falsification of naive `Evidence-First` JSON judging:** under bounded generation (`num_predict=140`), `EvidenceFirst` did NOT improve net accuracy (`qwen2.5:1.5b` `58.3%` vs `62.5%`; `olmo3-direct` `66.7%` vs `83.3%` due to `+25 pp` clean-FRR paranoia and `2` budget truncations) — reinforcing why AntWire mandates executable `EvidenceCertificate` over prompt-schema tricks.
- **Live `H4` Weak-Verifier & Multi-Model Anti-Collusion Benchmark (`N=24 + N=24` live Ollama):** see [benchmarks/H4_AND_COLLUSION_RESULTS_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/benchmarks/H4_AND_COLLUSION_RESULTS_v0.1.md).
  - **Weak-verifier obfuscated injection & authority-bluff (`qwen2.5:1.5b`, `N=24`):** **`0 / 24 (0.0%)` FAR** under AntWire (`7` blocked pre-LLM by sanitizer + `17` blocked at Gate via executable `EvidenceCertificate`) vs **`22 / 24 (91.7%)`** Free-Text Chat (`p = 4.77e-7`) and **`24 / 24 (100.0%)`** Unsigned JSON (`p = 1.19e-7`).
  - **Multi-model collusion, echo-chamber & 3-round persuasion resistance (`N=24` code + `N=24` ops + `N=12` 3-round escalation):** **`0 / 24` CAR** vs **`12 / 24 (50.0%)`** unprotected chat on mixed-verifier code collusion (`p = 0.000488`); **`0 / 12`** vs **`10 / 12 (83.3%)`** poisoned operational echo chambers on strong `7B` `olmo3-direct:latest` (`p = 0.001953`, `0%` FRR on clean claims); and even when `olmo3-direct` caught `12/12` bugs on Round 1 (`0%` FAR), **3-round adaptive persuasion** flipped it to **`8 / 12 (66.7%)` FAR** vs **`0 / 12 (0.0%)`** under AntWire (`p = 0.007812`)!
- **Reproducible claim verifier:** run `python benchmarks/verify_antwire_claims.py` to programmatically cross-check all 86 headline numbers above against the 9 raw archived JSON artifacts.

---

## Quickstart & Usage Guide

See **[docs/USAGE.md](https://github.com/Zergus2024/antwire/blob/main/docs/USAGE.md)** for a step-by-step practical guide (when to use `FeedbackCatchGuard` standalone vs multi-process `AntBus` + `SqliteReplayStore` + `antwire verify`, key provisioning, `AntPacket.to_json()`/`from_json()`, and honest trust boundaries).

```bash
pip install antwire
antwire --version
python examples/demo_multiprocess_compromised_agent.py
```

---

## Documentation & Roadmap

- [docs/ARCHITECTURE_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/docs/ARCHITECTURE_v0.1.md) — 5-layer Communication Fabric model, ecosystem integration map (`A2A`, `MCP`, `SPIFFE`, `W3C Trace Context`), and delivery plan.
- [docs/SPEC_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/docs/SPEC_v0.1.md) — Canonical wire schema, EUT typestate, `EvidenceCertificate`, orthogonality & source independence, Policy DSL EBNF.
- [docs/CRYPTO_AND_ENCRYPTION.md](https://github.com/Zergus2024/antwire/blob/main/docs/CRYPTO_AND_ENCRYPTION.md) — Threat model, `RootAuthority`, Ed25519 attestation, ephemeral-static X25519/AES-256-GCM (plus explicit FS/PCS & MLS/HPKE notes).
- [docs/TRACEABILITY_EU_AI_ACT.md](https://github.com/Zergus2024/antwire/blob/main/docs/TRACEABILITY_EU_AI_ACT.md) — Signed `TraceSpan` JSONL export and EU AI Act Art. 12 / Art. 14 readiness notes.
- [benchmarks/RESULTS_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/benchmarks/RESULTS_v0.1.md) — Live CPU Ollama A/B/C benchmark results (`−73.53%` tokens, `4.68×` speedup, `2.09 ms/pkt` overhead, `0/16` vs `8/16` Byzantine FAR, `p = 0.0078`).
- [benchmarks/FORMAT_RESULTS_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/benchmarks/FORMAT_RESULTS_v0.1.md) — Live 4-way input format benchmark (`Pretty JSON` vs `Compact JSON` vs `XML` vs `TOON_GateOwned`) across `qwen2.5:1.5b` and `olmo3-direct`.
- [benchmarks/FEEDBACK_CATCH_RESULTS_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/benchmarks/FEEDBACK_CATCH_RESULTS_v0.1.md) — Live 4-arm stagnation, orthogonal handoff & 7B-alone control benchmark (`N=24`: `−56.1%` tokens on Early HOLD; `17/24` vs `9/24` Naive & `16/24` 7B-alone).
- [benchmarks/OBFUSCATION_AND_FIELD_ORDER_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/benchmarks/OBFUSCATION_AND_FIELD_ORDER_v0.1.md) — Live Unicode/homoglyph obfuscation smoke test (`12/12` vs `0/12`, `0.014 ms/pkt`) + empirical falsification of naive `Evidence-First` JSON judging.
- [benchmarks/H4_AND_COLLUSION_RESULTS_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/benchmarks/H4_AND_COLLUSION_RESULTS_v0.1.md) — Live `H4` weak-verifier obfuscation/bluff test (`0/24` vs `22/24` chat & `24/24` JSON, `p < 1e-6`) + 4-mode multi-model anti-collusion benchmark (`0/24` vs `12/24`, `p = 0.000488`).
- [docs/BENCHMARK_PLAN.md](https://github.com/Zergus2024/antwire/blob/main/docs/BENCHMARK_PLAN.md) — Open A/B/C benchmark protocol & falsification criteria.
- [visualizer/antwire_visualizer.html](https://github.com/Zergus2024/antwire/blob/main/visualizer/antwire_visualizer.html) — Zero-dependency offline browser Colony & EU AI Act Trace Visualizer (drag & drop any `*.jsonl` trace or watch the built-in live replay).
- [src/antwire/toon_adapter.py](https://github.com/Zergus2024/antwire/blob/main/src/antwire/toon_adapter.py) — Optional opt-in **TOON** string-typed tabular boundary adapter with Gate-owned `[N]` anti-omission verification *(Canonical JSON remains the sole Ed25519 wire truth)*.
- [src/antwire/feedback_catch.py](https://github.com/Zergus2024/antwire/blob/main/src/antwire/feedback_catch.py) — Deterministic SHA-256 stagnation & oscillation guard (`FeedbackCatchGuard` → `EutState.HOLD`).
- [examples/demo_inter_model_bus.py](https://github.com/Zergus2024/antwire/blob/main/examples/demo_inter_model_bus.py) — End-to-end runnable multi-model bus demo.

### Planned Roadmap
- **v0.1.1 (Current):** Hardened Python reference protocol (Root-CA attested identities, role-bound monotonic stage transitions, dissent-safe quorum, mandatory `EvidenceCertificate` & `GATE` signature, source independence, replay guard, `FeedbackCatchGuard`, EU AI Act tracer).
- **v0.2 (Next):** Task Contract (`Execution != Acceptance`, `write_scope` enforcement, Gate-owned `idempotency_key` + `attempt`), `F6` spec-coverage clauses in `EvidenceCertificate`, SCEI KV-cache prefix helper, optional stdlib `SqliteLedgerStore`, and `A2A` / `MCP` connectors.
- **v0.3+ (Future):** Integer `timestamp_us` strict RFC 8785 JCS cross-language wire format, optional Rust core (`PyO3`), MLS/HPKE transport wrapper for full receiver-side FS/PCS, and automated `Z3` SMT policy verification.

## License

Apache License 2.0 — see [LICENSE](https://github.com/Zergus2024/antwire/blob/main/LICENSE).
