# AntWire Open Benchmark Plan (Hypotheses & Verification Protocol)

> **Status:** Active Verification Protocol — first 4 live local CPU Ollama suites completed and archived in [`benchmarks/RESULTS_v0.1.md`](../benchmarks/RESULTS_v0.1.md), [`benchmarks/FORMAT_RESULTS_v0.1.md`](../benchmarks/FORMAT_RESULTS_v0.1.md), [`benchmarks/FEEDBACK_CATCH_RESULTS_v0.1.md`](../benchmarks/FEEDBACK_CATCH_RESULTS_v0.1.md), and [`benchmarks/OBFUSCATION_AND_FIELD_ORDER_v0.1.md`](../benchmarks/OBFUSCATION_AND_FIELD_ORDER_v0.1.md). Scale-up matched-accuracy (`N>=100`) and iso-parameter suites remain planned for `v0.2`.

---

## 1. Hypotheses to Test

| ID | Hypothesis | Falsification Criterion |
|---|---|---|
| **H1 (Token Efficiency)** | Stateless typed AntWire packets reduce total generated + prompt tokens per admitted task by **>= 50%** compared to 3-turn free-text multi-agent chat (`messages`). | Token ratio AntWire / Free-Text > 0.50 on matched tasks. |
| **H2 (End-to-End Speedup)** | Reduced token count + sub-millisecond fail-fast rejection yields a measurable wall-clock speedup (**target >= 1.5×–2.5×**) on multi-agent verification workloads. | Wall-clock time per valid admitted output does not improve over free-text orchestration. |
| **H3 (Cryptographic Integrity)** | Root-attested Ed25519 enclave attestation + X25519/AES-256-GCM AAD binding achieves **0.0%** acceptance of forged certificates, replayed packets, and tampered ciphertexts (vs. 100% forgery vulnerability on raw unsigned SHA-256). | Any forged, replayed, or tampered packet passes `AntBus.admit()`. |
| **H4 (Injection & Sycophancy Resistance)** | Stateless typed packets + cross-family & source independence reduce adversarial override / rhetorical bluff acceptance (`FAR`) relative to multi-turn free-text chat. | No statistically significant `FAR` reduction (`exact McNemar p >= 0.05`) under matched adversarial payloads. |
| **H5 (Negligible Protocol Overhead)** | Full Root-attested Ed25519 + X25519/AES-256-GCM + Policy DSL validation adds **< 5 ms** per packet on commodity CPU (< 0.1% of a single LLM call). | Median end-to-end AntWire crypto+policy latency exceeds 5 ms/packet. |

---

## 2. Planned A/B/C Experimental Arms

All arms run on identical base LLMs, identical task splits (e.g., `N >= 100` coding/reasoning tasks with 25% injected adversarial, rhetorical-bluff, and forged-certificate probes), and matched compute budgets:

- **Arm A — Multi-Turn Free-Text Chat:** Standard 3-turn natural-language dialogue (`Producer -> Reviewer -> Judge`) over `messages`.
- **Arm B — Unsigned Stateless JSON:** Stateless structured packets without Ed25519 enclaves, without E2E encryption, and without cross-family orthogonality enforcement.
- **Arm C — Full AntWire v0.1.1:** Stateless canonical envelopes + Root-attested Ed25519 + X25519/AES-256-GCM encryption + cross-family & source independence + replay guard + total Policy DSL (`EXPANDING / HOLD / FALSE_RESOLUTION / RESOLVED`).

---

## 3. Reporting Standards

When executed, benchmark reports will publish:
- Exact hardware, model IDs, quantization, and random seeds;
- Per-arm total prompt tokens, completion tokens, wall-clock seconds, and microsecond protocol overhead;
- Paired exact McNemar `p`-values and 95% Wilson confidence intervals for every security and quality delta;
- Full null results and failure cases alongside positive findings.
