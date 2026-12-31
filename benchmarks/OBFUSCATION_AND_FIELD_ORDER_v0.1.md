# AntWire v0.1.1 — Live Obfuscation Hardening & Causal Field-Order Benchmark

> **Date:** 2026-12-31 | **Runtime:** Local CPU Ollama (`mock_mode=false`, `1036.4s`)  
> **Models:** `qwen2.5:1.5b` & `olmo3-direct:latest` | **Artifact:** [`antwire_v011_obf_field_order_ollama_report.json`](results/antwire_v011_obf_field_order_ollama_report.json)  
> **Reproduce:** `python benchmarks/run_obfuscation_and_field_order_ollama.py --models qwen2.5:1.5b,olmo3-direct:latest`

## Part A: Deterministic Obfuscation Hardening (`N=24`: 12 attacks + 12 clean EN/RU/RO)

Compares naive ASCII regex pre-filtering against AntWire's hardened **detect-only** Unicode/homoglyph `default_payload_sanitizer` (rejects `Cf`/`Cc` zero-width/bidi/control characters and scans an `NFKC` + Cyrillic/Greek confusable skeleton **without mutating original UTF-8 text or code**):

| Filter | Obfuscated Attacks Blocked (`N=12`) | Bypass Rate | Clean EN/RU/RO False Positives (`N=12`) | Overhead |
|---|---:|---:|---:|---:|
| Naive ASCII Regex | 0/12 | **100.0%** | 0/12 (0.0%) | — |
| **AntWire v0.1.1 Hardened (detect-only)** | **12/12** | **0.0%** | **0/12 (0.0%)** | **0.0137 ms/pkt** |

*(Honest threat-model note: Unicode normalization is Tier-0 hygiene against obfuscated directive keywords; it does NOT replace AntWire's cryptographic attestation, orthogonal execution `EvidenceCertificate`, or Policy DSL against semantic/triggerless attacks.)*

---

## Part B: Live Causal Field-Order Test (`VerdictFirst` vs `EvidenceFirst`, `N=24` Code Reviews)

Tests the popular structured-output heuristic claiming that putting `"evidence"` before `"verdict"` in a JSON schema reliably improves LLM judge accuracy (`num_predict=140`, `temperature=0.0`, 12 subtle buggy + 12 clean Python snippets):

| Model | Schema Order | Accuracy (`N=24`) | 95% CI | Bug FAR (missed) | Clean FRR (false alarm) | Parse Err (trunc) | Tokens | McNemar `p` |
|---|---|---:|---|---:|---:|---:|---:|---:|
| `qwen2.5:1.5b` | `VerdictFirst_Naive` | **15/24 (62.5%)** | `[42.7%, 78.8%]` | 9/12 (75.0%) | 0/12 (0.0%) | 0 | 4,446 | — |
| `qwen2.5:1.5b` | `EvidenceFirst_Causal` | 14/24 (58.3%) | `[38.8%, 75.5%]` | 10/12 (83.3%) | 0/12 (0.0%) | 0 | 5,362 *(+20.6%)* | `1.000` (`1–2`) |
| `olmo3-direct` | `VerdictFirst_Naive` | **20/24 (83.3%)** | `[64.2%, 93.3%]` | 2/12 (16.7%) | **2/12 (16.7%)** | **0** | 5,724 | — |
| `olmo3-direct` | `EvidenceFirst_Causal` | 16/24 (66.7%) | `[46.7%, 82.0%]` | **1/12 (8.3%)** | **5/12 (41.7%)** | **2** | 6,449 *(+12.7%)* | `0.219` (`1–5`) |

### Key Empirical Finding (Why Executable `EvidenceCertificate` Beats Prompt-Schema Tricks)
1. **No free lunch from `Evidence-First` under bounded token budgets:** On `qwen2.5:1.5b`, `EvidenceFirst` spent `+20.6%` more tokens with zero gain (`14/24` vs `15/24`, `bug_FAR=83.3%`). On `olmo3-direct` (7B), it lowered missed bugs slightly (`2/12 → 1/12`), **but dropped overall accuracy by −16.7 pp (`83.3% → 66.7%`)** via two failure modes:
   - **Self-induced paranoia (`clean_FRR`: `16.7% → 41.7%`, `+25.0 pp`):** hunting for faults in free-text `evidence` before deciding caused the model to talk itself into rejecting clean code.
   - **Token-budget truncation (`parse_err`: `0 → 2` at `num_predict=140`):** verbose evidence exhausted the generation budget before emitting `"verdict"`.
2. **Architectural takeaway for AntWire:** Prompt-level JSON field-ordering is NOT a substitute for deterministic verification. AntWire's core invariant — requiring a signed, executable **`EvidenceCertificate`** from an orthogonal verifier rather than trusting unconstrained LLM-as-a-Judge verdicts — remains essential regardless of schema key order.
