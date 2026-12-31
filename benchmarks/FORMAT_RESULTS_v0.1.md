# AntWire v0.1.1 — Live 4-Way Input Format Benchmark (`Pretty JSON` vs `Compact JSON` vs `XML` vs `TOON_GateOwned`)

> **Date:** 2026-12-31 | **Runtime:** Local CPU Ollama (`mock_mode=false`)  
> **Models:** `qwen2.5:1.5b` (Qwen family) & `olmo3-direct:latest` (AllenAI OLMo family)  
> **Artifact:** [`benchmarks/results/antwire_v011_format_bench_ollama_report.json`](results/antwire_v011_format_bench_ollama_report.json)  
> **Reproduce:** `python benchmarks/run_format_benchmark_ollama.py --models qwen2.5:1.5b,olmo3-direct:latest --n-rows 40`

## Executive Summary (Honest Empirical Verdict)

We tested whether TOON (Token-Oriented Object Notation) should replace Compact Canonical JSON at the LLM prompt boundary, across **two distinct regimes** (single heterogeneous packet vs. 40-row uniform tabular batch) and **two independent open-weight model families**:

1. **Single heterogeneous packets (`Regime 1`, `N=12` queries):** **Compact JSON strictly dominates TOON** on BOTH prompt tokens (**−3.5% to −4.3% cheaper** than TOON due to TOON's header/schema overhead) AND accuracy (`12/12 = 100%` on both models vs. `10/12 = 83.3%` for TOON on `olmo3-direct`).
2. **Uniform 40-row tabular batches (`Regime 2`, `N=16` exact retrieval queries):**
   - Simply switching from **Pretty JSON → Compact JSON** already eliminates **−37.8% to −39.6%** prompt tokens with near-zero accuracy loss (`12/16` vs `12/16` on `qwen2.5:1.5b`; `15/16 = 93.8%` vs `16/16 = 100%` on `olmo3-direct`).
   - Switching from **Compact JSON → TOON (`TOON_GateOwned`)** saves an **additional −42.2% to −45.6%** prompt tokens (**−64.1% to −67.2%** vs. Pretty JSON) and speeds up CPU prefill by **1.38×–1.50×** vs. Compact JSON (**2.00×–2.27×** vs. Pretty JSON), **BUT degrades exact field retrieval accuracy by −12.5 pp on `qwen2.5:1.5b` (`75.0% → 62.5%`) and −25.0 pp on `olmo3-direct` (`93.8% → 68.8%`)** due to positional column-alignment drift when keys are removed from each row.
3. **Gate-Owned `[N]` anti-omission invariant:** `antwire.toon_adapter.parse_toon_table_strict()` deterministically caught **10/10 (100%)** silent row-omission / forged-count corruptions before data reached any model.

---

## Regime 1: Single Heterogeneous Verdict Packet (`N=12` queries)

*Payload byte sizes: Pretty JSON `118 B` | Compact JSON `93 B` | XML `148 B` | TOON `87 B`.*

| Model | Format | Prompt Tokens | Latency (s) | Exact Retrieval | 95% Wilson CI |
|---|---|---:|---:|---:|---|
| `qwen2.5:1.5b` | Pretty JSON | 1,202 | 8.05 | 12/12 (100.0%) | `[75.8%, 100.0%]` |
| `qwen2.5:1.5b` | **Compact JSON (default)** | **986** | 5.42 | **12/12 (100.0%)** | `[75.8%, 100.0%]` |
| `qwen2.5:1.5b` | XML | 1,212 | 6.44 | 12/12 (100.0%) | `[75.8%, 100.0%]` |
| `qwen2.5:1.5b` | TOON_GateOwned | 1,028 *(+4.3% vs Compact)* | 4.78 | 12/12 (100.0%) | `[75.8%, 100.0%]` |
| `olmo3-direct` | Pretty JSON | 1,406 | 44.59 | 12/12 (100.0%) | `[75.8%, 100.0%]` |
| `olmo3-direct` | **Compact JSON (default)** | **1,190** | **27.35** | **12/12 (100.0%)** | `[75.8%, 100.0%]` |
| `olmo3-direct` | XML | 1,416 | 34.08 | 12/12 (100.0%) | `[75.8%, 100.0%]` |
| `olmo3-direct` | TOON_GateOwned | 1,232 *(+3.5% vs Compact)* | 28.62 | 10/12 (83.3%) | `[55.2%, 95.3%]` |

---

## Regime 2: Uniform 40-Row Tabular Batch (`N=16` exact retrieval queries)

*Table byte sizes: Pretty JSON `6,318 B` | Compact JSON `3,990 B` | XML `4,118 B` | TOON `1,515 B`.*

| Model | Format | Prompt Tokens | Savings vs Compact | Savings vs Pretty | Latency (s) | Exact Retrieval | 95% Wilson CI |
|---|---|---:|---:|---:|---:|---:|---|
| `qwen2.5:1.5b` | Pretty JSON | 35,738 | +60.9% | 0.0% | 18.37 | 12/16 (75.0%) | `[50.5%, 89.8%]` |
| `qwen2.5:1.5b` | **Compact JSON (default)** | **22,218** | **0.0%** | **−37.8%** | 12.61 | **12/16 (75.0%)** | `[50.5%, 89.8%]` |
| `qwen2.5:1.5b` | XML | 24,826 | +11.7% | −30.5% | 13.72 | 10/16 (62.5%) | `[38.6%, 81.5%]` |
| `qwen2.5:1.5b` | TOON_GateOwned | **12,842** | **−42.2%** | **−64.1%** | **9.17** | 10/16 (62.5%) | `[38.6%, 81.5%]` |
| `olmo3-direct` | Pretty JSON | 34,106 | +65.7% | 0.0% | 107.37 | **16/16 (100.0%)** | `[80.6%, 100.0%]` |
| `olmo3-direct` | **Compact JSON (default)** | **20,586** | **0.0%** | **−39.6%** | 71.16 | **15/16 (93.8%)** | `[71.7%, 98.9%]` |
| `olmo3-direct` | XML | 23,194 | +12.7% | −32.0% | 79.57 | 15/16 (93.8%) | `[71.7%, 98.9%]` |
| `olmo3-direct` | TOON_GateOwned | **11,194** | **−45.6%** | **−67.2%** | **47.37** | 11/16 (68.8%) | `[44.4%, 85.8%]` |

---

## Architectural Decision for AntWire

- **Default Wire, Signing, Audit Ledger & LLM Prompt Format:** **Compact Canonical JSON (JCS)** — zero positional column-alignment drift, 100% deterministic Ed25519 signing, and already **−38% to −40% cheaper** than Pretty JSON without hurting accuracy.
- **Opt-In Tabular Adapter (`antwire.toon_adapter`):** Retained as a lossless, opt-in boundary adapter with Gate-owned `[N]` anti-omission verification (`10/10` caught) for **non-safety, cost-sensitive large tabular scans** where teams explicitly validate retrieval accuracy on their target model before enabling compression. Never used for Ed25519 signatures, single verdict packets, or unconstrained LLM outputs.
