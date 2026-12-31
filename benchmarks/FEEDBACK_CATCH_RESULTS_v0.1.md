# AntWire v0.1.1 — Live 3-Arm Stagnation & Orthogonal Handoff Benchmark (`FeedbackCatchGuard`)

> **Date:** 2026-12-31 | **Runtime:** Local CPU Ollama (`mock_mode=false`, `511.9s`)  
> **Models:** `qwen2.5:1.5b` (Producer) → `olmo3-direct:latest` (Orthogonal Handoff) | **Tasks:** `N = 12` edge-case Python problems, `max_rounds = 5`, `temperature = 0.0`  
> **Artifact:** [`benchmarks/results/antwire_v011_feedback_catch_ollama_report.json`](results/antwire_v011_feedback_catch_ollama_report.json)  
> **Reproduce:** `python benchmarks/run_feedback_catch_benchmark_ollama.py --producer qwen2.5:1.5b --handoff olmo3-direct:latest --max-rounds 5`

## Results Summary

| Arm | Solved (`N=12`) | 95% Wilson CI | Total Tokens | Token Δ vs Arm A | LLM Calls | CPU Wall-Clock | Key Mechanism |
|---|---:|---|---:|---:|---:|---:|---|
| **Arm A:** Naive Retry Loop (`qwen2.5:1.5b`) | 4/12 (33.3%) | `[13.8%, 60.9%]` | 16,937 | `0.0%` | 44 *(30 dups!)* | 221.6 s | Loops on identical broken patches |
| **Arm B:** `FeedbackCatchGuard` → Early `HOLD` | **4/12 (33.3%)** | `[13.8%, 60.9%]` | **7,425** | **−56.16%** | **22** | **118.7 s (−46.5%)** | Zero accuracy loss; `5.92 ms` total guard time |
| **Arm C:** `FeedbackCatchGuard` → Orthogonal Handoff (`olmo3-direct`) | **8/12 (66.7%)** | `[39.1%, 86.2%]` | **9,849** | **−41.85%** | **30** | 392.7 s *(7B CPU)* | **2× tasks solved** (`4–0` McNemar, `p = 0.125`) |

## Honest Caveats & Interpretation

1. **Why naive retry loops burn budget:** On all 8 failing tasks, deterministic single-family retries produced **30 duplicate/equivalent patches** (`3–4` duplicates per stuck task) without ever breaking out of the rut.
2. **Early `HOLD` (`Arm B`) is a pure free lunch:** Stopping immediately upon `duplicate_proposal_detected` cut **−56.16% tokens** and **−46.46% wall-clock latency** with **0/12 accuracy loss** (`5.922 ms` total guard overhead across all 12 tasks).
3. **Breaking out of stagnation (`Arm C`):** Handing `HOLD` tasks to an orthogonal model family (`olmo3-direct:latest`) doubled solve rate (`4/12 → 8/12`, recovering `rle_decode`, `longest_unique_sub`, `version_compare`, `spiral_order`) while **still using −41.85% fewer tokens than Arm A**.
4. **Honest limitations:** (a) At `N = 12`, paired exact McNemar for `Arm C vs Arm A` is `4 vs 0` (`p_exact = 0.125`, strongly directional, not yet `< 0.05` until scaled to `N ≥ 24`); (b) CPU wall-clock for `Arm C` is higher than `Arm A` (`392.7s` vs `221.6s`) because `olmo3-direct` (7B) runs slower per token on CPU than `qwen2.5:1.5b` (1.5B), even though total tokens are `−41.85%` lower; (c) `Arm C` reflects both cross-family orthogonality and higher parameter capacity of the escalation model (`1.5B → 7B`), modeling the real-world cheap-worker → senior-orthogonal-escalation pattern.
