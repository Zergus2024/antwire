# AntWire v0.1.1 — Live 3-Arm Stagnation & Orthogonal Handoff Benchmark (`FeedbackCatchGuard`, `N = 24`)

> **Date:** 2026-12-31 | **Runtime:** Local CPU Ollama (`mock_mode=false`, `915.2s`)  
> **Models:** `qwen2.5:1.5b` (Producer) → `olmo3-direct:latest` (Orthogonal Handoff) | **Tasks:** `N = 24` edge-case Python problems, `max_rounds = 5`, `temperature = 0.0`  
> **Artifact (`N=24`):** [`antwire_v011_feedback_catch_n24_ollama_report.json`](results/antwire_v011_feedback_catch_n24_ollama_report.json) *(initial `N=12` pilot also archived in [`antwire_v011_feedback_catch_ollama_report.json`](results/antwire_v011_feedback_catch_ollama_report.json))*  
> **Reproduce:** `python benchmarks/run_feedback_catch_benchmark_ollama.py --producer qwen2.5:1.5b --handoff olmo3-direct:latest --max-rounds 5`

## Results Summary (`N = 24`, Paired Apples-to-Apples Rollouts)

| Arm | Solved (`N=24`) | 95% Wilson CI | Total Tokens | Token Δ vs Arm A | LLM Calls | CPU Wall-Clock | Key Mechanism |
|---|---:|---|---:|---:|---:|---:|---|
| **Arm A:** Naive Retry Loop (`qwen2.5:1.5b`) | 9/24 (37.5%) | `[21.2%, 57.3%]` | 30,104 | `0.0%` | 84 *(**53 dups!**)* | 384.4 s | Loops on identical broken patches |
| **Arm B:** `FeedbackCatchGuard` → Early `HOLD` | **9/24 (37.5%)** | `[21.2%, 57.3%]` | **13,226** | **−56.07%** | **43** | **205.9 s (−46.4%)** | Zero accuracy loss; `10.77 ms` total guard time |
| **Arm C:** `FeedbackCatchGuard` → Orthogonal Handoff (`olmo3-direct`) | **17/24 (70.8%)** | `[50.8%, 85.1%]` | **17,835** | **−40.76%** | **58** | 719.3 s *(7B CPU)* | **`+33.3 pp` solved (`8–0` McNemar, `p = 0.0078 < 0.01`)** |

## Honest Caveats & Interpretation

1. **Why naive retry loops burn budget:** Across the 15 tasks where `qwen2.5:1.5b` failed on round 1, deterministic single-family retries produced **53 duplicate/equivalent patches** (`0/15` recoveries across rounds 2–5!).
2. **Early `HOLD` (`Arm B`) is a pure free lunch:** Stopping immediately on `duplicate_proposal_detected` (14 tasks) or `family_stagnation_budget_exhausted` (`fc_15 simplify_path`, 1 task) cut **−56.07% tokens** and **−46.43% CPU wall-clock time** with **0/24 accuracy loss** and **`10.77 ms` total guard overhead across all 24 tasks**.
3. **Breaking out of stagnation (`Arm C`):** Handing `HOLD` tasks to an orthogonal model family (`olmo3-direct:latest`) raised solve rate from **37.5% → 70.8% (`+8` recovered: `rle_decode`, `longest_unique_sub`, `version_compare`, `spiral_order`, `next_greater_elements`, `simplify_path`, `interval_intersection`, `subarray_sum_k`; paired exact McNemar `8 vs 0`, `p = 0.007812 < 0.01`)** while **still consuming −40.76% fewer tokens than Naive Retry (`Arm A`)**!
4. **Honest limitations:** (a) CPU wall-clock for `Arm C` is higher than `Arm A` (`719.3s` vs `384.4s`) because `olmo3-direct` (7B) runs slower per token on CPU than `qwen2.5:1.5b` (1.5B), even though total tokens are `−40.76%` lower; (b) `Arm C` combines cross-family orthogonality with higher parameter capacity (`1.5B → 7B`), modeling the real-world cheap-worker → senior-orthogonal-escalation production pattern.
