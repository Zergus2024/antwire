# AntWire v0.1.1 — Live 4-Arm Stagnation, Orthogonal Handoff & 7B-Alone Control (`FeedbackCatchGuard`, `N = 24`)

> **Date:** 2026-12-31 | **Runtime:** Local CPU Ollama (`mock_mode=false`)  
> **Models:** `qwen2.5:1.5b` (Cheap Worker) → `olmo3-direct:latest` (7B Orthogonal Escalation) | **Tasks:** `N = 24` edge-case Python problems, `max_rounds = 5`, `temperature = 0.0`  
> **Artifacts:** [`antwire_v011_feedback_catch_n24_ollama_report.json`](results/antwire_v011_feedback_catch_n24_ollama_report.json) + [`antwire_v011_feedback_catch_arm_d_ollama_report.json`](results/antwire_v011_feedback_catch_arm_d_ollama_report.json)  
> **Reproduce:** `python benchmarks/run_feedback_catch_benchmark_ollama.py` & `python benchmarks/run_feedback_catch_arm_d_ollama.py`

## Complete 4-Arm Results (`N = 24`, Paired Rollouts)

| Arm | Solved (`N=24`) | 95% Wilson CI | Total Tokens | Expensive 7B Calls | CPU Wall-Clock | Key Takeaway |
|---|---:|---|---:|---:|---:|---|
| **Arm A:** Naive Retry `1.5B` (5 rounds) | 9/24 (37.5%) | `[21.2%, 57.3%]` | 30,104 *(all 1.5B)* | 0 | 384.4 s | 53 duplicate retries; 0/15 recovered in rounds 2–5 |
| **Arm B:** `FeedbackCatchGuard` → Early `HOLD` (`1.5B`) | 9/24 (37.5%) | `[21.2%, 57.3%]` | **13,226 (−56.1% vs A)** | 0 | **205.9 s (−46.4% vs A)** | Zero accuracy loss; `10.77 ms` total guard overhead |
| **Arm C:** `FeedbackCatchGuard` → Orthogonal Handoff (`1.5B → 7B`) | **17/24 (70.8%)** | `[50.8%, 85.1%]` | 17,835 *(13,226 1.5B + 4,609 7B)* | **15 (−37.5% vs D)** | 719.3 s *(+15.1% vs D)* | **100% of union (`8–0` vs A, `p = 0.0078`; `1–0` vs D)** |
| **Arm D:** `olmo3-direct` 7B-Alone Pass@1 | 16/24 (66.7%) | `[46.7%, 82.0%]` | **5,655 *(all 7B)*** | 24 | 624.7 s | Beats A (`8–1`, `p = 0.039`); misses `fc_01` solved by 1.5B |

## Honest Interpretation & Economic Regime Boundaries

1. **Early `HOLD` (`Arm B` vs `Arm A`) is a pure free lunch against retry loops:** Deterministic SHA-256 stagnation detection (`14` duplicates + `1` family budget exhaustion on `fc_15 simplify_path`) cut **−56.07% tokens** and **−46.43% CPU wall-clock time** with **0/24 accuracy loss** in `10.77 ms` total guard time. *(Note: all 9 `Arm A` successes occurred on round 1.)*
2. **True cross-family complementarity (`Arm C` vs `Arm D`):** `qwen2.5:1.5b` solved **`fc_01 merge_intervals`**, which `olmo3-direct` 7B failed (`AssertionError`), while 7B solved 8 tasks 1.5B failed (`both=8`, `only_1.5B=1`, `only_7B=8`, `union=17/24`). `Arm C` captured **17/24 = 100% of the cross-family union** (`+1` over `Arm D`, McNemar `1–0`, `p=1.0`, directional) while cutting expensive 7B calls by **−37.5%** (`15` vs `24`) and 7B tokens by **−18.5%** (`4,609` vs `5,655`).
3. **Honest trade-off vs `Arm D` (7B-alone):** On **unweighted total tokens** (`17,835` vs `5,655`) and **CPU wall-clock** (`719.3 s` vs `624.7 s`, `+15.1%`), calling `7B` directly (`Arm D`) beats `Arm C` because `Arm C` spends 2–3 cheap 1.5B calls before triggering `HOLD`. Therefore, **tiered escalation (`Arm C`) pays off economically when the senior/orthogonal model costs ≥5–10× more per token than the local worker** (e.g., local 1.5B/3B → cloud frontier API), whereas if both models cost roughly the same per token, calling the stronger model directly (`Arm D`) is cheaper!
