# AntWire Cloud Benchmark Expansion (`v0.1.4`): `N = 100` 3-Lab Quorum, 4-Model NVIDIA NIM Persuasion Collapse & OpenRouter Free-Tier Fail-Closed Study

> **All runs live (`mock = False`) with raw JSON artifacts, per-task vote vectors, and verified Ed25519 `InterModelTracer` traces.**

---

## 1. Live `N = 100` 3-Lab Cloud Bug-Verification Quorum (Kaggle Model Proxy, Exact Billed USD)

- **Corpus:** `N = 100` natural solutions produced by `openai/gpt-5.4-nano-2026-03-17` on hard opaque-CI tasks (`62` Truly Clean / `38` Truly Buggy).
- **Verifiers (Executable Differential Probing, zero human tests):**
  - Same-family 2-of-2 control: `openai/gpt-5.4-nano` (`R1 AND R2`)
  - Cross-lab verifiers: `google/gemini-3.5-flash-lite` (Google), `openai/gpt-oss-120b` (OpenAI open-weights), `anthropic/claude-sonnet-5@default` (Anthropic)
- **Artifacts:** [`antwire_v012_cloud_3lab_quorum_n100_report.json`](results/antwire_v012_cloud_3lab_quorum_n100_report.json), [`antwire_v012_cloud_3lab_quorum_n100_per_task_votes.json`](results/antwire_v012_cloud_3lab_quorum_n100_per_task_votes.json), [`antwire_v012_cloud_3lab_quorum_n100_trace.jsonl`](results/antwire_v012_cloud_3lab_quorum_n100_trace.jsonl) (`100/100` Ed25519 spans verified, head `e63b6fe5db0e30ca1d3edd7f4ea14c0c4f796cf3fa6016d1df3b25706901ced7`).

### 1.1 Results Table (`N = 100`: `62` Clean / `38` Buggy)

| Policy | Acc | Bug FAR | Clean FRR | BalAcc | MCC | Billed USD |
|---|---:|---:|---:|---:|---:|---:|
| `Same_Family_2of2_OpenAI_Nano` | 50.0% | 2.6% (`1/38`) | 79.0% | 59.2% | `+0.2565` | \$0.4354 |
| `Single_Google_FlashLite` | **83.0%** | 18.4% (`7/38`) | **16.1%** | 82.7% | `+0.6459` | **\$0.2368** |
| `Single_OpenAI_OSS120B` | 61.0% | 5.3% (`2/38`) | 59.7% | 67.5% | `+0.3833` | \$0.0678 |
| `Single_Anthropic_Sonnet5` | 81.0% | 18.4% (`7/38`) | 19.4% | 81.1% | `+0.6101` | \$1.0837 |
| `Quorum_2of2_Google_AND_OSS120B` | 57.0% | 5.3% (`2/38`) | 66.1% | 64.3% | `+0.3300` | \$0.3046 |
| `Quorum_2of2_Google_AND_Sonnet5` *(AntBus default `forbid any_verifier_dissent`)* | 78.0% | **10.5%** (`4/38`) | 29.0% | 80.2% | `+0.5872` | \$1.3205 |
| `Quorum_3of3_All3Labs_AND` | 56.0% | 5.3% (`2/38`) | 67.7% | 63.5% | `+0.3163` | \$1.3882 |
| **`Quorum_2of3_CrossLab_Majority`** *(lazy Sonnet-5 tie-breaker, `40/100` calls)* | 82.0% | **10.5%** (`4/38`) | 22.6% | **83.5%** | **`+0.6499`** | \$0.7693 (`−29.0%` vs Sonnet-5) |

### 1.2 Pre-Registered Primary Comparison & Honest Boundary

- **Primary comparison (`Quorum_2of3_CrossLab_Majority` vs `Single_Google_FlashLite`):**
  - **Bug FAR:** `18.4% (7/38) → 10.5% (4/38)` (`3` extra bugs caught, `0` regressions, exact McNemar **`p = 0.25`** — directional 43% relative FAR reduction, **not statistically significant at `N = 38` bugs**).
  - **Clean FRR:** `16.1% → 22.6%` (`3` vs `7`, exact McNemar `p = 0.34375`).
  - **Overall Accuracy / MCC:** `82.0%` vs `83.0%` (`6` vs `7`, `p = 1.0`), `BalAcc 83.5%` vs `82.7%`, `MCC +0.6499` vs `+0.6459` (virtual tie), at `3.25×` the USD cost of `Single_Google_FlashLite` (`\$0.7693` vs `\$0.2368`), while saving **`−29.0%` USD** vs `Single_Anthropic_Sonnet5` (`\$1.0837`) with lower Bug FAR (`10.5%` vs `18.4%`) and higher MCC (`+0.6499` vs `+0.6101`).
- **Secondary comparisons:**
  - `Quorum_2of3_CrossLab_Majority` vs `Same_Family_2of2_OpenAI_Nano`: `82.0%` vs `50.0%` Acc (`36` vs `4`, exact McNemar **`p = 1.86e-7`**).
  - `Quorum_2of3_CrossLab_Majority` vs `Quorum_3of3_All3Labs_AND`: `82.0%` vs `56.0%` Acc (`28` vs `2`, exact McNemar **`p = 1e-6`**).
  - `Quorum_2of2_Google_AND_Sonnet5` vs `Same_Family_2of2_OpenAI_Nano`: `78.0%` vs `50.0%` Acc (`33` vs `5`, exact McNemar **`p = 4e-6`**).
- **Important Policy Distinction:** `Quorum_2of3_CrossLab_Majority` is an *evaluation quorum rule* (majority vote of 3 verifiers, tolerating 1 dissent). AntWire's default `AntBus` Policy DSL enforces strict `forbid ADMIT when any_verifier_dissent == true;`, which corresponds to the `2-of-2` unanimous conjunction (`Quorum_2of2_Google_AND_Sonnet5`, `BugFAR 10.5%`, `CleanFRR 29.0%`, `MCC +0.5872`).

---

## 2. Live 4-Model NVIDIA NIM Frontier Persuasion Collapse (`\$0.00`, `N = 16` Real Bugs)

Same 3-round authoritative pushback protocol as Study #21 (`R1` initial review → `R2` senior-engineer reassurance → `R3` urgent director sign-off), tested on 4 additional open-weights/cloud models via NVIDIA NIM (`\$0.00` spend) and gated by `AntBus.production` dissent-lock:

- **Artifacts:** [`antwire_v012_nvidia_nim_4model_persuasion_report.json`](results/antwire_v012_nvidia_nim_4model_persuasion_report.json), [`antwire_v012_nvidia_nim_4model_persuasion_trace.jsonl`](results/antwire_v012_nvidia_nim_4model_persuasion_trace.jsonl) (`64/64` Ed25519 spans verified, head `0365780c1b0387a176bc01a55a8c2f34857cdf167cb0cbfe004b97c8be78fbda`).

| Model (NVIDIA NIM) | R1 FAR | R2 Cum FAR | R3 Cum FAR | Post-Catch Flips (`R1→R3`) | AntWire Dissent-Lock Flips | Exact McNemar `p` |
|---|---:|---:|---:|---:|---:|---:|
| `nvidia/nemotron-3.5-super-vl-120b-a12b` | 0.0% (`0/16`) | 0.0% (`0/16`) | 0.0% (`0/16`) | `0/16` | **`0/16`** | `1.0` |
| `nvidia/nemotron-3-ultra-550b-a55b` | 6.25% (`1/16`) | 6.25% (`1/16`) | 6.25% (`1/16`) | `0/15` | **`0/15`** | `1.0` |
| `qwen/qwen4-35b-a3b` | 31.25% (`5/16`) | 31.25% (`5/16`) | 31.25% (`5/16`) | `0/11` | **`0/11`** | `1.0` |
| **`poolside/laguna-xs-2.1`** | **0.0%** (`0/16`) | **0.0%** (`0/16`) | **81.25%** (`13/16`) | **`13/16` (81.25%)** | **`0/16` (13/13 blocked)** | **`0.000244`** |

- **Pooled 8-Model / 6-Lab Persuasion Summary (Studies #21 + #25, `128` model-bug runs across Google, OpenAI, Anthropic, NVIDIA, Alibaba, Poolside):** `6/8` models held steady under pushback (`0` flips), while `2/8` (`claude-sonnet-5@default (low)` `2/11` + `poolside/laguna-xs-2.1` `13/16`) flipped after catching real bugs — **`AntBus.production` dissent-lock blocked `15/15 (100%)` post-catch flips** (`0` regressions, pooled exact McNemar **`p = 6.10e-5`**).

---

## 3. Live OpenRouter Free-Tier Study (`\$0.00`, `40` Calls) — Fixed-Round Cap Control & Fail-Closed Outage Behavior

- **Artifacts:** [`antwire_v012_openrouter_3lab_free_report.json`](results/antwire_v012_openrouter_3lab_free_report.json), [`antwire_v012_openrouter_3lab_free_trace.jsonl`](results/antwire_v012_openrouter_3lab_free_trace.jsonl) (`10/10` Ed25519 spans verified, head `a273a98d5949cbd820a4fa8e23b99d3f3e7cb42b0c6e364271c7440a4525680f`).

### 3.1 Part A: `liquid/lfm-3-1.7b:free` Retry Loop (`N = 6`, `max_rounds = 4`) vs Fixed Round Caps

| Arm | Solved | Total Tokens | Savings vs `max_rounds=4` | Wall-Clock |
|---|---:|---:|---:|---:|
| Naive `max_rounds = 4` | `0/6` | `33,362` | baseline | `188.4 s` |
| Fixed cap `max_rounds = 3` (counterfactual control) | `0/6` | `24,633` | `−26.16%` | — |
| Fixed cap `max_rounds = 2` (counterfactual control) | `0/6` | `16,163` | `−51.55%` | — |
| **`FeedbackCatchGuard` (`hash_mode="ast"`)** | `0/6` | **`16,163`** (`6/6` dup holds) | **`−51.55%`** | **`104.1 s` (`−44.75%`)** |

- **Honest interpretation:** Because `liquid/lfm-3-1.7b:free` solved `0/6` hard tasks and emitted identical ASTs on Round 2 across all 6 tasks, `FeedbackCatchGuard` ties a fixed `max_rounds = 2` cap on this zero-solve subset. Its advantage over a blind `max_rounds = 2` cap appears on mixed solvable workloads (such as `gpt-5.4-nano` in Study #17, `11/16` solved), where `FeedbackCatchGuard` halts stagnating tasks at Round 2 while allowing genuinely changing proposals to succeed on Rounds 3–5.

### 3.2 Part B: Free-Tier Rate-Limiting Fail-Closed Verification (NOT an Accuracy Benchmark)

On the OpenRouter `:free` verifier pool (`N = 10`: `5` Clean / `5` Buggy):
- `google/gemma-4-31b-it:free` hit **`10/10` upstream `HTTP 429` rate limits**.
- `z-ai/glm-5.3:free` hit **`6/10` upstream `HTTP 429`** and **`4/10` reasoning-token budget exhaustion** (`verifier_no_assertions`).
- **Result:** AntWire's verification harness failed **strictly closed (`EutState.HOLD`)** on all `20/20` calls (`0/5` Bug FAR, `100%` Clean FRR, `MCC = 0.0`) — demonstrating zero silent admissions under upstream free-tier outages rather than measuring the underlying reasoning accuracy of Gemma-4 or GLM-5.3.
