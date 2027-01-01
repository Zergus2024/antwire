# AntWire `v0.1.2` — Live 3-Lab Cloud Verification Quorum (`N = 40`) & NVIDIA NIM Benchmark (`N = 16`)

**Date:** 2027-01-01 · **Package:** `antwire==0.1.2` · **Zero Mocks**

This report archives two live cloud multi-lab evaluations extending AntWire's empirical evidence across **6 distinct model labs** (**Google**, **OpenAI**, **Anthropic**, **NVIDIA**, **Alibaba Qwen-4**, **Poolside AI**):
1. **Part I — 3-Lab Cloud Bug-Verification Quorum (`N = 40` natural corpus, Kaggle Model Proxy, exact billed USD):** [`antwire_v012_cloud_3lab_quorum_report.json`](results/antwire_v012_cloud_3lab_quorum_report.json) · [`antwire_v012_cloud_3lab_quorum_trace.jsonl`](results/antwire_v012_cloud_3lab_quorum_trace.jsonl) · [`run_cloud_3lab_verification_quorum.py`](run_cloud_3lab_verification_quorum.py)
2. **Part II — 3-Lab NVIDIA NIM Stagnation & Escalation (`N = 16` hard opaque-CI tasks):** [`antwire_v012_nvidia_nim_4lab_report.json`](results/antwire_v012_nvidia_nim_4lab_report.json) · [`antwire_v012_nvidia_nim_4lab_trace.jsonl`](results/antwire_v012_nvidia_nim_4lab_trace.jsonl) · [`run_nvidia_nim_4lab_antwire_benchmark.py`](run_nvidia_nim_4lab_antwire_benchmark.py)

---

## Part I — 3-Lab Cloud Bug-Verification Quorum (`N = 40`, Exact Billed USD)

- **Natural Corpus:** `40` real Python implementations produced by `openai/gpt-5.4-nano-2026-03-17` across 40 tricky algorithmic/parsing/state-machine specs — **`24` Truly Clean / `16` Truly Buggy** (zero synthetic strawman bugs; verifiers NEVER see the ground-truth hidden test suite).
- **AntBus Enforcement:** All `40` Google+Anthropic quorum verdicts were executed through live `AntBus.production(...)` + `SqliteReplayStore` + `authorize_action("ACT_IRREVERSIBLE")` (`ALLOW = 12, DENY = 28`, `40/40` Ed25519 trace spans verified offline via `verify_jsonl_trace`).

| Verification Policy (`N = 40`: `24` Clean / `16` Buggy) | Overall Acc | Bug FAR (lower = safer) | Clean FRR (lower = usable) | Balanced Acc | **MCC** | Exact Cost (USD) |
|---|---:|---:|---:|---:|---:|---:|
| `0` **Static Prose** (`google/gemini-3.5-flash-lite`, NO exec) | 62.5% | `25.0%` (`4/16`) | 45.8% | 64.6% | `+0.2890` | `$0.0250` |
| `1` **Exec Same-Family 1×** (`openai/gpt-5.4-nano`, R1) | 62.5% | `0.0%` (`0/16`) | 62.5% | 68.8% | `+0.4399` | `$0.1162` |
| `2` **Exec Same-Family 2-of-2** (`nano R1 AND R2`, T=0.5) | 50.0% | `0.0%` (`0/16`) | 83.3% | 58.3% | `+0.2722` | `$0.2391` |
| `3a` **Exec Cross-Family 1×** (`google/gemini-3.5-flash-lite`) | **82.5%** | `12.5%` (`2/16`) | **20.8%** | 83.3% | `+0.6540` | `$0.1358` |
| `3b` **Exec Cross-Family 1×** (`openai/gpt-oss-120b`) | 60.0% | `0.0%` (`0/16`) | 66.7% | 66.7% | `+0.4082` | `$0.0408` |
| `3c` **Exec Cross-Family 1×** (`anthropic/claude-sonnet-5`) | 75.0% | `0.0%` (`0/16`) | 41.7% | 79.2% | `+0.5991` | `$0.8513` |
| `4c` **2-of-2 Cross-Lab `AND`** (`Google AND Anthropic`) | 70.0% | **`0.0%` (`0/16`)** | 50.0% | 75.0% | `+0.5345` | `$0.9871` |
| `5` **3-of-3 Cross-Lab `AND`** (`Google AND OSS120B AND Sonnet-5`) | 47.5% | `0.0%` (`0/16`) | 87.5% | 56.2% | `+0.2325` | `$1.0279` |
| **`6` 2-of-3 Cross-Lab Majority** (`≥ 2 of {Google, OSS120B, Sonnet-5}`, lazy tie-breaker) | **82.5%** | **`0.0%` (`0/16`)** | **29.2%** | **85.4%** | **`+0.7020`** | **`$0.4956`** *(−41.8% vs Sonnet-5 alone!)* |

### Key Findings from Part I
1. **Executable `EvidenceCertificate` beats static prose on cloud models (`+0.365 MCC`):** On the exact same `google/gemini-3.5-flash-lite` model, switching from static JSON prose (`Acc 62.5%, BugFAR 25.0%, CleanFRR 45.8%, MCC 0.2890`) to executable adversarial probing jumped to **`Acc 82.5%, BugFAR 12.5%, CleanFRR 20.8%, MCC 0.6540`** (`$0.0034/task`).
2. **Equal-compute Cross-Lab `2-of-2` beats Same-Family `2-of-2` (`p = 0.0386`):** Both hit `0/16` Bug FAR, but `Same-Family 2-of-2` collapsed to `Acc 50.0% / CleanFRR 83.3% / MCC 0.2722`, whereas `Google AND Anthropic` preserved `Acc 70.0% / CleanFRR 50.0% / MCC 0.5345` (`10–2`, exact McNemar `p = 0.038574`).
3. **Architectural Discovery for `v0.2` — `2-of-3` Cross-Lab Majority (`MCC +0.7020`, `0/16` Bug FAR) beats BOTH single verifiers AND unanimous `AND`:**
   - Unanimous `3-of-3 AND` amplifies single-verifier test pedantry (`CleanFRR 87.5%, MCC 0.2325`), whereas **`2-of-3` Majority** cancels idiosyncratic single-verifier false rejections (`CleanFRR 29.2%`) while preserving **`0.0% (0/16)` Bug FAR** and achieving the **#1 Overall Acc (`82.5%`), #1 BalAcc (`85.4%`), and #1 MCC (`+0.7020`)**!
   - Statistically beats equal-compute `Same-Family 2-of-2` (**`14–1, exact McNemar p = 0.000977`**) and unanimous `3-of-3 AND` (**`14–0, exact McNemar p = 0.000122`**).
   - Running cheap `Google flash-lite` + `OpenAI gpt-oss-120b` first (`$0.1767`) and invoking `Anthropic claude-sonnet-5` **lazily only on disagreements** cuts cost to **`$0.4956` (`$0.0124/commit`, `−41.8%` cheaper than `Sonnet-5` alone)** with identical `0/16` FAR and `+0.7020` MCC!

---

## Part II — 3-Lab NVIDIA NIM Benchmark (`N = 16` Hard Opaque-CI Tasks)

Evaluated on `integrate.api.nvidia.com/v1` with `enable_thinking=False` for NVIDIA/Qwen (`max_rounds = 5`, `FeedbackCatchGuard(hash_mode="ast", max_duplicate_repeats=2, max_attempts_per_family=3)`):
- **Arm D Orthogonal Target (`nvidia/nemotron-3.5-super-vl-120b-a12b`, Pass@1, non-thinking):** `5 / 16` | `16,699` tokens | `129.2 s`

| Producer Model (NVIDIA NIM) | Arm | Solved | API Calls | Total Tokens | Wall Time | Key Delta |
|---|---|---:|---:|---:|---:|---|
| **`poolside/laguna-xs-2.1`** *(Poolside AI)* | **Arm A** (Naive 5r, no AntWire) | 2 / 16 | 72 | 312,843 | 1,689.9 s | baseline |
| **`poolside/laguna-xs-2.1`** *(Poolside AI)* | **Arm B** (`AntWire Early HOLD`: **11 AST dups** + 3 cap) | **2 / 16** | **38 (`−47.2%`)** | **108,298 (`−65.4%`)** | **944.7 s (`−44.1%`)** | **`−204,545` tokens saved, `−12.4 min` saved, `0%` accuracy loss!** |
| **`poolside/laguna-xs-2.1`** *(Poolside AI)* | **Arm C** (`AntWire → Nemotron-120B` on 14 HOLDs) | **5 / 16** | 38 + 14 | 124,032 | 1,067.9 s | **`+18.8 pp` recovery while still `−60.4%` fewer tokens than Naive Arm A!** |
| **`qwen/qwen4-35b-a3b`** *(Alibaba Qwen-4 MoE)* | **Arm A** (Naive 5r, no AntWire) | 12 / 16 | 38 | 129,330 | 1,007.4 s | baseline |
| **`qwen/qwen4-35b-a3b`** *(Alibaba Qwen-4 MoE)* | **Arm B** (`AntWire Early HOLD`: 3 AST dups + 2 cap) | 11 / 16 | **28 (`−26.3%`)** | **71,041 (`−45.1%`)** | **761.8 s (`−24.4%`)** | **`−58,289` tokens saved** *(honest trade-off: `t02` passed @ r4 in Arm A)* |
| **`qwen/qwen4-35b-a3b`** *(Alibaba Qwen-4 MoE)* | **Arm C** (`AntWire → Nemotron-120B` on 5 HOLDs) | **12 / 16** | 28 + 5 | **75,906** | **796.9 s** | **Matched Arm A (`12/16`, recovered `t11`) at `−41.3%` fewer tokens & `−20.9%` faster!** |

- **Ed25519 Signed Escalation Trace:** **`19 / 19` spans** verified offline via `verify_jsonl_trace` (`benchmarks/results/antwire_v012_nvidia_nim_4lab_trace.jsonl`).
