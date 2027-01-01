# AntWire `v0.1.2` — Live 3-Lab Cloud Benchmark (Exact Server-Billed Tokens & USD Cost)

**Date:** 2027-01-01 · **Package:** `antwire==0.1.2` · **Script:** [`benchmarks/run_cloud_3lab_antwire_benchmark.py`](run_cloud_3lab_antwire_benchmark.py) · **Raw JSON:** [`benchmarks/results/antwire_v012_cloud_3lab_kaggle_report.json`](results/antwire_v012_cloud_3lab_kaggle_report.json) · **Signed Trace:** [`benchmarks/results/antwire_v012_cloud_3lab_trace.jsonl`](results/antwire_v012_cloud_3lab_trace.jsonl)

This benchmark evaluates **real cloud API models across 3 independent labs** (**Google**, **OpenAI**, **Anthropic**) via the Kaggle Benchmarks Model Proxy with **zero mocks** and **exact server-reported billed tokens, nanodollar USD costs, and backend latencies**:
- **Google:** `google/gemini-3.5-flash-lite`
- **OpenAI (Open-Weights 120B MoE):** `openai/gpt-oss-120b`
- **OpenAI (Nano):** `openai/gpt-5.4-nano-2026-03-17`
- **Anthropic (Frontier Escalation & Arm D Control):** `anthropic/claude-sonnet-5@default` (`reasoning_effort="low"`)

---

## Experimental Protocol

- **Workload:** `N = 16` hard real-world Python specification & parsing tasks (extended INI with forward interpolation/cycles, strict RFC-4180 CSV without `csv`, NPM SemVer 2.0 ranges, Vixie cron with DOM/DOW OR-rule, recursive-descent expression parser without `eval`, POSIX `**` glob matcher, RFC 6902 JSON Patch, C/JS comment stripper preserving line numbers, RFC 6570 URI templates, real-line interval algebra, Crockford Base32, balanced Markdown link extractor, strict Roman numerals, UTF-8 grapheme/ZWJ byte truncator, lex-min topological sort, token bucket simulator).
- **Opaque CI Feedback:** Candidate code runs in an isolated Python subprocess; failures return only the opaque CI assertion tag (`AssertionError: <test_name>`), mimicking real private CI without leaking hidden test fixtures.
- **4 Paired Arms (`max_rounds = 5`, `FeedbackCatchGuard(hash_mode="ast", max_duplicate_repeats=2, max_attempts_per_family=3)`):**
  - **Arm A (No AntWire):** Naive 5-round retry loop accumulating conversation history.
  - **Arm B (`AntWire FeedbackCatchGuard` Early `HOLD`):** Exact paired counterfactual halting at the exact `HOLD` round on the same live API trace (zero sampling variance vs Arm A).
  - **Arm C (`AntWire` Tiered Cross-Family Handoff):** Calls `anthropic/claude-sonnet-5@default` (`Pass@1`) **only** on tasks where Arm B fired `HOLD_STAGNATION`, wrapping every handoff in an Ed25519-signed `AntPacket` + `InterModelTracer` span verified offline (`8/8` spans verified via `verify_jsonl_trace`).
  - **Arm D (Frontier-Alone Control):** `anthropic/claude-sonnet-5@default` (`Pass@1`) on all 16 tasks.

---

## Results (Exact Server-Billed Tokens & USD Cost)

### Arm D — Frontier-Alone Control (`anthropic/claude-sonnet-5@default`, Pass@1)

| Arm / Model | Solved | API Calls | Billed Tokens | Exact Cost (USD) | Backend Latency |
|---|---:|---:|---:|---:|---:|
| **Arm D — `anthropic/claude-sonnet-5@default` Alone** | **13 / 16 (81.3%)** | 16 | 26,075 | **`$0.21470`** | 166.3 s |

### Arms A / B / C Across Three Fast/Cheap Cloud Producers

| Producer Model | Arm | Solved | API Calls | Billed Tokens | Exact Cost (USD) | Key Delta |
|---|---|---:|---:|---:|---:|---|
| **`google/gemini-3.5-flash-lite`** | **Arm A** (Naive 5r, no AntWire) | 14 / 16 (87.5%) | 34 | 100,869 | `$0.12234` | baseline |
| **`google/gemini-3.5-flash-lite`** | **Arm B** (`AntWire` Early HOLD, 2 holds) | **14 / 16 (87.5%)** | **29** | **72,650** | **`$0.10419`** | **`−28.0%` tokens, `−14.8%` USD, `0%` accuracy loss** *(caught AST dup @ r2 on `t12`!)* |
| **`google/gemini-3.5-flash-lite`** | **Arm C** (`AntWire` → `Sonnet-5` on 2 HOLDs) | **15 / 16 (93.8%)** | 29 + 2 | 75,300 | **`$0.12538`** | **`+12.5 pp` over Arm D (`15/16` vs `13/16`) at `−41.6%` USD & `−87.5%` frontier calls!** |
| **`openai/gpt-5.4-nano-2026-03-17`** | **Arm A** (Naive 5r, no AntWire) | 11 / 16 (68.8%) | 36 | 125,252 | `$0.05986` | baseline |
| **`openai/gpt-5.4-nano-2026-03-17`** | **Arm B** (`AntWire` Early HOLD, 5 holds) | **11 / 16 (68.8%)** | **25** | **58,506** | **`$0.04195`** | **`−53.3%` tokens, `−29.9%` USD, `0%` accuracy loss** *(4 cap@r3 + 1 AST dup@r2!)* |
| **`openai/gpt-5.4-nano-2026-03-17`** | **Arm C** (`AntWire` → `Sonnet-5` on 5 HOLDs) | **14 / 16 (87.5%)** | 25 + 5 | 67,999 | **`$0.12212`** | **`+18.8 pp` over Arm A, `+6.3 pp` over Arm D (`14/16` vs `13/16`) at `−43.1%` USD!** |
| **`openai/gpt-oss-120b`** *(120B MoE)* | **Arm A** (Naive 5r, no AntWire) | **16 / 16 (100%)** | 26 | 78,277 | `$0.02156` | baseline |
| **`openai/gpt-oss-120b`** *(120B MoE)* | **Arm B** (`AntWire` Early HOLD, 1 hold) | 15 / 16 (93.8%) | 24 | 67,878 | `$0.01962` | `−13.3%` tokens, `−9.0%` USD *(honest trade-off: `t12` solved at r5 in Arm A)* |
| **`openai/gpt-oss-120b`** *(120B MoE)* | **Arm C** (`AntWire` → `Sonnet-5` on 1 HOLD) | **15 / 16 (93.8%)** | 24 + 1 | 69,277 | **`$0.03088`** | **`+12.5 pp` over Arm D (`15/16` vs `13/16`) at `−85.6%` USD (`−93.8%` frontier calls)** |

- **Total live benchmark spend across all 4 models:** **`$0.41846`**
- **Ed25519-signed escalation trace:** **`8 / 8` spans** verified offline via `verify_jsonl_trace` (`benchmarks/results/antwire_v012_cloud_3lab_trace.jsonl`).

---

## Honest Takeaways & Boundaries

1. **Exact USD savings scale with stagnation rate:** On `openai/gpt-5.4-nano` (which stagnated on 5/16 tasks), `FeedbackCatchGuard` cut **−53.3% of billed tokens** and **−29.9% of exact USD spend** with **zero accuracy loss (`11/16` vs `11/16`)**. On `google/gemini-3.5-flash-lite` (2/16 stagnated, including an exact AST duplicate caught on Round 2 of `t12`), it cut **−28.0% tokens** and **−14.8% USD** with **zero accuracy loss (`14/16` vs `14/16`)**.
2. **Tiered cross-lab escalation beats frontier-alone in BOTH accuracy and dollars:** Escalating only `HOLD` tasks to `anthropic/claude-sonnet-5@default` beat `claude-sonnet-5` alone (`13/16`, `$0.2147`) on **every single producer**:
   - `gemini-3.5-flash-lite` + AntWire → `Sonnet-5`: **`15/16` for `$0.1254` (`−41.6%` USD)**
   - `gpt-5.4-nano` + AntWire → `Sonnet-5`: **`14/16` for `$0.1221` (`−43.1%` USD)**
   - `gpt-oss-120b` + AntWire → `Sonnet-5`: **`15/16` for `$0.0309` (`−85.6%` USD)**
3. **Honest trade-off on high-capability cheap models:** `openai/gpt-oss-120b` eventually solved `t12_markdown_links` on Round 5 in Arm A (`16/16`), whereas `max_attempts_per_family=3` halted it at Round 3 (`15/16`) and `Sonnet-5` also failed `t12` (`SyntaxError`). This confirms that `max_attempts_per_family` is a genuine precision/budget knob: `3` is aggressive (ideal when cheap models rarely recover on rounds 4–5, as on `flash-lite` `0/2` and `gpt-5.4-nano` `0/5`), while `4–5` preserves late recoveries when retrying is dirt-cheap (`$0.0003–$0.001/call`).
4. **Caveats:** `N = 16` tasks is a focused live cloud study (not a 500-task statistical benchmark); `claude-sonnet-5@default` was run with `reasoning_effort="low"` to avoid default extended-thinking truncation on 4096-token outputs.
