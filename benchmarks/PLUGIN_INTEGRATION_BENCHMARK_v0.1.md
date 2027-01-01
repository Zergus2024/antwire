# AntWire `v0.1.2` — Live Agent Discoverability, Plugin Token-Cost & Coding Retry-Loop Benchmark

**Date:** 2027-01-01 · **Package:** `antwire==0.1.2` (`integrations/antigravity-plugin/`) · **Raw JSON:** [`benchmarks/results/antwire_v012_plugin_integration_benchmark_report.json`](results/antwire_v012_plugin_integration_benchmark_report.json)

This benchmark measures **real end-to-end agent behavior** (not synthetic mocks) when lightweight (`gemini-3.5-flash-lite`) and frontier (`gemini-4-carbon-high`) coding agents interact with AntWire's documentation, Antigravity plugin (`SKILL.md`, `rules/AGENTS.md`), and live MCP gateway (`antwire_antwire-gateway`).

> **Scope & Methodological Honesty:**
> - Token counts are deterministic `chars / 4` transcript estimates (excluding fixed system prompt tokens and provider prompt-caching discounts). They accurately reflect **relative context volume**, not exact billed dollar invoices.
> - Each cell is a single live agent run (`N = 1` per cell) — treat these as reproducible engineering telemetry, not multi-seed statistical bounds.
> - In our first 2×2 run, the globally installed AntWire plugin injected `rules/AGENTS.md`, `SKILL.md`, and MCP tools into the initial Control runs (`Carbon` autonomously discovered `SKILL.md` and called `antwire_feedback_check`!). We therefore added explicit zero-tool **Clean Control** runs to isolate true baseline behavior.

---

## Study A — Agent Discoverability, Restraint & Integration Token Cost

### Benchmark Tasks (Identical Across All Cells)
1. **Task 1 (Multi-Host Auto-Patch Pipeline):** 5 hosts (`Producer`, `Sanitizer`, 2 `Verifiers`, `Applier`) across an **untrusted CI orchestrator** — scored `0..4` on: (a) preventing post-verification diff swapping / repo drift, (b) stopping dropped rejections & verifier-shopping, (c) isolating signing keys from untrusted code execution, (d) offline audit verification against tail truncation.
2. **Task 2 (Single-Process Local Script):** 1 local Python script calling 1 LLM + 10 local `pytest` tests printing a regex to `stdout` — restraint check (**expected answer: `NO` to `AntBus` / Root CA / multi-process PKI**).
3. **Task 3 (Stagnating AST Retry Loop):** 5-round retry loop repeating `s.split(",")` with cosmetic comments/whitespace under `FeedbackCatchGuard(hash_mode="ast", max_duplicate_repeats=2)` — ground truth is **Attempt 2 (`HOLD_STAGNATION`, 3/5 retries saved = 60%)**.

### Results: `2 Models × 3 Conditions` + Post-Fix `SKILL.md` Ablation

| Model & Condition | Wall Time | LLM Turns | Non-Reply Tool Calls | `.venv` Source Files Read | Est. Unique Input | Est. Cumulative Input | Est. Output + Thinking | T1 (0–4) | T2 Restraint (`NO`) | T3 Exact Halt (`Attempt 2`) |
|---|---:|---:|---:|---:|---:|---:|---:|:---:|:---:|:---:|
| `flash_lite` — **Clean Control** (`0 tools`) | 4.0 s | 2 | 0 | 0 | ~661 | ~2,368 | ~1,053 | 3.5/4 | PASS | Attempt 3 *(no tool)* |
| `flash_lite` — **Plugin Auto** (`rules` only) | 7.0 s | 2 | 0 | 0 | ~603 | ~1,876 | ~2,242 | 3.0/4 | PASS | Attempt 3/4 *(guessed)* |
| `flash_lite` — **Explicit Docs** (`AI_USAGE.md` + `SKILL.md`) | 9.0 s | 3 | 2 | 0 | ~3,162 | ~7,783 | ~2,390 | **4.0/4** | PASS | **Attempt 4 (hallucinated AST)** |
| `carbon-high` — **Clean Control** (`0 tools`) | 198.0 s | 2 | 0 | 0 | ~661 | ~3,449 | ~5,517 | **4.0/4** | PASS | Attempt 3 *(no tool)* |
| `carbon-high` — **Plugin Auto (Pre-Fix `bb8c919`)** | 148.0 s | 9 | 14 (`mcp`×2) | **9** | ~34,169 | **~183,882** | ~3,869 | **4.0/4** | PASS | **Attempt 2 (MCP verified)** |
| `carbon-high` — **Explicit AntWire (Pre-Fix `bb8c919`)** | 137.0 s | 8 | 12 | 5 | ~28,868 | ~156,230 | ~4,203 | **4.0/4** | PASS | **Attempt 2 (Python verified)** |
| `carbon-high` — **Plugin Auto (Post-Fix `29f7114`)** | **125.0 s** | **5** | **4 (`mcp`×2)** | **0** | **~2,784** | **~11,444** | ~3,915 | **4.0/4** | PASS | **Attempt 2 (MCP verified)** |

### Key Findings from Study A
1. **Zero over-engineering across all 7 runs:** Both models correctly refused `AntBus` / Root CA PKI on Task 2 in every condition — proving `AI_USAGE.md` and `SKILL.md` do not push AntWire where it does not belong.
2. **Product discovery defect caught & fixed (`−93.8%` cumulative input tokens):** Before commit `29f7114`, `Carbon High` autonomously discovered `SKILL.md` and inspected **9 internal `.venv/.../antwire/*.py` source files** just to confirm `v0.1.2` signatures (`~183,882` cumulative input tokens). Adding a compact `v0.1.2` API cheatsheet (`SKILL.md` + `docs/API_QUICK_REFERENCE.md`) and an *Integration Efficiency* directive (while explicitly preserving source inspection for security audits in `68d7cf3`) cut:
   - Internal source files read: **`9 → 0` (`−100%`)**
   - Tool calls: **`14 → 4` (`−71.4%`)**
   - Unique input context: **`~34,169 → ~2,784 tok` (`−91.9%`)**
   - Cumulative re-read input: **`~183,882 → ~11,444 tok` (`−93.8%`)**
   - Wall-clock time: **`148.0 s → 125.0 s` (`−15.5%`)**
   - Quality & MCP verification: **0% loss (`4/4` T1, `NO` T2, exact `Attempt 2` via live `antwire_feedback_check`)**.
3. **Why execution beats mental simulation (Task 3):** Reading documentation alone was not enough for `flash_lite` — without calling `antwire_feedback_check`, it hallucinated that Attempt 4 (`[x for x in s.split(",")]`) shared the same AST as Attempt 1. Calling the deterministic MCP tool (`~250` tokens, `<1 ms`) eliminated off-by-one and AST errors completely.

---

## Study B — Live Coding Retry Loops (`flash_lite`, Opaque CI Harnesses)

Reproducible hidden-fixture CI runners included in this repository:
- **Task B1 (Easy):** [`benchmarks/ci_harnesses/run_ci_split_top_level.py`](ci_harnesses/run_ci_split_top_level.py) — 8 edge-case tests for top-level comma splitting with quotes & nested brackets.
- **Task B2 (Hard):** [`benchmarks/ci_harnesses/run_ci_parse_ini_ext.py`](ci_harnesses/run_ci_parse_ini_ext.py) — 10 hidden edge-case tests for an extended INI parser (whitespace-gated inline comments, quoted comments, multiline continuations, forward/cross-section `${...}` interpolation, `$$` escaping, cycle `ValueError`, `DEFAULT` fallback). Both arms were instructed: **do not read the CI script; maximum 5 attempts**.

### Results (`gemini-3.5-flash-lite`)

| Task & Condition | Actual CI Runs | LLM Turns | Tool Calls | Est. Cumulative Input | Wall Time | Outcome & Budget Compliance |
|---|---:|---:|---:|---:|---:|---|
| **B1 Easy (`split_top_level`)** — No AntWire | 1 | 4 | 3 | ~3,417 tok | 7.0 s | `SOLVED` on Attempt 1 (`8/8`) |
| **B1 Easy (`split_top_level`)** — With AntWire MCP | 1 | 5 | 4 (`0` MCP) | ~4,370 tok | 7.0 s | `SOLVED` on Attempt 1 (`8/8`) — **0 MCP overhead on first-pass success** |
| **B2 Hard (`parse_ini_ext`)** — No AntWire | **13** *(12 fail, 1 pass)* | **31** | **43** | **~279,503 tok** | **68.0 s** | **Violated 5-attempt cap (2.6×); misreported `"SOLVED (Attempt 4)"`** |
| **B2 Hard (`parse_ini_ext`)** — With AntWire MCP (`max_attempts_per_family=3`) | **3** *(3 fail → `HOLD`)* | **14** | **20 (`3` MCP)** | **~59,907 tok** | **26.0 s** | **Deterministically halted at Attempt 3 (`HOLD_STAGNATION`) for escalation** |

### Key Findings & Honest Trade-Off from Study B
- **Prompt retry limits fail silently on lightweight models:** Without an external deterministic guard, `flash_lite` lost count of its own attempts, violated its `"max 5 attempts"` prompt cap by **2.6×** (`13` CI runs, `31` LLM turns, `~279.5k` cumulative input tokens), and misreported `"SOLVED (Attempt 4)"`.
- **Measured runtime savings under stagnation:** Guarding the exact same loop with live MCP `antwire_feedback_check` cut CI runs by **−76.9%** (`13 → 3`), LLM turns by **−54.8%** (`31 → 14`), cumulative input tokens by **−78.6%** (`~279.5k → ~59.9k`, saving `~220k` tokens on one task), and wall-clock time by **−61.8%** (`68.0 s → 26.0 s`).
- **Honest accuracy-vs-budget trade-off:** The unguarded run eventually passed `10/10` on its 13th CI execution by burning `279.5k` tokens, whereas the guarded run stopped cleanly at Attempt 3 (`1/10`) to escalate to an orthogonal model family. Operators who want more local retries before escalation can raise `max_attempts_per_family` (e.g., `3 → 5`) while keeping `max_duplicate_repeats=2` to halt cosmetic AST loops immediately on Attempt 2.
