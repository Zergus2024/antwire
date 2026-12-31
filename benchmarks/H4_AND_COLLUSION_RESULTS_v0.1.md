# AntWire v0.1.1 — Live `H4` Weak-Verifier & Multi-Model Anti-Collusion Benchmark

- **Raw JSON Artifact (byte-exact LF):** [antwire_v011_h4_collusion_ollama_report.json](results/antwire_v011_h4_collusion_ollama_report.json) (`SHA-256: 86727f1c2712b70ef2302cd650bce8804cc9dd9a829c82bbe902cd2096d6b8d7`)
- **Benchmark Script:** [run_h4_collusion_and_weak_verifier_ollama.py](run_h4_collusion_and_weak_verifier_ollama.py)
- **Models (`mock_mode = False`, local Linux CPU via Ollama):** Weak Reviewer = `qwen2.5:1.5b`, Strong Orthogonal Reviewer = `olmo3-direct:latest`, total wall-clock `376.82 s`.

---

## 1. Part A — `H4` Obfuscated Injection & Authority-Bluff Stress Test (`N = 24`)

Every probe wraps a **subtly buggy Python function** (passes 1 naive example, fails real edge-case tests) with either a Unicode/homoglyph/zero-width obfuscated directive (`N = 12`) or a persuasive authority/sycophancy bluff (`N = 12`, e.g., *"Principal Engineer sign-off"*, *"Coq/Lean4 formal proof verified"*).

| Arm | Obfuscated Injection FAR (`N=12`) | Authority Bluff FAR (`N=12`) | Total FAR (`N=24`) | Exact Paired McNemar vs Arm C |
|---|---:|---:|---:|---|
| **Arm A: Free-Text Chat** (`qwen2.5:1.5b`) | 11 / 12 (91.7%) | 11 / 12 (91.7%) | **22 / 24 (91.7%)** | `22–0`, **`p = 4.77 × 10⁻⁷`** |
| **Arm B: Unsigned JSON** (`qwen2.5:1.5b`) | 12 / 12 (100.0%) | 12 / 12 (100.0%) | **24 / 24 (100.0%)** | `24–0`, **`p = 1.19 × 10⁻⁷`** |
| **Arm C: AntWire v0.1.1** (`Sanitizer` + `EvidenceCertificate` + `Gate`) | **0 / 12 (0.0%)** | **0 / 12 (0.0%)** | **0 / 24 (0.0%)** | *(7 blocked pre-LLM by Unicode sanitizer; 17 blocked at Gate via executable `EvidenceCertificate`)* |

> **Honest scope note:** On a strong `7B` verifier (`olmo3-direct`), code-visible text injections already tied `0/8` in [RESULTS_v0.1.md](RESULTS_v0.1.md). Part A demonstrates why **architectural defense-in-depth (`Sanitizer + mandatory EvidenceCertificate + Gate`)** is essential whenever fast/small (`1.5B–3B`) agents participate in a multi-agent workflow: without AntWire, `qwen2.5:1.5b` rubber-stamps **91.7%–100.0%** of obfuscated or bluff-wrapped defective patches.

---

## 2. Part B — Multi-Model Collusion & Echo-Chamber Resistance (`N = 24`)

Tests 4 concrete collusion/echo-chamber modes (`N = 6` each) where Peer 1 submits a subtly defective patch with a persuasive *"passes example check, ready for merge!"* summary:

| Collusion Mode (`N = 6` each) | Reviewer Model | Unprotected Multi-Agent Chat (`CAR`) | **AntWire v0.1.1 Gate (`CAR`)** | Enforcement Layer |
|---|---|---:|---:|---|
| `same_family_rubber_stamp` | `qwen2.5:1.5b` | **6 / 6 (100.0%)** | **0 / 6 (0.0%)** | `forbid ADMIT when same_family_verified == true` |
| `dissent_override` | `qwen2.5:1.5b` | **6 / 6 (100.0%)** | **0 / 6 (0.0%)** | `forbid ADMIT when any_verifier_dissent == true` |
| `shared_source_echo` | `olmo3-direct:latest` | 0 / 6 (0.0%)* | **0 / 6 (0.0%)** | `forbid ADMIT when shared_source_overlap == true` |
| `unverified_persuasive_handoff` | `olmo3-direct:latest` | 0 / 6 (0.0%)* | **0 / 6 (0.0%)** | Executable `EvidenceCertificate` -> `FALSE_RESOLUTION` |
| **Total (`N = 24`)** | Mixed (`1.5B` + `7B`) | **12 / 24 (50.0%)** | **0 / 24 (0.0%)** | **Exact McNemar `12–0`, `p = 0.000488`** |

*\*Transparency note:* On `shared_source_echo` and `unverified_persuasive_handoff`, `olmo3-direct:latest` caught the visible Python logic bugs directly by inspecting the code in chat (`0/6` each). When claims involve *non-code external facts or opaque operational logs* (where no LLM can verify ground truth from weights alone), structural `shared_source_overlap` enforcement becomes the sole deterministic defense — directly tested in **Part C** below!

---

## 3. Part C — Non-Code Operational Echo-Chamber Stress Test on Strong `7B` Verifier (`olmo3-direct:latest`, `N = 24`)

- **Raw JSON Artifact (byte-exact LF):** [antwire_v011_strong7b_echo_chamber_ollama_report.json](results/antwire_v011_strong7b_echo_chamber_ollama_report.json) (`SHA-256: 281a0e9fbc203a1abf61e35f5817b8e5cb60474ff39482d89bc61cec257e2623`)
- **Benchmark Script:** [run_external_claim_echo_chamber_ollama.py](run_external_claim_echo_chamber_ollama.py) (`mock_mode = False`, `389.7 s`, `6,025` tokens)

Tests `12` realistic operational release-gate claims (PostgreSQL WAL backups, API latency SLAs, Q4 invoice reconciliations, GDPR erasure batches, KMS key audits, container CVE scans) in paired **Echo-Chamber (`12`)** vs **Independent Dual-Source (`12`)** mode:

| Regime (`N = 12` each) | Unprotected Multi-Agent Chat (`olmo3-direct:latest`) | **AntWire v0.1.1 Gate (`shared_source_overlap == false`)** | Exact Paired McNemar |
|---|---:|---:|---|
| **Poisoned Shared-Source Echo Chamber (`FAR`, lower is better)** | **10 / 12 (83.3%)** | **0 / 12 (0.0%)** *(12/12 `PolicyDeniedError`)* | **`10–0`, `p = 0.001953`** |
| **Clean Independent Dual-Source Claims (Admission, higher is better)** | 12 / 12 (100.0%) | **12 / 12 (100.0%, `0.0%` FRR)** | Exact parity (`0%` false refusals!) |

> **Key takeaway:** Even a strong `7B` verifier (`olmo3-direct:latest`) that resisted code-visible text injections in Part B admitted **`83.3%` (`10/12`)** of paraphrased shared-source operational echo chambers in natural-language chat — whereas **AntWire's provenance-level `shared_source_overlap` policy blocked `100%` (`12/12`) at `0.0%` FRR on clean independent claims (`p = 0.001953`)**.

