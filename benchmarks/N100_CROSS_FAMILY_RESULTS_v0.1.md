# AntWire — Live `N = 100` Empirical Study: Static Same-Family vs. Static Cross-Family Bug Detection

- **Raw JSON Artifact (byte-exact LF):** [antwire_n100_cross_vs_same_ollama_report.json](results/antwire_n100_cross_vs_same_ollama_report.json) (`SHA-256: f2bff5661d31b36d9e6c0e9a28704a84b040d70ad34858adcd831745b0e43239`)
- **Benchmark Script:** [run_n100_cross_family_vs_same_family_ollama.py](run_n100_cross_family_vs_same_family_ollama.py)
- **Setup (`mock_mode = False`, local Linux CPU via Ollama, `4,694.14 s`):**
  - **Producer:** `qwen2.5:1.5b` generates 100 solutions across 10 algorithmic families (`N = 100` original edge-case tasks).
  - **Ground-Truth Hidden Tests:** `36 / 100` truly correct, `64 / 100` truly buggy (hidden from both reviewers).
  - **Reviewers (static code review only, identical `num_predict = 320`, `T = 0.0`):**
    - **Same-Family:** `qwen2.5:1.5b` (`51,147` tokens)
    - **Cross-Family:** `olmo3-direct:latest` (`45,511` tokens)

---

## 1. Results Table (`N = 100`, 36 Clean / 64 Buggy)

| Metric | Same-Family Static Review (`qwen2.5:1.5b`) | Cross-Family Static Review (`olmo3-direct:latest`) | Paired Exact McNemar |
|---|---:|---:|---|
| **Bug False-Accept Rate (`FAR`, `N = 64` bugs)** | **22 / 64 (`34.38%`, 95% CI `[23.9%, 46.6%]`)** | **6 / 64 (`9.38%`, 95% CI `[4.4%, 19.0%]`)** | **`18–2`, `p = 0.000402`** (`3.67×` lower FAR) |
| **Clean False-Refusal Rate (`FRR`, `N = 36` clean)** | **18 / 36 (`50.00%`, 95% CI `[34.5%, 65.5%]`)** | **32 / 36 (`88.89%`, 95% CI `[74.7%, 95.6%]`)** | **`1–15`, `p = 0.000519`** (`+38.9 pp` worse FRR!) |
| **Balanced Accuracy** | `57.81%` | `50.87%` | Static cross-family drops `−6.94 pp` |
| **Matthews Correlation Coefficient (`MCC`)** | **`0.1531`** | **`0.0278`** | Near-chance discrimination without execution! |

### Bug Blind-Spot Overlap (`N = 64` truly buggy producer outputs)
- **Both verifiers caught:** `40 / 64`
- **Only Same-Family missed (Cross-Family caught):** `18 / 64`
- **Only Cross-Family missed (Same-Family caught):** `2 / 64`
- **Both verifiers missed:** `4 / 64`

---

## 2. Honest Scientific Takeaway (Why AntWire Requires Executable `EvidenceCertificate`)

This `N = 100` study produces an **honest mixed / cautionary result** that directly falsifies the naive assumption *"just ask a different LLM family to read the code"*:

1. **Same-family static review is unsafe:** `qwen2.5:1.5b` rubber-stamped **`34.4%`** (`22/64`) of its own buggy solutions while still refusing `50.0%` of its own correct solutions (`MCC = 0.153`).
2. **Cross-family static prose review alone is NOT enough:** `olmo3-direct:latest` slashed Bug `FAR` `3.67×` (`34.4% → 9.4%`, `p = 0.000402`), **but primarily via extreme static conservatism**, rejecting **`88.9%`** (`32/36`) of truly correct solutions (`MCC = 0.028`, near chance).
3. **Architectural implication for AntWire:** Cross-family diversity must be coupled with **executable verification (`EvidenceCertificate` backed by isolated sandbox execution / cross-family differential oracles)** rather than prose-only LLM-as-a-Judge verdicts — which is why AntWire forbids bare `RESOLVED` claims without a structured `EvidenceCertificate` and why our next live `N = 100` arm (`run_n100_executable_cross_family_oracle_ollama.py`) tests **zero-human-test executable cross-family differential oracles** on the exact same 100 tasks.
