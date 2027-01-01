# AntWire — Live `N = 100` 5-Arm Verification Study: Static vs. Executable & Family vs. Capacity Deconfounding (Zero Human Tests)

- **Arm 1 & 2 Raw JSON (Static Same-Family vs Static Cross-Family):** [antwire_n100_cross_vs_same_ollama_report.json](results/antwire_n100_cross_vs_same_ollama_report.json) (`SHA-256: f2bff5661d31b36d9e6c0e9a28704a84b040d70ad34858adcd831745b0e43239`)
- **Arm 3 Raw JSON (Executable Cross-Family 7B Differential Oracle, ZERO Human Tests):** [antwire_n100_exec_oracle_ollama_report.json](results/antwire_n100_exec_oracle_ollama_report.json) (`SHA-256: 25fc66a46cfb0cc94374f10b108246a606b192b3b07f2149ae9a5e0eb8e08888`)
- **Arm 4 Raw JSON (Executable Same-Family 1.5B Differential Oracle, ZERO Human Tests):** [antwire_n100_exec_same_oracle_ollama_report.json](results/antwire_n100_exec_same_oracle_ollama_report.json) (`SHA-256: a55bdb3e5ae96009bb1712656d89972589ee4f0a2b65a7c6749f5aaac3c079d3`)
- **Arm 5 Raw JSON (Scale-Matched 7B Same-Family Executable Oracle `qwen2.5:7b`, ZERO Human Tests):** [antwire_n100_exec_qwen7b_oracle_ollama_report.json](results/antwire_n100_exec_qwen7b_oracle_ollama_report.json) (`SHA-256: be2c6c51c44fdb505010b3929547b0b541497b529b4f9a58c0ecdbfbbbeff4c7`)
- **Scripts:** [run_n100_cross_family_vs_same_family_ollama.py](run_n100_cross_family_vs_same_family_ollama.py) & [run_n100_executable_cross_family_oracle_ollama.py](run_n100_executable_cross_family_oracle_ollama.py)
- **Setup (`mock_mode = False`, local Linux CPU via Ollama, `N = 100` original edge-case tasks across 10 algorithmic families):**
  - **Producer:** `qwen2.5:1.5b` generates solutions from natural-language specifications (`36–39` truly correct, `61–64` truly buggy under hidden ground-truth unit tests — hidden from all verifiers!).
  - **Arm 1 (Static Same-Family 1.5B):** `qwen2.5:1.5b` statically reviews `qwen2.5:1.5b`'s code (`51,147` verifier tokens).
  - **Arm 2 (Static Cross-Family 7B):** `olmo3-direct:latest` statically reviews `qwen2.5:1.5b`'s code (`45,511` verifier tokens).
  - **Arm 4 (Executable Same-Family 1.5B):** `qwen2.5:1.5b` independently writes a reference oracle + 6 fuzz calls in an isolated subprocess (`46,869` verifier tokens).
  - **Arm 5 (Scale-Matched Executable Same-Family 7B):** `qwen2.5:7b` independently writes a reference oracle + 6 fuzz calls in an isolated subprocess (`43,937` verifier tokens — isolates capacity vs. family!).
  - **Arm 3 (Executable Cross-Family 7B):** `olmo3-direct:latest` independently writes a reference oracle + 6 fuzz calls in an isolated subprocess (`46,021` verifier tokens).

---

## 1. Complete 5-Arm Results (`N = 100`, Zero Human Tests Given to Verifiers)

| Verification Arm (`N = 100`) | Verifier Model | Verifier Tokens | `HOLD` | Bug FAR (lower = safer) | Clean FRR (lower = usable) | Balanced Accuracy | **Matthews Correlation (`MCC`)** |
|---|---|---:|---:|---:|---:|---:|---:|
| **Arm 1: Static Same-Family (1.5B)** | `qwen2.5:1.5b` | 51,147 | — | `22 / 64` (**`34.38%`**, CI `[23.9%, 46.6%]`) | `18 / 36` (**`50.00%`**, CI `[34.5%, 65.5%]`) | `57.81%` | `0.1531` |
| **Arm 2: Static Cross-Family (7B)** | `olmo3-direct` | 45,511 | — | `6 / 64` (**`9.38%`**, CI `[4.4%, 19.0%]`) | `32 / 36` (**`88.89%`**, CI `[74.7%, 95.6%]`) | `50.87%` | `0.0278` |
| **Arm 4: Executable Same-Family (1.5B)** | `qwen2.5:1.5b` | 46,869 | 33 | `12 / 61` (**`19.67%`**, CI `[11.6%, 31.3%]`) | `26 / 39` (**`66.67%`**, CI `[51.0%, 79.4%]`) | `56.83%` | `0.1539` |
| **Arm 5: Executable Same-Family (7B)** | `qwen2.5:7b` | **43,937** | **0** | **`5 / 64` (`7.81%`, CI `[3.4%, 17.0%]`)** | `15 / 36` (**`41.67%`**, CI `[27.1%, 57.8%]`) | **`75.26%`** | **`0.5529`** |
| **Arm 3: Executable Cross-Family (7B)** | `olmo3-direct` | 46,021 | **0** | `6 / 61` (**`9.84%`**, CI `[4.6%, 19.8%]`) | **`14 / 39` (`35.90%`, CI `[22.7%, 51.6%]`)** | **`77.13%`** | **`0.5723`** |

### Paired Significance (Exact Two-Sided McNemar Tests)
- **Arm 1 vs Arm 2 (Static Same vs Static Cross, exact same 100 outputs):**
  - Bug `FAR` (`N = 64` bugs): `18–2`, **`p = 0.000402`**.
  - Clean `FRR` (`N = 36` clean): `1–15`, **`p = 0.000519`** (static cross-family rejected `32/36` valid solutions).
- **Arm 3 vs Arm 4 (Executable Cross 7B vs Executable Same 1.5B, `100/100` identical ground-truth outcomes):**
  - **Overall admission accuracy (`80/100` vs `62/100`):** **`24–6`**, exact McNemar **`p = 0.001431`**.
  - **Clean `FRR` (`N = 39` clean):** `16–4` (`35.90%` vs `66.67%`, `−30.8 pp`), exact McNemar **`p = 0.011818`**.

---

## 2. Core Empirical Takeaway — Honest Deconfounding of Execution, Scale, and Family

Adding the **scale-matched `7B` same-family control (`Arm 5`, `qwen2.5:7b`)** cleanly separates three mechanisms that are often conflated in multi-agent benchmarks:

1. **Executable `EvidenceCertificate` is the decisive mechanism (`20×` over static 7B review at the same token budget):** `olmo3-direct` (`7B`) scored only `MCC = 0.0278` (`88.89%` Clean FRR) under static prose review (`Arm 2`), but jumped to **`MCC = 0.5723`** (`Arm 3`) when executing a differential oracle in a sandbox. Similarly, `qwen2.5:7b` executable oracle scored **`MCC = 0.5529`** (`Arm 5`).
2. **Oracle capacity matters strongly for weak (`1.5B`) producers (~95% of the Arm 4 → Arm 3 jump):** upgrading the executable oracle from `qwen2.5:1.5b` (`Arm 4`, `MCC = 0.1539`, `33` `HOLD`s) to `qwen2.5:7b` (`Arm 5`, `MCC = 0.5529`, `0` `HOLD`s) delivered `+0.3990 MCC` even within the same `Qwen2.5` family, because a `7B` model rarely shares the elementary coding failures of a `1.5B` model.
3. **Pure cross-family delta at matched `7B` scale on a `1.5B` producer is small and directional:** `olmo3-direct` (`Arm 3`) edged out `qwen2.5:7b` (`Arm 5`) by `+0.0194 MCC`, `+1.87 pp` Balanced Accuracy, and `−5.77 pp` Clean FRR (`35.90%` vs `41.67%`), while `qwen2.5:7b` had slightly lower Bug FAR (`7.81%` vs `9.84%`).

> **Why Symmetric `7B → 7B` Testing Is Next (`Arm 6`):** Evaluating a `1.5B` producer with a `7B` same-family oracle already introduces a `5×` capacity gap. A clean test of pure cross-family blind-spot orthogonality requires a **symmetric `7B → 7B` paired study** (`qwen2.5:7b` producer verified on the exact same 100 outputs by both `qwen2.5:7b` and `olmo3-direct:latest`), which is queued next.
