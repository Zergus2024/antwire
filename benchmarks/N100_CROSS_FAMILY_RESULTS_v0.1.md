# AntWire — Live `N = 100` 2×2 Factorial Study: `{Static, Executable} × {Same-Family, Cross-Family}` Verification (Zero Human Tests)

- **Arm 1 & 2 Raw JSON (Static Same-Family vs Static Cross-Family):** [antwire_n100_cross_vs_same_ollama_report.json](results/antwire_n100_cross_vs_same_ollama_report.json) (`SHA-256: f2bff5661d31b36d9e6c0e9a28704a84b040d70ad34858adcd831745b0e43239`)
- **Arm 3 Raw JSON (Executable Cross-Family Differential Oracle, ZERO Human Tests):** [antwire_n100_exec_oracle_ollama_report.json](results/antwire_n100_exec_oracle_ollama_report.json) (`SHA-256: 25fc66a46cfb0cc94374f10b108246a606b192b3b07f2149ae9a5e0eb8e08888`)
- **Arm 4 Raw JSON (Executable Same-Family Differential Oracle, ZERO Human Tests):** [antwire_n100_exec_same_oracle_ollama_report.json](results/antwire_n100_exec_same_oracle_ollama_report.json) (`SHA-256: a55bdb3e5ae96009bb1712656d89972589ee4f0a2b65a7c6749f5aaac3c079d3`)
- **Scripts:** [run_n100_cross_family_vs_same_family_ollama.py](run_n100_cross_family_vs_same_family_ollama.py) & [run_n100_executable_cross_family_oracle_ollama.py](run_n100_executable_cross_family_oracle_ollama.py)
- **Setup (`mock_mode = False`, local Linux CPU via Ollama, `N = 100` original edge-case tasks across 10 algorithmic families):**
  - **Producer:** `qwen2.5:1.5b` generates solutions from natural-language specifications (`36–39` truly correct, `61–64` truly buggy under hidden ground-truth unit tests — hidden from all verifiers!).
  - **Arm 1 (Static Same-Family):** `qwen2.5:1.5b` statically reviews `qwen2.5:1.5b`'s code (`51,147` verifier tokens).
  - **Arm 2 (Static Cross-Family):** `olmo3-direct:latest` statically reviews `qwen2.5:1.5b`'s code (`45,511` verifier tokens).
  - **Arm 4 (Executable Same-Family `EvidenceCertificate`):** `qwen2.5:1.5b` independently writes a reference oracle + 6 fuzz calls executed in an isolated child subprocess (`46,869` verifier tokens).
  - **Arm 3 (Executable Cross-Family `EvidenceCertificate`):** `olmo3-direct:latest` independently writes a reference oracle + 6 fuzz calls executed in an isolated child subprocess (`46,021` verifier tokens — **fewer tokens than Arm 4 and within `+1.1%` of Arm 2!**).

---

## 1. Complete 2×2 Factorial Results (`N = 100`, Zero Human Tests Given to Verifiers)

| Verification Arm (`N = 100`) | Verifier Model | Verifier Tokens | `HOLD` | Bug FAR (lower = safer) | Clean FRR (lower = usable) | Balanced Accuracy | **Matthews Correlation (`MCC`)** |
|---|---|---:|---:|---:|---:|---:|---:|
| **Arm 1: Static Same-Family** | `qwen2.5:1.5b` | 51,147 | — | `22 / 64` (**`34.38%`**, CI `[23.9%, 46.6%]`) | `18 / 36` (**`50.00%`**, CI `[34.5%, 65.5%]`) | `57.81%` | `0.1531` |
| **Arm 2: Static Cross-Family** | `olmo3-direct` | 45,511 | — | `6 / 64` (**`9.38%`**, CI `[4.4%, 19.0%]`) | `32 / 36` (**`88.89%`**, CI `[74.7%, 95.6%]`) | `50.87%` | `0.0278` |
| **Arm 4: Executable Same-Family Oracle** | `qwen2.5:1.5b` | 46,869 | 33 | `12 / 61` (**`19.67%`**, CI `[11.6%, 31.3%]`) | `26 / 39` (**`66.67%`**, CI `[51.0%, 79.4%]`) | `56.83%` | `0.1539` |
| **Arm 3: Executable Cross-Family Oracle** | `olmo3-direct` | **46,021** | **0** | **`6 / 61` (`9.84%`, CI `[4.6%, 19.8%]`)** | **`14 / 39` (`35.90%`, CI `[22.7%, 51.6%]`)** | **`77.13%`** | **`0.5723`** (**`3.72×` vs Arm 4, `20.6×` vs Arm 2!**) |

### Paired Significance (Exact Two-Sided McNemar Tests)
- **Arm 1 vs Arm 2 (Static Same vs Static Cross, exact same 100 outputs):**
  - Bug `FAR` (`N = 64` bugs): `18–2`, **`p = 0.000402`**.
  - Clean `FRR` (`N = 36` clean): `1–15`, **`p = 0.000519`** (static cross-family rejected `32/36` valid solutions).
- **Arm 3 vs Arm 4 (Executable Cross vs Executable Same, `100/100` identical ground-truth outcomes: `39` clean, `61` buggy):**
  - **Overall admission accuracy (`80/100` vs `62/100`):** **`24–6`**, exact McNemar **`p = 0.001431`**.
  - **Clean `FRR` (`N = 39` clean):** `16–4` (`35.90%` vs `66.67%`, `−30.8 pp`), exact McNemar **`p = 0.011818`**.
  - **Bug `FAR` (`N = 61` bugs):** `8–2` (`9.84%` vs `19.67%`, half the leakage), exact McNemar `p = 0.1094` (directional; underpowered at `N = 61`).

---

## 2. Core Empirical Takeaway — Super-Additive Interaction & Explicit Scope Caveat

At virtually the **exact same verifier token budget (`45.5k–51.1k` tokens)** and with **zero ground-truth tests**, the 2×2 design reveals a **super-additive interaction** between executable evidence and an independent verifier:

1. **Cross-family alone (Static, `Arm 1 → Arm 2`) fails:** `MCC` drops from `0.1531 → 0.0278` because static prose review becomes paranoid (`88.89%` FRR).
2. **Execution alone (Same-Family, `Arm 1 → Arm 4`) stays flat:** `MCC` barely moves (`0.1531 → 0.1539`) because the `1.5B` same-family oracle either crashes/emits `HOLD` (`33/100` tasks, `66.67%` FRR) or agrees on correlated bugs (`19.67%` FAR).
3. **Executable + Cross-Family (`Arm 3`) breaks the FAR/FRR wall:** retains ultra-low **`9.84%` Bug FAR** while slashing **Clean `FRR` to `35.90%`**, lifting **Balanced Accuracy to `77.13%`** and **MCC to `0.5723`** (`p = 0.001431` vs `Arm 4`, using `1.8%` fewer verifier tokens!).

> **Explicit Methodological Caveat (Family vs. Capacity Confound):** In this CPU study, `olmo3-direct:latest` (`7B`) differs from `qwen2.5:1.5b` (`1.5B`) in **both model family and parameter scale**. Consequently, the `Arm 3` vs `Arm 4` jump (`MCC 0.5723` vs `0.1539`, `p = 0.001431`) measures the **combined effect of cross-family diversity and stronger oracle capacity**, not pure family orthogonality at matched parameter count. Isolating pure family orthogonality at matched `7B` scale (e.g., `qwen2.5:7b` vs `olmo3:7b` executable oracles) is a natural follow-up study.
