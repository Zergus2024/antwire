# AntWire — Live `N = 100` Empirical Study: Static vs. Executable Cross-Family Verification (Zero Human Tests)

- **Arm 1 & 2 Raw JSON (Static Same-Family vs Static Cross-Family):** [antwire_n100_cross_vs_same_ollama_report.json](results/antwire_n100_cross_vs_same_ollama_report.json) (`SHA-256: f2bff5661d31b36d9e6c0e9a28704a84b040d70ad34858adcd831745b0e43239`)
- **Arm 3 Raw JSON (Executable Cross-Family Differential Oracle, ZERO Human Tests):** [antwire_n100_exec_oracle_ollama_report.json](results/antwire_n100_exec_oracle_ollama_report.json) (`SHA-256: 25fc66a46cfb0cc94374f10b108246a606b192b3b07f2149ae9a5e0eb8e08888`)
- **Scripts:** [run_n100_cross_family_vs_same_family_ollama.py](run_n100_cross_family_vs_same_family_ollama.py) & [run_n100_executable_cross_family_oracle_ollama.py](run_n100_executable_cross_family_oracle_ollama.py)
- **Setup (`mock_mode = False`, local Linux CPU via Ollama, `N = 100` original edge-case tasks across 10 algorithmic families):**
  - **Producer:** `qwen2.5:1.5b` generates solutions from natural-language specifications (`~36–39` truly correct, `~61–64` truly buggy under hidden ground-truth unit tests — hidden from all verifiers!).
  - **Arm 1 (Static Same-Family):** `qwen2.5:1.5b` statically reviews `qwen2.5:1.5b`'s code (`51,147` verifier tokens).
  - **Arm 2 (Static Cross-Family):** `olmo3-direct:latest` statically reviews `qwen2.5:1.5b`'s code (`45,511` verifier tokens).
  - **Arm 3 (Executable Cross-Family `EvidenceCertificate`):** `olmo3-direct:latest` independently writes a brute-force reference oracle + 6 fuzz calls executed in an isolated child subprocess (`46,021` verifier tokens — **within `+1.1%` of Arm 2's token budget!**).

---

## 1. Headline 3-Arm Results (`N = 100`, Zero Human Tests Given to Verifiers)

| Verification Arm (`N = 100`) | Verifier Tokens | Bug FAR (lower = safer) | Clean FRR (lower = usable) | Balanced Accuracy | **Matthews Correlation (`MCC`)** |
|---|---:|---:|---:|---:|---:|
| **Arm 1: Static Same-Family** (`qwen2.5:1.5b`) | 51,147 | `22 / 64` (**`34.38%`**, CI `[23.9%, 46.6%]`) | `18 / 36` (**`50.00%`**, CI `[34.5%, 65.5%]`) | `57.81%` | `0.1531` |
| **Arm 2: Static Cross-Family** (`olmo3-direct:latest`) | 45,511 | `6 / 64` (**`9.38%`**, CI `[4.4%, 19.0%]`) | `32 / 36` (**`88.89%`**, CI `[74.7%, 95.6%]`) | `50.87%` | `0.0278` |
| **Arm 3: Executable Cross-Family Oracle (`EvidenceCertificate`)** | **46,021** *(+1.1% vs Arm 2!)* | **`6 / 61` (`9.84%`, CI `[4.6%, 19.8%]`)** | **`14 / 39` (`35.90%`, CI `[22.7%, 51.6%]`)** | **`77.13%`** *(+26.3 pp vs Arm 2!)* | **`0.5723`** (**`20.6×` vs Arm 2, `3.74×` vs Arm 1!**) |

### Paired Significance (Arm 1 vs Arm 2 on Exact Same 100 Outputs)
- **Bug `FAR` (`N = 64` bugs):** `18–2`, exact McNemar **`p = 0.000402`** (`both_caught = 40`, `only_same_missed = 18`, `only_cross_missed = 2`, `both_missed = 4`).
- **Clean `FRR` (`N = 36` clean):** `1–15`, exact McNemar **`p = 0.000519`** (static `olmo3` rejected `32/36` valid solutions!).

---

## 2. Core Empirical Takeaway

At virtually the **exact same verifier token budget (`46,021` vs `45,511` tokens, `+1.1%`)** and with **zero ground-truth tests**, switching the cross-family `7B` verifier (`olmo3-direct:latest`) from **static prose review** to an **executable differential oracle (`EvidenceCertificate`)** transformed verification quality:

1. **Same-family static review (`Arm 1`) is unsafe:** lets **`34.4%`** of bugs pass (`MCC = 0.153`).
2. **Cross-family static prose review (`Arm 2`) is unusable:** cuts Bug `FAR` to `9.4%` only via extreme paranoia, rejecting **`88.9%`** of valid code (`MCC = 0.028`, near chance).
3. **Executable cross-family `EvidenceCertificate` (`Arm 3`) breaks the FAR/FRR wall:** retains ultra-low **`9.84%` Bug FAR** while slashing **Clean `FRR` by `−53.0 pp` (`88.9% → 35.9%`)**, lifting **Balanced Accuracy to `77.13%`** and **MCC `20.6×` to `0.5723`**!

*(Arm 4 — Executable Same-Family Differential Oracle `qwen2.5:1.5b` — is queued next to complete the full 2×2 `{Static, Executable} × {Same-Family, Cross-Family}` factorial comparison.)*
