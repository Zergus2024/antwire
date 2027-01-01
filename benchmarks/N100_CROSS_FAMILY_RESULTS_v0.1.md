# AntWire — Live `N = 100` 6-Arm Verification Study: Static vs. Executable, Scale Deconfounding & Symmetric `7B → 7B` Cross-Family Quorum (Zero Human Tests)

- **Arm 1 & 2 Raw JSON (Static Same-Family vs Static Cross-Family):** [antwire_n100_cross_vs_same_ollama_report.json](results/antwire_n100_cross_vs_same_ollama_report.json) (`SHA-256: f2bff5661d31b36d9e6c0e9a28704a84b040d70ad34858adcd831745b0e43239`)
- **Arm 3 Raw JSON (Executable Cross-Family 7B Oracle on 1.5B Producer):** [antwire_n100_exec_oracle_ollama_report.json](results/antwire_n100_exec_oracle_ollama_report.json) (`SHA-256: 25fc66a46cfb0cc94374f10b108246a606b192b3b07f2149ae9a5e0eb8e08888`)
- **Arm 4 Raw JSON (Executable Same-Family 1.5B Oracle on 1.5B Producer):** [antwire_n100_exec_same_oracle_ollama_report.json](results/antwire_n100_exec_same_oracle_ollama_report.json) (`SHA-256: a55bdb3e5ae96009bb1712656d89972589ee4f0a2b65a7c6749f5aaac3c079d3`)
- **Arm 5 Raw JSON (Scale-Matched 7B Same-Family Oracle `qwen2.5:7b` on 1.5B Producer):** [antwire_n100_exec_qwen7b_oracle_ollama_report.json](results/antwire_n100_exec_qwen7b_oracle_ollama_report.json) (`SHA-256: be2c6c51c44fdb505010b3929547b0b541497b529b4f9a58c0ecdbfbbbeff4c7`)
- **Arm 6 Raw JSON (Symmetric `7B → 7B` Paired Study: `qwen2.5:7b` Producer → Same-7B vs Cross-7B vs 2-of-2 Quorum):** [antwire_n100_symmetric_7b_paired_ollama_report.json](results/antwire_n100_symmetric_7b_paired_ollama_report.json) (`SHA-256: 85c44616d5f50eef68ab7ee157a3da33ed17776785e7358eb3901344b5855885`)
- **Scripts:** [run_n100_cross_family_vs_same_family_ollama.py](run_n100_cross_family_vs_same_family_ollama.py) & [run_n100_executable_cross_family_oracle_ollama.py](run_n100_executable_cross_family_oracle_ollama.py)

---

## 1. Part I — Weak (`1.5B`) Producer: Static vs. Executable & Capacity Deconfounding (`N = 100`)

| Verification Arm (`N = 100`, Producer `qwen2.5:1.5b`) | Verifier Model | Verifier Tokens | `HOLD` | Bug FAR (lower = safer) | Clean FRR (lower = usable) | Balanced Accuracy | **MCC** |
|---|---|---:|---:|---:|---:|---:|---:|
| **Arm 1: Static Same-Family (1.5B)** | `qwen2.5:1.5b` | 51,147 | — | `22 / 64` (**`34.38%`**, CI `[23.9%, 46.6%]`) | `18 / 36` (**`50.00%`**, CI `[34.5%, 65.5%]`) | `57.81%` | `0.1531` |
| **Arm 2: Static Cross-Family (7B)** | `olmo3-direct` | 45,511 | — | `6 / 64` (**`9.38%`**, CI `[4.4%, 19.0%]`) | `32 / 36` (**`88.89%`**, CI `[74.7%, 95.6%]`) | `50.87%` | `0.0278` |
| **Arm 4: Executable Same-Family (1.5B)** | `qwen2.5:1.5b` | 46,869 | 33 | `12 / 61` (**`19.67%`**, CI `[11.6%, 31.3%]`) | `26 / 39` (**`66.67%`**, CI `[51.0%, 79.4%]`) | `56.83%` | `0.1539` |
| **Arm 5: Executable Same-Family (7B)** | `qwen2.5:7b` | **43,937** | **0** | **`5 / 64` (`7.81%`, CI `[3.4%, 17.0%]`)** | `15 / 36` (**`41.67%`**, CI `[27.1%, 57.8%]`) | **`75.26%`** | **`0.5529`** |
| **Arm 3: Executable Cross-Family (7B)** | `olmo3-direct` | 46,021 | **0** | `6 / 61` (**`9.84%`**, CI `[4.6%, 19.8%]`) | **`14 / 39` (`35.90%`, CI `[22.7%, 51.6%]`)** | **`77.13%`** | **`0.5723`** |

---

## 2. Part II — Arm 6: Symmetric `7B → 7B` Paired Study (Zero Capacity Gap, `N = 100` Fixed `qwen2.5:7b` Cache)

To remove the `5×` producer–verifier capacity gap completely, `qwen2.5:7b` generated **one fixed `temp = 0` cache of 100 solutions** (`79` truly correct, `21` subtle 7B bugs), and both `7B` executable oracles evaluated the **exact same 100 outputs**:

| Arm 6 Verifier (`N = 100`, Producer `qwen2.5:7b`, `79` clean / `21` buggy) | Bug FAR (lower = safer) | Clean FRR (lower = usable) | Balanced Accuracy | **MCC** |
|---|---:|---:|---:|---:|
| **Verifier A: Same-Family 7B Executable Oracle** (`qwen2.5:7b`) | `11 / 21` (**`52.38%`**, CI `[32.4%, 71.7%]`) | `27 / 79` (**`34.18%`**, CI `[24.7%, 45.2%]`) | `56.72%` | `0.1134` |
| **Verifier B: Cross-Family 7B Executable Oracle** (`olmo3-direct`) | `10 / 21` (**`47.62%`**, CI `[28.3%, 67.6%]`) | `27 / 79` (**`34.18%`**, CI `[24.7%, 45.2%]`) | `59.10%` | `0.1528` |
| **2-of-2 Cross-Family Quorum (`A AND B`)** | **`6 / 21` (`28.57%`, CI `[13.8%, 50.0%]`)** | `38 / 79` (**`48.10%`**, CI `[37.4%, 59.0%]`) | **`61.66%`** | **`0.1904`** (**`+67.9%` vs Same-7B!**) |

### Blind-Spot Decorrelation & Paired Exact McNemar (`Arm 6`)
- **Single Cross-7B vs Single Same-7B:** `overall_acc 16–15 (p = 1.0)`, `bug_far 5–4 (p = 1.0)`, `clean_frr 11–11 (p = 1.0)` — **honest null for replacing one equal-strength 7B verifier with a single cross-family 7B verifier.**
- **Why 2-of-2 Cross-Family Quorum Works (`60%` Family-Specific Blind Spots!):** across the `21` subtle 7B bugs, `both_caught = 6`, `both_missed = 6`, **`only_same_missed = 5`, `only_cross_missed = 4`** (`9 / 15 = 60%` of missed bugs were family-specific!). Requiring **2-of-2 Cross-Family Quorum (`A AND B`)** cuts Bug FAR nearly in half (**`52.38% → 28.57%`**, `5–0`, `p = 0.0625` vs Same-7B; `4–0`, `p = 0.125` vs Cross-7B) and boosts MCC **`+67.9%` (`0.1134 → 0.1904`)**, at an explicit **`+13.9 pp` Clean FRR tradeoff** (`34.18% → 48.10%`, `p = 0.000977`) — the exact operating point of a conservative high-assurance `ACT_IRREVERSIBLE` gate.

---

## 3. Synthesized Takeaway Across All 6 Arms (`N = 100`, Zero Human Tests)

1. **Executable `EvidenceCertificate` dominates static review (`20×` MCC at matched token budget):** static `7B` cross-family prose review (`Arm 2`) collapsed to `MCC = 0.0278` (`88.9%` FRR), whereas `7B` executable differential oracles jumped to `0.5529–0.5723` (`Arms 3 & 5`).
2. **Capacity dominates when verifying weak (`1.5B`) producers:** ~95% of the `Arm 4 → Arm 3` jump (`0.1539 → 0.5529`) came from upgrading `1.5B → 7B` executable oracle capacity, with a small directional cross-family edge (`+0.019 MCC`).
3. **At equal (`7B → 7B`) strength, Cross-Family *Quorum* — not a single verifier swap — unlocks error decorrelation:** a single same-scale cross-family verifier barely moves the needle (`MCC 0.113 → 0.153`, `p = 1.0`), but because **`9/15 (60%)`** of missed subtle 7B bugs are family-specific, AntWire's **2-of-2 Cross-Family Quorum** cuts Bug FAR **`52.4% → 28.6%` (`5–0`)** and raises MCC **`+67.9%` (`0.113 → 0.190`)** by trading `+13.9 pp` conservative `HOLD`/rejects. *(Mirror direction `olmo3-direct` 7B producer → `olmo3` vs `qwen2.5:7b` is queued next as Arm 7.)*
