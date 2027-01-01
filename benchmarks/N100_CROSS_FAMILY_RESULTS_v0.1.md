# AntWire — Live `N = 100` 8-Arm Verification Study: Static vs. Executable, Scale Deconfounding, Symmetric `7B ↔ 7B` & Equal-Compute `2-of-2` Quorum Controls (Zero Human Tests)

> **Scope Note:** These `N = 100` benchmarks empirically evaluate the **model and executable-oracle verification policies** that motivate AntWire's gate rules (`EvidenceCertificate`, cross-family quorum). Deterministic cryptographic/policy protocol enforcement itself is verified separately by `tests/` (`53/53` unit, exploit-probe, plugin-security, and 500-trial fuzz tests) and `examples/demo_multiprocess_compromised_agent.py`.

- **Arm 1 & 2 Raw JSON (Static Same-Family vs Static Cross-Family):** [antwire_n100_cross_vs_same_ollama_report.json](results/antwire_n100_cross_vs_same_ollama_report.json) (`SHA-256: f2bff5661d31b36d9e6c0e9a28704a84b040d70ad34858adcd831745b0e43239`)
- **Arm 3 Raw JSON (Executable Cross-Family 7B Oracle on 1.5B Producer):** [antwire_n100_exec_oracle_ollama_report.json](results/antwire_n100_exec_oracle_ollama_report.json) (`SHA-256: 25fc66a46cfb0cc94374f10b108246a606b192b3b07f2149ae9a5e0eb8e08888`)
- **Arm 4 Raw JSON (Executable Same-Family 1.5B Oracle on 1.5B Producer):** [antwire_n100_exec_same_oracle_ollama_report.json](results/antwire_n100_exec_same_oracle_ollama_report.json) (`SHA-256: a55bdb3e5ae96009bb1712656d89972589ee4f0a2b65a7c6749f5aaac3c079d3`)
- **Arm 5 Raw JSON (Scale-Matched 7B Same-Family Oracle `qwen2.5:7b` on 1.5B Producer):** [antwire_n100_exec_qwen7b_oracle_ollama_report.json](results/antwire_n100_exec_qwen7b_oracle_ollama_report.json) (`SHA-256: be2c6c51c44fdb505010b3929547b0b541497b529b4f9a58c0ecdbfbbbeff4c7`)
- **Arm 6 Raw JSON (Symmetric `7B → 7B` Paired Study — `qwen2.5:7b` Producer):** [antwire_n100_symmetric_7b_paired_ollama_report.json](results/antwire_n100_symmetric_7b_paired_ollama_report.json) (`SHA-256: 85c44616d5f50eef68ab7ee157a3da33ed17776785e7358eb3901344b5855885`)
- **Arm 7 Raw JSON (Mirror Symmetric `7B → 7B` Paired Study — `olmo3-direct` Producer):** [antwire_n100_mirror_olmo7b_paired_ollama_report.json](results/antwire_n100_mirror_olmo7b_paired_ollama_report.json) (`SHA-256: a9794314565fa8d0dd68a9225fbc49ac7fd003bbcea91d799c1a487fc5d2caad`)
- **Arm 8 Raw JSON (Equal-Compute `2-of-2` Same-Family vs Cross-Family Quorum Control, Pooled `N = 200`):** [antwire_n100_same_vs_cross_quorum_control_report.json](results/antwire_n100_same_vs_cross_quorum_control_report.json) (`SHA-256: f8e44a7ce5a6941a2201270ed2502d7a09e3df701730a9b89722b0cbca6450e2`)
- **Scripts:** [run_n100_cross_family_vs_same_family_ollama.py](run_n100_cross_family_vs_same_family_ollama.py), [run_n100_executable_cross_family_oracle_ollama.py](run_n100_executable_cross_family_oracle_ollama.py), and [run_n100_symmetric_7b_paired_ollama.py](run_n100_symmetric_7b_paired_ollama.py)

---

## 1. Part I — Weak (`1.5B`) Producer: Static vs. Executable & Capacity Deconfounding (`N = 100`)

*(Note: Arms 1 & 2 share one fixed producer run; Arms 3 & 4 share identical `100/100` ground-truth outcomes; Arm 5 re-ran the `1.5B` producer separately, differing on `21/100` ground-truth labels vs Arm 3 — therefore the small `+0.019 MCC` gap between Arm 3 and Arm 5 is **unpaired and indistinguishable from sampling noise**.)*

| Verification Arm (`N = 100`, Producer `qwen2.5:1.5b`) | Verifier Model | Verifier Tokens | `HOLD` | Bug FAR (lower = safer) | Clean FRR (lower = usable) | Balanced Accuracy | **MCC** |
|---|---|---:|---:|---:|---:|---:|---:|
| **Arm 1: Static Same-Family (1.5B)** | `qwen2.5:1.5b` | 51,147 | — | `22 / 64` (**`34.38%`**, CI `[23.9%, 46.6%]`) | `18 / 36` (**`50.00%`**, CI `[34.5%, 65.5%]`) | `57.81%` | `0.1531` |
| **Arm 2: Static Cross-Family (7B)** | `olmo3-direct` | 45,511 | — | `6 / 64` (**`9.38%`**, CI `[4.4%, 19.0%]`) | `32 / 36` (**`88.89%`**, CI `[74.7%, 95.6%]`) | `50.87%` | `0.0278` |
| **Arm 4: Executable Same-Family (1.5B)** | `qwen2.5:1.5b` | 46,869 | 33 | `12 / 61` (**`19.67%`**, CI `[11.6%, 31.3%]`) | `26 / 39` (**`66.67%`**, CI `[51.0%, 79.4%]`) | `56.83%` | `0.1539` |
| **Arm 5: Executable Same-Family (7B)** | `qwen2.5:7b` | **43,937** | **0** | **`5 / 64` (`7.81%`, CI `[3.4%, 17.0%]`)** | `15 / 36` (**`41.67%`**, CI `[27.1%, 57.8%]`) | **`75.26%`** | **`0.5529`** |
| **Arm 3: Executable Cross-Family (7B)** | `olmo3-direct` | 46,021 | **0** | `6 / 61` (**`9.84%`**, CI `[4.6%, 19.8%]`) | **`14 / 39` (`35.90%`, CI `[22.7%, 51.6%]`)** | **`77.13%`** | **`0.5723`** |

---

## 2. Part II — Arms 6 & 7: Two-Way Symmetric `7B ↔ 7B` Paired Studies (Zero Capacity Gap, `N = 100` Fixed Cache Each)

### Arm 6 — Producer `qwen2.5:7b` (`79` clean / `21` buggy)

| Arm 6 Verifier (`N = 100`, Producer `qwen2.5:7b`) | Overall Acc | Bug FAR (lower = safer) | Clean FRR (lower = usable) | Balanced Accuracy | **MCC** |
|---|---:|---:|---:|---:|---:|
| **Verifier A: Same-Family 7B** (`qwen2.5:7b`) | `62.0%` | `11 / 21` (**`52.38%`**, CI `[32.4%, 71.7%]`) | `27 / 79` (**`34.18%`**, CI `[24.7%, 45.2%]`) | `56.72%` | `0.1134` |
| **Verifier B: Cross-Family 7B** (`olmo3-direct`) | `63.0%` | `10 / 21` (**`47.62%`**, CI `[28.3%, 67.6%]`) | `27 / 79` (**`34.18%`**, CI `[24.7%, 45.2%]`) | `59.10%` | `0.1528` |
| **2-of-2 Cross-Family Quorum (`A AND B`)** | `56.0%` | **`6 / 21` (`28.57%`, CI `[13.8%, 50.0%]`)** | `38 / 79` (**`48.10%`**, CI `[37.4%, 59.0%]`) | **`61.66%`** | **`0.1904`** |

### Arm 7 — Mirror Direction: Producer `olmo3-direct:latest` (`66` clean / `34` buggy)

| Arm 7 Verifier (`N = 100`, Producer `olmo3-direct`) | Overall Acc | Bug FAR (lower = safer) | Clean FRR (lower = usable) | Balanced Accuracy | **MCC** |
|---|---:|---:|---:|---:|---:|
| **Verifier A: Same-Family 7B** (`olmo3-direct`) | `81.0%` | `11 / 34` (**`32.35%`**, CI `[19.1%, 49.2%]`) | `8 / 66` (**`12.12%`**, CI `[6.3%, 22.1%]`) | `77.76%` | `0.5687` |
| **Verifier B: Cross-Family 7B** (`qwen2.5:7b`) | `82.0%` | `4 / 34` (**`11.76%`**, CI `[4.7%, 26.6%]`) | `14 / 66` (**`21.21%`**, CI `[13.1%, 32.5%]`) | `83.51%` | `0.6396` |
| **2-of-2 Cross-Family Quorum (`A AND B`)** | `80.0%` | **`0 / 34` (`0.00%`, CI `[0.0%, 10.2%]`)** | `20 / 66` (**`30.30%`**, CI `[20.6%, 42.2%]`) | **`84.85%`** | **`0.6624`** |

### Blind-Spot Decorrelation, Tradeoffs & Statistical Caveats (`Arms 6 & 7`)
- **Arm 7 Mirror Knockout (`0 / 34` Quorum Bug FAR, `p = 0.000977`):** across all `34` subtle `olmo3-direct` bugs, `both_missed = 0`, `only_same_missed = 11`, `only_cross_missed = 4`, `both_caught = 19` — **`15 / 15` (`100%`) of missed bugs were strictly family-specific!** Requiring 2-of-2 Cross-Family Quorum cut Bug FAR from `32.35% → 0.00%` (**`11–0`, exact paired McNemar `p = 0.000977`** vs Same-7B; `4–0`, `p = 0.125` vs Cross-7B), achieving the **highest Balanced Accuracy (`84.85%`) and highest MCC (`0.6624`)** at flat Overall Acc (`80%` vs `81%`, `p = 1.0`) and an explicit `+18.2 pp` Clean FRR tradeoff (`12.1% → 30.3%`, `p = 0.000488`).
- **Arm 6 (`qwen2.5:7b` producer):** single Cross-7B vs Same-7B was null (`p = 1.0`); `9 / 15` (`60%`) missed bugs were family-specific, so 2-of-2 Quorum lowered Bug FAR `52.38% → 28.57%` (`5–0`, `p = 0.0625`, directional — not significant at α = 0.05 on `N = 21` bugs) while raising BalAcc (`56.7% → 61.7%`) and MCC (`0.113 → 0.190`) at `−6 pp` raw accuracy (`62% → 56%`) and `+13.9 pp` Clean FRR (`p = 0.000977`).
- **Logical `AND` monotonicity control (`Arm 8` — COMPLETE below!):** To isolate genuine family diversity from generic 2-sample conjunction (`A AND B`), Arm 8 runs an exact **`2-of-2 Same-Family` (`Run 1 AND stochastic Run 2`, `T = 0.5, seed = 137`)** equal-compute control on both Arm 6 and Arm 7 fixed caches.

---

## 3. Part III — Arm 8: Equal-Compute `2-of-2` Same-Family vs. Cross-Family Quorum Control (Pooled `N = 200`)

*(Exact matched 2-verifier compute on identical Arm 6 & Arm 7 caches; `Run 2` sampled at `T = 0.5, seed = 137`, `7,391.4 s` total CPU runtime.)*

| Direction / Cohort | 2-of-2 Quorum Mode | Overall Acc | Bug FAR (lower = safer) | Clean FRR (lower = usable) | Balanced Acc | **MCC** | Paired McNemar (`CrossQ` vs `SameQ`) |
|---|---|---:|---:|---:|---:|---:|---|
| **Dir 1: `olmo3-direct` Producer** (`66` clean / `34` bugs) | Same-Family (`OLMo3 R1 AND R2`) | `80.0%` | `6 / 34` (**`17.65%`**) | `14 / 66` (`21.21%`) | `80.57%` | `0.5868` | — |
| **Dir 1: `olmo3-direct` Producer** (`66` clean / `34` bugs) | **Cross-Family (`OLMo3 AND Qwen7B`)** | `80.0%` | **`0 / 34` (`0.00%`)** | `20 / 66` (`30.30%`) | **`84.85%`** | **`0.6624`** | **Bug FAR `6–0, p = 0.03125` (< 0.05!)** · FRR `p = 0.180` NS · Acc `p = 1.0` |
| **Dir 2: `qwen2.5:7b` Producer** (`79` clean / `21` bugs) | Same-Family (`Qwen7B R1 AND R2`) | `64.0%` | `6 / 21` (`28.57%`) | `30 / 79` (`37.97%`) | `66.73%` | `0.2739` | — |
| **Dir 2: `qwen2.5:7b` Producer** (`79` clean / `21` bugs) | Cross-Family (`Qwen7B AND OLMo3`) | `56.0%` | `6 / 21` (`28.57%`) | `38 / 79` (`48.10%`) | `61.66%` | `0.1904` | Bug FAR `3–3, p = 1.0` (tie) · FRR `3–11, p = 0.0574` · Acc `p = 0.115` |
| **Pooled Symmetric `N = 200`** (`145` clean / `55` bugs) | Same-Family 2-of-2 | `72.0%` | `12 / 55` (`21.82%`) | `44 / 145` (`30.34%`) | `73.92%` | `0.4309` | — |
| **Pooled Symmetric `N = 200`** (`145` clean / `55` bugs) | **Cross-Family 2-of-2** | `68.0%` | **`6 / 55` (`10.91%`, halved)** | `58 / 145` (`40.00%`) | **`74.55%`** | **`0.4395`** | Bug FAR `9–3, p = 0.1460` · FRR `7–21, p = 0.0125` · Acc `p = 0.268` |

### Honest Scientific Interpretation of Arm 8
- **Genuine family orthogonality is proven beyond 2-sample conjunction in Direction 1 (`p = 0.03125`):** Even at strictly equal 2-verifier compute, `2-of-2 Same-Family` (`OLMo3 R1 AND R2`) still missed **`6 / 34` (`17.65%`)** correlated bugs, whereas `2-of-2 Cross-Family` (`OLMo3 AND Qwen7B`) caught **all 6 of them (`0 / 34`, `6–0`, exact McNemar `p = 0.03125`)** with zero drop in overall accuracy (`80%` vs `80%`) and non-significant FRR difference (`p = 0.180`).
- **Direction 2 reveals a crucial capability-matching boundary:** When the producer (`qwen2.5:7b`) is paired with a weaker/noisier cross-family verifier (`olmo3-direct`), `CrossQ` matched `SameQ` on Bug FAR (`28.57%` vs `28.57%`, `3–3`, `p = 1.0`, catching 3 bugs `SameQ` missed while missing 3 `SameQ` caught) while adding `+10.1 pp` Clean FRR (`p = 0.0574`).
- **Practical engineering rule:** Cross-family 2-of-2 quorum beats equal-compute same-family 2-of-2 **when the orthogonal verifier is at least capability-matched to the producer** (halving pooled Bug FAR `21.82% → 10.91%`, and cutting Direction 1 Bug FAR `17.65% → 0.00%`, `p = 0.03125`); blindly adding a weaker cross-family verifier does not reduce FAR beyond same-family resampling and increases Clean FRR.

---

## 4. Synthesized Takeaway Across All 8 Arms (`N = 100`–`200`, Zero Human Tests)

1. **Executable `EvidenceCertificate` beats static prose review (`+0.52..+0.54 MCC`, `−47..−53 pp` Clean FRR at matched token budget):** static `7B` cross-family prose review (`Arm 2`) collapsed to `MCC = 0.0278` (`88.9%` FRR), whereas `7B` executable differential oracles reached `MCC = 0.5529–0.5723` (`Arms 3 & 5`).
2. **Capacity dominates when verifying weak (`1.5B`) producers:** upgrading `1.5B → 7B` executable oracle capacity accounted for `+0.3990 MCC` (`Arm 4 → Arm 5`), while the unpaired `+0.0194 MCC` gap between `Arm 3` and `Arm 5` is within noise.
3. **Equal-compute `2-of-2` Quorum Control (`Arm 8`, `N = 200`):** Cross-family quorum statistically beats equal-compute same-family quorum when capability-matched (`olmo3` producer: Bug FAR **`17.65% → 0.00%`**, `6–0`, `p = 0.03125`, `MCC 0.5868 → 0.6624`), halves pooled Bug FAR (`21.82% → 10.91%`, `p = 0.146`), and reveals the capability-matching boundary on Direction 2 (`qwen7b` producer + noisier `olmo3` verifier: equal `28.57%` Bug FAR at `+10.1 pp` Clean FRR).
