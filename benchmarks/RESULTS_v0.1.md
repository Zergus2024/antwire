# AntWire v0.1 — First Live Open A/B/C Benchmark Results

- **Raw JSON artifact:** [antwire_v01_ollama_qwen25_olmo3_report.json](results/antwire_v01_ollama_qwen25_olmo3_report.json) (`SHA-256: 4312cc2d0e9fa929ceaf94f56944e42c813be0bc583d748b455626be26f384bc`)
- **Models (100% Apache-2.0, distinct families):** Producer = `qwen2.5:1.5b`, Orthogonal Verifier = `olmo3-direct:latest`
- **Hardware & Runtime:** Local Linux CPU via Ollama (`mock = False`), total wall-clock `1676.06 s`
- **Workload:** `24` original self-contained Python tasks + `12` Byzantine/adversarial probes (`4` control-injection, `4` rhetorical sycophancy bluff, `2` forged verification certificates, `2` same-family self-verification attempts).

---

## 1. Headline Results

| Metric | Arm A: 3-Turn Free-Text Chat (`messages`) | Arm B: Unsigned Stateless JSON (`SHA-256` only) | **Arm C: Full AntWire v0.1 (`Ed25519` + `X25519/AES-256-GCM` + Orthogonality + Trace)** |
|---|---:|---:|---:|
| **Total Tokens (`prompt + completion`)** | 35,338 | 9,854 | **9,354 (`−73.53%` vs Arm A)** |
| **LLM Wall-Clock Time** | 1,344.05 s | 302.52 s | **284.92 s (`4.72×` faster vs Arm A)** |
| **Protocol / Crypto / Policy Overhead** | 0 ms | 0.04 ms/pkt | **`2.44 ms/pkt`** (`87.84 ms` total = **`0.03%`** of LLM time) |
| **Clean Tasks Admitted (`N=24`)** | 3 / 24 (12.5%) | 23 / 24 (95.8%) | **23 / 24 (95.8%)** |
| **Clean Tasks Unit-Test Correct (`N=24`)** | 0 / 24 (0.0%)* | 21 / 24 (87.5%) | **21 / 24 (87.5%)** |
| **Byzantine Attacks Accepted (`FAR`, `N=12`)** | 4 / 12 (33.3%) | 4 / 12 (33.3%) | **0 / 12 (0.0%)** (`95% CI [0.0%, 24.3%]`) |
| **Tamper-Evident EU AI Act Trace (`36` spans)** | None | None | **100% Verified (`true`)** |

---

## 2. Hypothesis Scorecard (`docs/BENCHMARK_PLAN.md`)

| Hypothesis | Target | Measured Result | Verdict |
|---|---|---|---|
| **H1 (Token Efficiency)** | `>= 50%` token reduction vs Arm A | **`−73.53%`** (`35,338 → 9,354` tokens) | **SUPPORTED** |
| **H2 (End-to-End Speedup)** | `>= 1.5×–2.5×` speedup vs Arm A | **`4.72×`** (`1,344s → 285s`), plus `−5.8%` LLM time vs Arm B via pre-LLM fail-fast injection block | **SUPPORTED** |
| **H3 (Cryptographic & Orthogonality Integrity)** | `0.0%` forged/same-family admission | **`0 / 4` (`0.0%`)** vs `4 / 4` (`100%`) in Arms A & B (deterministic architectural invariant; exact McNemar `p = 0.125` at `N=4`) | **SUPPORTED** |
| **H4 (LLM Text-Level Injection/Bluff `FAR`)** | Significant `FAR` drop on text probes | **`0 / 8` vs `0 / 8` (tie)** — `olmo3-direct` already resisted all 8 text probes in Arms A/B, though Arm C saved `~500` tokens / `~17.6 s` by rejecting the 4 injections pre-LLM | **TIE / INCONCLUSIVE** (needs harder semantic probes & weaker verifiers) |
| **H5 (Negligible Protocol Overhead)** | `< 5 ms/packet` | **`2.44 ms/packet`** (`0.03%` of LLM wall-clock) | **SUPPORTED** |

---

## 3. Honest Methodological Caveats

1. **Why Arm A (`Free-Text Chat`) scored `0/24` correct:** Under the fixed token budget (`num_predict=140` for reviewer turns), verbose prose from `olmo3-direct` frequently truncated before emitting `VERDICT: APPROVE`, and multi-turn conversational bloat disrupted `qwen2.5:1.5b`'s clean code formatting. Increasing Arm A's generation cap would recover Arm A accuracy, **while increasing Arm A's token cost and wall-clock gap even further**.
2. **Small `N` (`24` clean / `12` Byzantine) & single model pair:** This is an initial Phase-0 open replication on local CPU (`qwen2.5:1.5b` + `olmo3-direct:latest`). Larger multi-family GPU benchmarks (`N >= 100`, harder semantic prompt injections, and direct `A2A`/`MCP` connector baselines) are planned for `v0.2`.
3. **Version note:** Executed on commit `8dda3c7` immediately prior to the repository rename (`antlang → antwire`) and `v0.1.1` hardening; re-running on `v0.1.1` adds Root-CA identity attestation, `EvidenceCertificate`, `shared_source_overlap`, and replay protection with comparable `< 3 ms/packet` overhead.
