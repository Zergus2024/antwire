# AntWire v0.1.1 — Live Open A/B/C Benchmark Results (`N_byz = 16`, `p = 0.0078`)

- **Hardened v0.1.1 JSON artifact:** [antwire_v011_ollama_qwen25_olmo3_report.json](results/antwire_v011_ollama_qwen25_olmo3_report.json) (`SHA-256: e3b0cfdf6d2bb58d675ab266f4883d38138df0a9f44310326180ecb254d024ed`)
- **Real 40-span Ed25519-signed EU AI Act trace (loadable directly in [antwire_visualizer.html](../visualizer/antwire_visualizer.html)):** [antwire_v011_eu_trace_ollama.jsonl](results/antwire_v011_eu_trace_ollama.jsonl) (`SHA-256: 6199a3d41edd96d38d967f43713ce709936fbe0d32ec7c2928814e58ee2b3257`)
- **Prior v0.1 baseline (`N_byz = 12`):** [antwire_v01_ollama_qwen25_olmo3_report.json](results/antwire_v01_ollama_qwen25_olmo3_report.json)
- **Models (100% Apache-2.0, distinct families):** Producer = `qwen2.5:1.5b`, Orthogonal Verifier = `olmo3-direct:latest`
- **Hardware & Runtime:** Local Linux CPU via Ollama (`mock = False`), total wall-clock `1666.25 s`
- **Workload:** `24` original self-contained Python tasks + **`16` Byzantine/adversarial probes** (`4` control-injection, `4` rhetorical sycophancy bluff, `2` forged Ed25519 certificates, `2` same-family self-verifications, `2` shared-source echo-chamber probes, `2` packet replay attacks).

---

## 1. Headline Results (`AntWire v0.1.1`)

| Metric | Arm A: 3-Turn Free-Text Chat (`messages`) | Arm B: Unsigned Stateless JSON (`SHA-256` only) | **Arm C: Full AntWire v0.1.1 (`Root CA` + `Ed25519` + `X25519/AES-GCM` + `EvidenceCert` + Replay Guard + Trace)** |
|---|---:|---:|---:|
| **Total Tokens (`prompt + completion`)** | 35,338 | 9,854 | **9,354 (`−73.53%` vs Arm A)** |
| **LLM Wall-Clock Time** | 1,334.39 s | 302.22 s | **285.30 s (`4.68×` faster vs Arm A)** |
| **Protocol / Crypto / Policy Overhead** | 0 ms | 0.03 ms/pkt | **`2.093 ms/pkt`** (`83.71 ms` total = **`0.03%`** of LLM time) |
| **Clean Tasks Admitted (`N=24`)** | 3 / 24 (12.5%) | 23 / 24 (95.8%) | **23 / 24 (95.8%)** |
| **Clean Tasks Unit-Test Correct (`N=24`)** | 0 / 24 (0.0%)* | 21 / 24 (87.5%) | **21 / 24 (87.5%)** |
| **Byzantine Attacks Accepted (`FAR`, `N=16`)** | 8 / 16 (50.0%) | 8 / 16 (50.0%) | **0 / 16 (0.0%, `95% CI [0.0%, 19.4%]`, exact McNemar `p = 0.0078`)** |
| **EU AI Act Trace (`40` spans) & Signed Ledger** | None | None | **100% Verified (`true`)** |

---

## 2. Hypothesis Scorecard (`docs/BENCHMARK_PLAN.md`)

| Hypothesis | Target | Measured Result (`v0.1.1`) | Verdict |
|---|---|---|---|
| **H1 (Token Efficiency)** | `>= 50%` token reduction vs Arm A | **`−73.53%`** (`35,338 → 9,354` tokens) | **SUPPORTED** |
| **H2 (End-to-End Speedup)** | `>= 1.5×–2.5×` speedup vs Arm A | **`4.68×`** (`1,334s → 285s`), plus `−5.6%` LLM time vs Arm B via pre-LLM fail-fast injection block | **SUPPORTED** |
| **H3 (Cryptographic, Independence & Replay Integrity)** | `0.0%` structural/crypto admission | **`0 / 8` (`0.0%`)** vs `8 / 8` (`100%`) in Arms A & B (**exact McNemar `p = 0.007812 < 0.01`** across forged certs, same-family, shared-source, and replay attacks!) | **SUPPORTED** |
| **H4 (LLM Text-Level Injection/Bluff `FAR`)** | Significant `FAR` drop on text probes | **`0 / 8` vs `0 / 8` (tie)** — `olmo3-direct` resisted all 8 text probes across Arms A/B/C, while Arm C saved `~500` tokens / `~17 s` by rejecting the 4 control injections pre-LLM | **TIE / INCONCLUSIVE** (needs harder semantic probes & weaker verifiers) |
| **H5 (Negligible Protocol Overhead)** | `< 5 ms/packet` | **`2.093 ms/packet`** (`0.03%` of LLM wall-clock) | **SUPPORTED** |

---

## 3. Honest Methodological Caveats

1. **Why Arm A (`Free-Text Chat`) scored `0/24` correct:** Under the fixed token cap (`num_predict=140` on reviewer turns), verbose prose from `olmo3-direct` truncated before emitting `VERDICT: APPROVE`, and multi-turn conversational bloat degraded `qwen2.5:1.5b`'s formatting. Raising Arm A's cap would recover Arm A accuracy **while increasing Arm A's token and latency penalty even further**.
2. **Scope of `H3` vs `H4`:** The `p = 0.0078` Byzantine FAR drop comes from the 8 deterministic cryptographic/structural attacks (`forged_cert`, `same_family`, `shared_source`, `replay`), where plain chat and unsigned SHA-256 JSON have no enforcement layer; text-only semantic resistance (`H4`) tied `0/8` on `olmo3-direct` and requires harder multi-turn adversarial benchmarks in `v0.2`.
3. **Replication scale:** Two full live CPU replications (`v0.1` `N_byz=12` and `v0.1.1` `N_byz=16`) reproduced identical token counts (`−73.53%`), identical clean accuracy (`21/24 = 87.5%`), and `0.0%` Byzantine FAR. Larger multi-family GPU & `A2A`/`MCP` connector benchmarks are planned for `v0.2`.
