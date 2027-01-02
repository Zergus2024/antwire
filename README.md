# AntWire — The Communication Fabric for Multi-Agent Intelligence

**AntWire (`v0.1.4` — Open RFC & Reference Prototype)** is an open **Epistemic Wire Protocol & Total Policy DSL** enabling Root-CA authenticated, end-to-end encrypted, verifiable communication between heterogeneous AI models, deterministic tools, services, and sensors.

> **One-line positioning:** *FIPA-inspired epistemic semantics + Root-CA identity & Ed25519 attestation + Cedar-inspired total admission policy with cross-family and evidence-source independence controls.*  
> **Name etymology (`Ant` + `Wire`):** Inspired by an anthill where **thousands of specialized agents across distinct roles** coordinate continuously — every agent needs an **authenticated, role-isolated, end-to-end encrypted channel** (`Ed25519` + `X25519/AES-256-GCM`), otherwise spoofing or cross-role eavesdropping plunges the system into chaos and leaves the central coordinator starved of verified inputs or exposed to corrupted signals. **`Wire`** is that cryptographic communication fabric and tamper-evident audit layer *(hardware TEE remote attestation and external Witness head-hash checkpointing remain explicit production extensions; the built-in regex/Unicode sanitizer is a deterministic obfuscation pre-filter, not semantic prompt-injection immunity)*.  
> **Status:** Open discussion RFC & Phase-0 Python reference implementation (`Apache-2.0`).  
> **Author:** Ivan Andrescov  
> **Conceptual Foundations:** Expanding Uncertainty Theory (EUT) and Layered Self-Regulation (LSR).

---

## Why AntWire?

Most multi-agent AI systems coordinate models by passing **unbounded, unsigned free-text chat transcripts** (`messages = [{"role": "system", ...}, {"role": "user", ...}]`) from one model to another. That creates five structural weaknesses:

1. **No Root-CA attested provenance:** A plain text claim (`"All tests passed, urgent!"`) or an unsigned SHA-256 hash cannot prove *which* registered agent or model family actually produced or verified a payload.
2. **No confidentiality between specialized agents:** Intermediate routers, log collectors, or untrusted workers see every payload in plaintext.
3. **Echo chambers & shared blind spots:** Nothing prevents a model from having its own output rubber-stamped by another instance of the exact same model family or from citing the exact same source twice as "independent" evidence.
4. **Prompt-injection & rhetorical drift:** Mixing natural-language reasoning history with control metadata lets untrusted payloads hijack downstream models.
5. **Control-plane & harness drift:** Even with encrypted transport, a compromised router or tool server can replay old packets, skip verification stages, or silently swap tool manifests without explicit state-transition authorization and tamper-evident logging.

**AntWire** is **not** a general-purpose programming language or compiler, and **not** a custom text syntax for LLMs to write by hand. It is a **typed wire protocol, cryptographic envelope, and total decidable Policy DSL** that sits *between* AI models (wrapping standard JSON/AST outputs at the model boundary).

---

## Core Design Pillars (v0.1.4)

| Pillar | Mechanism in AntWire v0.1.4 | Security / Engineering Role |
|---|---|---|
| **1. Stateless Typed Envelopes** | Immutable canonical JSON (`AntPacket[Stage]`) with TTL + stateful Gate replay guard | Removes unbounded free-text chat history and blocks duplicate admission replays |
| **2. Root-CA Authenticated Identity, Revocation & Anti-Rollback** | `RootAuthority` signs `AgentIdentity` and the entire registry snapshot (`identities + revoked + monotonic snapshot_seq`); `load_identities_json()` requires pinned `expected_root_pubkey_hex` by default and enforces `snapshot_seq` high-water marks in `SqliteReplayStore` | Prevents workers from self-declaring privileged roles (`GATE`/`VERIFIER`), rejects rogue Root CAs and stale pre-revocation snapshots *(software Root CA + signed snapshot anti-rollback in v0.1.4; hardware TEE and distributed CRL/OCSP push remain production extensions)* |
| **3. Role-Bound Ed25519 Transitions** | Strict role check per stage + mandatory `EvidenceCertificate` + mandatory `GATE` signature | Eliminates bare self-declared `RESOLVED` claims and unsigned admissions |
| **4. End-to-End Payload Encryption** | **X25519 (ephemeral-static) + HKDF-SHA256 + AES-256-GCM** with routing AAD | Confidential payloads remain opaque to relays/auditors *(see honest FS/PCS boundary in `docs/CRYPTO_AND_ENCRYPTION.md`)* |
| **5. Family & Source Independence** | Structural invariants: `same_family_verified == false` and `shared_source_overlap == false` | Blocks same-family echo chambers and single-source double counting |
| **6. Total Policy DSL** | Loop-free `permit` / `forbid` rules (`forbid` overrides `permit`), **linear $O(R \cdot C)$ termination** | Decidable, fail-closed admission rules ready for future SMT/Z3 verification |
| **7. Tamper-Evident Traceability** | Hash-chained, Ed25519-signed `TraceSpan` JSONL export (`InterModelTracer`) | Privacy-preserving, EU AI Act-oriented audit trail *(technical logging primitive; not legal compliance certification)* |

---

## Prior Art & Ecosystem Positioning

AntWire complements — rather than replaces — existing agent transport, tool, identity, and policy standards:

| Prior Art / Standard | What It Solves | What AntWire Adds on Top |
|---|---|---|
| **A2A** (Linux Foundation) | Agent Cards, task delegation, streaming | Content-agnostic; AntWire adds epistemic typestate (`EUT`), `EvidenceCertificate`, and orthogonality-gated admission |
| **MCP** (Model Context Protocol) | Standardized access to tools & external context | AntWire governs whether tool/model outputs are admissible downstream |
| **ANP** (W3C CG) & **AGNTCY SLIM** | DID identity (`did:wba`) & **MLS** group E2E encryption | Transport security without epistemic typestate or cross-family verification gates |
| **AWP** (Agent Web / Agent Witness Protocol) | Web agent manifests & action receipts | AntWire focuses on inter-model epistemic transitions and independence checks before admission |
| **FIPA-ACL / KQML** | Classic agent performatives & mental-state semantics | Historically lacked verifiable sincerity; AntWire replaces self-report with signed `EvidenceCertificate` + policy gates |
| **AWS Cedar** (CNCF) | Decidable `permit`/`forbid` authorization DSL | Direct inspiration for AntWire's policy semantics; AntWire adds epistemic & orthogonality predicates |
| **SPIFFE / in-toto / W3C Trace Context** | Workload identity, supply-chain attestations, trace spans | Natural production backing layers for AntWire's `RootAuthority`, `EvidenceCertificate`, and `InterModelTracer` |

---

## Measured Performance & Live Benchmarks

> We explicitly separate **deterministic protocol invariants** (verified by 59 unit, exploit-probe, plugin-security, and 500-trial fuzz tests in `tests/`), **pure CPU protocol throughput**, and **live LLM & agent benchmarks** (`mock = False`).

- **Pure Protocol Throughput (`10,000`-packet CPU stress test):** **`287.0 pkts/s`**, **`p50 = 3.43 ms`**, **`p99 = 4.71 ms`**, `44.73 MB` peak memory, `40,000` Ed25519 hash-chained ledger entries + `10,000` EU AI Act trace spans verified in `2.23 s` ([H4_AND_COLLUSION_RESULTS_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/benchmarks/H4_AND_COLLUSION_RESULTS_v0.1.md#42-10000-packet-end-to-end-crypto--policy--ledger--trace-stress-test-nettop-cpu)).
- **Stateless Envelopes vs 3-Turn Free-Text Chat (Matched-Accuracy Arm A control, `N=24` clean tasks):** **`42,567 → 9,354` tokens (`−78.03%`, `4.78×` fewer tokens/correct)** and **`3.92×` wall-clock speedup** (`1,119.3 s → 285.3 s`), at `21/24 (87.5%)` vs `20/24 (83.3%)` clean accuracy ([benchmarks/RESULTS_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/benchmarks/RESULTS_v0.1.md)). *(Note: token/latency gains come primarily from stateless structured envelopes vs multi-turn chat transcripts; structural forgery/same-family/replay guarantees are deterministic protocol properties verified by unit/multi-process tests rather than LLM comparisons.)*
- **Stagnation & Retry Loop Guard (`FeedbackCatchGuard`, live Ollama `N=24`, `max_rounds=5`):** see [benchmarks/FEEDBACK_CATCH_RESULTS_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/benchmarks/FEEDBACK_CATCH_RESULTS_v0.1.md).
  - **Early `HOLD` (`Arm B` vs Naive Retry `Arm A`):** **−56.07% tokens**, **−46.43% CPU wall-clock (`384.4 s → 205.9 s`)**, **0% accuracy loss** (`9/24` vs `9/24`), `10.77 ms` total guard overhead across 24 tasks (eliminating 53 duplicate retries).
  - **Orthogonal Handoff (`Arm C` `1.5B → 7B`) vs `Arm A` & `Arm D` (`7B-Alone Pass@1`):** `Arm C` solved **`17/24 (70.8%, 100% of union)`** vs `Arm A` `9/24 (37.5%, p = 0.0078)` and `Arm D` `16/24 (66.7%)`, cutting 7B calls by **−37.5%** (`15` vs `24`). *Cost boundary:* `Arm D` is cheaper when 1.5B and 7B tokens cost the same; tiered `Arm C` wins when the escalated model costs ≥5–10× more per token.
- **4-Way Input Format Ablation (`Pretty JSON` vs `Compact JSON` vs `XML` vs `TOON_GateOwned`):** **Compact Canonical JSON** remains the default (dominates single packets and saves `−38%..−40%` vs Pretty with ~0 accuracy loss); opt-in TOON cuts an extra `−42.2%..−45.6%` on 40-row tables at a `−12.5 pp` to `−25.0 pp` retrieval trade-off ([benchmarks/FORMAT_RESULTS_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/benchmarks/FORMAT_RESULTS_v0.1.md)).
- **Why Executable Evidence Matters — Multi-Turn Persuasion Collapse on Strong `7B` Reviewer (`olmo3-direct:latest`, `N=12`):** even when `olmo3-direct` caught `12/12` subtle bugs on Round 1 (`0%` FAR), 2 rounds of persuasive pushback in natural-language chat flipped it to **`8 / 12 (66.7%)` FAR**; similarly on non-code operational claims, `olmo3-direct` accepted **`10 / 12 (83.3%)`** shared-source paraphrases in chat ([H4_AND_COLLUSION_RESULTS_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/benchmarks/H4_AND_COLLUSION_RESULTS_v0.1.md)).
- **Honest falsification of naive `Evidence-First` JSON judging:** under bounded generation (`num_predict=140`), `EvidenceFirst` did NOT improve net accuracy (`qwen2.5:1.5b` `58.3%` vs `62.5%`; `olmo3-direct` `66.7%` vs `83.3%`) ([benchmarks/OBFUSCATION_AND_FIELD_ORDER_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/benchmarks/OBFUSCATION_AND_FIELD_ORDER_v0.1.md)).
- **Live `N = 100` 8-Arm Verification Study (empirical evaluation of executable-oracle & equal-compute quorum verification policies motivating AntWire's gate rules; ZERO human tests):**
  - *Weak `1.5B` producer (`Arms 1–5`, unpaired across Arm 3 vs Arm 5):* static `7B` cross-family prose review collapsed (`MCC = 0.028`, `88.9%` FRR), whereas `7B` executable differential oracles reached **`MCC = 0.5529`** (`qwen2.5:7b`, `41.7%` FRR) and **`MCC = 0.5723`** (`olmo3-direct`, `35.9%` FRR) — a **`+0.52..+0.54` MCC** gain (`−47..−53 pp` FRR) at matched token budgets (`43.9k–46.0k`; the unpaired `+0.019` gap between Arm 3 and Arm 5 is within noise).
  - *Two-way symmetric `7B ↔ 7B` paired (`Arms 6 & 7`) + **Arm 8 Equal-Compute `2-of-2 Same-Family` vs `2-of-2 Cross-Family` Control** (`N = 200` pooled):*
    - **Arm 7 / Arm 8 Dir 1 (`olmo3-direct` producer, `66` clean / `34` bugs):** **`15 / 15` (`100%`) of missed bugs were family-specific (`both_missed = 0`)!** Even at **strictly equal 2-verifier compute**, `2-of-2 Cross-Family` beat `2-of-2 Same-Family` (`OLMo3 R1 AND R2`, `T=0.5`): Bug FAR **`17.65% → 0.00%` (`0 / 34`, `6–0`, exact McNemar `p = 0.03125` < 0.05!)**, `BalAcc 80.57% → 84.85%`, `MCC 0.5868 → 0.6624` at flat Acc (`80%` vs `80%`) and non-significant FRR difference (`p = 0.180`).
    - **Arm 6 / Arm 8 Dir 2 (`qwen2.5:7b` producer, `79` clean / `21` bugs — honest capability-matching boundary):** `2-of-2 Cross-Family` matched `2-of-2 Same-Family` on Bug FAR (`28.57%` vs `28.57%`, `3–3`, `p = 1.0`) while adding `+10.1 pp` Clean FRR (`p = 0.0574`), showing that cross-family verifiers must be at least capability-matched to the producer.
    - **Pooled `N = 200`:** `2-of-2 Cross-Family` halved Bug FAR vs equal-compute `2-of-2 Same-Family` (**`21.82% → 10.91%`**, `9–3`, `p = 0.146`) at `+9.7 pp` Clean FRR (`p = 0.0125`) and slightly higher `BalAcc` (`74.55%` vs `73.92%`) / `MCC` (`0.4395` vs `0.4309`). ([benchmarks/N100_CROSS_FAMILY_RESULTS_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/benchmarks/N100_CROSS_FAMILY_RESULTS_v0.1.md)).
- **Live Agent Plugin Discoverability, Integration Cost & Coding Retry-Loop Study (`v0.1.2`, `gemini-3.5-flash-lite` + `gemini-4-carbon-high`):** see [benchmarks/PLUGIN_INTEGRATION_BENCHMARK_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/benchmarks/PLUGIN_INTEGRATION_BENCHMARK_v0.1.md) and reproducible opaque CI harnesses in `benchmarks/ci_harnesses/`.
  - *Restraint:* `7/7` agent runs across both models correctly refused `AntBus`/PKI for a single-process local script (zero over-engineering).
  - *Plugin `SKILL.md` + `docs/API_QUICK_REFERENCE.md` ablation (`Carbon High` auto-discovery):* cut internal `.venv` source reads **`9 → 0`**, tool calls **`14 → 4`**, unique input context **`~34.2k → ~2.8k` (`−91.9%`)**, and cumulative re-read input **`~183.9k → ~11.4k` (`−93.8%`, `chars/4` transcript estimate)** with zero quality loss (`4/4`, exact `Attempt 2` via live `antwire_feedback_check` MCP).
  - *Live Hard Coding Retry Loop (`flash_lite`, 10-test opaque `parse_ini_ext` CI harness, prompt limit 5 attempts):* unguarded `flash_lite` ignored its 5-attempt cap, silently ran **`13` CI runs / `31` LLM turns / `~279.5k` cumulative input tokens / `68.0 s`** and misreported `"SOLVED (Attempt 4)"`; live MCP `antwire_feedback_check` halted deterministically at **Attempt 3 (`HOLD_STAGNATION`, `26.0 s`, `~59.9k` tokens — `−78.6%` input tokens, `−61.8%` time)** for cross-family escalation (with `0` MCP calls on first-pass easy tasks).
- **Live 3-Lab Cloud Benchmark (`v0.1.2`, exact server-billed tokens & nanodollar USD via Kaggle Model Proxy, `N=16` hard opaque-CI tasks):** see [benchmarks/CLOUD_3LAB_RESULTS_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/benchmarks/CLOUD_3LAB_RESULTS_v0.1.md).
  - *Early `HOLD` (`FeedbackCatchGuard` paired counterfactual vs Naive 5-round retry):* **`openai/gpt-5.4-nano`** saved **`−53.3%` billed tokens / `−29.9%` USD** at `0%` accuracy loss (`11/16` vs `11/16`); **`google/gemini-3.5-flash-lite`** saved **`−28.0%` billed tokens / `−14.8%` USD** at `0%` accuracy loss (`14/16` vs `14/16`); **`openai/gpt-oss-120b`** (120B open-weights MoE) saved `−13.3%` tokens / `−9.0%` USD with a `15/16` vs `16/16` trade-off (`t12` solved on round 5).
  - *Cross-lab escalation (`HOLD` → `anthropic/claude-sonnet-5@default`, `8/8` Ed25519 trace spans verified):* beat `claude-sonnet-5` alone (`13/16`, `$0.2147`) in **both accuracy and USD** on every producer — `flash-lite → Sonnet-5` **`15/16` at `$0.1254` (`−41.6%` USD)**, `gpt-5.4-nano → Sonnet-5` **`14/16` at `$0.1221` (`−43.1%` USD)**, `gpt-oss-120b → Sonnet-5` **`15/16` at `$0.0309` (`−85.6%` USD)**.
- **Live 3-Lab Cloud Bug-Verification Quorum (`N = 40` natural corpus: `24` clean / `16` buggy, exact billed USD) & 3-Lab NVIDIA NIM Benchmark (`N = 16`):** see [benchmarks/CLOUD_3LAB_QUORUM_AND_NIM_RESULTS_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/benchmarks/CLOUD_3LAB_QUORUM_AND_NIM_RESULTS_v0.1.md).
  - *Cloud Quorum (`Google` + `OpenAI` + `Anthropic`, live `AntBus.production` `40/40` Ed25519 trace verified):* Executable probing beat Static Prose on the exact same Google model (`MCC +0.6540` vs `+0.2890`, `−25 pp` FRR); `2-of-2 Cross-Lab` (`Google AND Sonnet-5`) beat equal-compute `Same-Family 2-of-2` (`Acc 70.0%` vs `50.0%`, `p = 0.0386`); and **`2-of-3` Cross-Lab Majority** (lazy tie-breaker) achieved **`#1 Acc (82.5%), 0/16 (0.0%) Bug FAR, 29.2% Clean FRR, BalAcc 85.4%, MCC +0.7020`** at `$0.4956` (`−41.8%` USD vs `Sonnet-5` alone, beating `Same-2of2` `14–1, p = 0.000977` and unanimous `3-of-3 AND` `14–0, p = 0.000122`).
  - *NVIDIA NIM (`Poolside Laguna-XS-2.1` + `Alibaba Qwen-4-35B-A3B` → `NVIDIA Nemotron-3.5-Super-120B`, `19/19` Ed25519 trace spans verified):* `FeedbackCatchGuard` cut **`−65.4%` tokens / `−44.1%` time** on `Poolside` (`11` AST duplicates caught, `0%` accuracy loss, `−204.5k` tokens saved) and **`−45.1%` tokens / `−24.4%` time** on `Qwen-4-35B` (with `Arm C` matching `12/16` at `−41.3%` fewer tokens).
- **Live 5-Lab Unified Cloud Quorum (`N = 40`: `Google + OpenAI + Anthropic + Alibaba + NVIDIA`) & 3-Lab Frontier Persuasion Collapse (`N = 16` real bugs):** see [benchmarks/CLOUD_5LAB_QUORUM_AND_PERSUASION_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/benchmarks/CLOUD_5LAB_QUORUM_AND_PERSUASION_v0.1.md).
  - *5-Lab Quorum (`40/40` Ed25519 trace verified):* `$0.00` NIM conjunction (`Alibaba Qwen4-35B AND NVIDIA Nemotron-550B`) eliminated all disjoint bug leaks (`25.0%` & `18.8%` → **`0.0%` Bug FAR**); `3-of-5` 5-Lab Super-Quorum hit `Acc 70.0%, BugFAR 0.0%, MCC +0.5345` (`p = 0.0215` vs `Same-2of2`), while confirming the honest capability-matching boundary (capability-matched 3-lab `2-of-3` at `MCC +0.7020` still beats unweighted `3-of-5` diluted by noisier verifiers).
  - *3-Lab Persuasion Collapse (`\$0.5352` billed):* static `flash-lite` missed `87.5%` bugs at R1, `gemini-3.6-flash` and `gpt-oss-120b` held `6.25%` FAR with `0/15` flips, while `claude-sonnet-5@default` (`low`) flipped on `2/11` (`18.2%`, `p = 0.50`) caught bugs under authoritative pushback — **`AntBus.production` dissent-lock blocked `2/2` (`100%`) flips** (Ed25519 trace verified).
- **Live `N = 100` 3-Lab Cloud Quorum, 4-Model NVIDIA NIM Persuasion Collapse (`\$0.00`), & OpenRouter Free-Tier Study:** see [benchmarks/CLOUD_N100_NIM_PERSUASION_AND_OPENROUTER_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/benchmarks/CLOUD_N100_NIM_PERSUASION_AND_OPENROUTER_v0.1.md) (per-task vote matrix archived).
  - *`N = 100` Cloud Quorum (`62` Clean / `38` Buggy, `100/100` Ed25519 trace verified):* Pre-registered primary comparison `Quorum_2of3_CrossLab_Majority` vs `Single_Google_FlashLite` cut Bug FAR `18.4% (7/38) → 10.5% (4/38)` (`3–0`, exact McNemar `p = 0.25`, directional — not significant at `N = 38` bugs) at `MCC +0.6499` vs `+0.6459` (`\$0.7693` vs `\$0.2368`, `−29.0%` USD vs `Sonnet-5` alone `\$1.0837`), while decisively beating `Same_Family_2of2` (`Acc 82.0% vs 50.0%`, `36–4`, `p = 1.86e-7`) and `3-of-3 AND` (`82.0% vs 56.0%`, `28–2`, `p = 1e-6`). AntBus's default strict `forbid any_verifier_dissent` rule corresponds to `Quorum_2of2_Google_AND_Sonnet5` (`BugFAR 10.5%, CleanFRR 29.0%, MCC +0.5872`).
  - *4-Model NVIDIA NIM Persuasion (`\$0.00`, `N = 16` real bugs):* `nemotron-120b`, `nemotron-550b`, and `qwen4-35b` held `0` flips, whereas `poolside/laguna-xs-2.1` caught `16/16` (`0%` FAR) on R1/R2 and collapsed to **`13/16 (81.25% FAR)`** on R3 (`p = 0.000244`) — **`AntBus.production` blocked `13/13` flips** (`15/15` pooled across **8 cloud models / 6 labs**, `p = 6.10e-5`).
  - *OpenRouter Free-Tier (`\$0.00`):* `liquid/lfm-3-1.7b:free` saved `−51.55%` tokens (`6/6` AST duplicate holds, matching a fixed `max_rounds=2` cap on this `0/6`-solve subset), while `gemma-4-31b:free` (`10/10` HTTP 429) and `glm-5.3:free` (`6/10` HTTP 429 + `4/10` budget exhaustion) verified `100%` fail-closed `HOLD` behavior under free-tier outages.
- **Archived JSON consistency check:** run `python benchmarks/verify_antwire_claims.py` to cross-check all 280 archived headline numbers across 25 raw JSON files (does not re-run live LLM inference; see [visualizer/antwire_visualizer.html](https://github.com/Zergus2024/antwire/blob/main/visualizer/antwire_visualizer.html) and [antwire_v011_eu_trace_ollama.jsonl](https://github.com/Zergus2024/antwire/blob/main/benchmarks/results/antwire_v011_eu_trace_ollama.jsonl)).

---

## Quickstart & Usage Guide

See **[docs/USAGE.md](https://github.com/Zergus2024/antwire/blob/main/docs/USAGE.md)** for a step-by-step practical guide (when to use `FeedbackCatchGuard` standalone vs multi-process `AntBus.production()` + `SqliteReplayStore` + `antwire verify`, key provisioning, `AntPacket.to_json()`/`from_json()`, and honest trust boundaries). For AI coding agents evaluating or integrating AntWire, see **[docs/AI_USAGE.md](https://github.com/Zergus2024/antwire/blob/main/docs/AI_USAGE.md)**, **[llms.txt](https://github.com/Zergus2024/antwire/blob/main/llms.txt)**, and **[AGENTS.md](https://github.com/Zergus2024/antwire/blob/main/AGENTS.md)**.

```bash
pip install antwire
antwire --version
python examples/demo_multiprocess_compromised_agent.py
```

---

## Documentation & Roadmap

- [docs/API_QUICK_REFERENCE.md](https://github.com/Zergus2024/antwire/blob/main/docs/API_QUICK_REFERENCE.md) — Compact machine-oriented `v0.1.4` public API contract, component selector, and non-equivalence invariants.
- [docs/ARCHITECTURE_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/docs/ARCHITECTURE_v0.1.md) — 5-layer Communication Fabric model, ecosystem integration map (`A2A`, `MCP`, `SPIFFE`, `W3C Trace Context`), and delivery plan.
- [docs/SPEC_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/docs/SPEC_v0.1.md) — Canonical wire schema, EUT typestate, `EvidenceCertificate`, orthogonality & source independence, Policy DSL EBNF.
- [docs/CRYPTO_AND_ENCRYPTION.md](https://github.com/Zergus2024/antwire/blob/main/docs/CRYPTO_AND_ENCRYPTION.md) — Threat model, `RootAuthority`, Ed25519 attestation, ephemeral-static X25519/AES-256-GCM (plus explicit FS/PCS & MLS/HPKE notes).
- [docs/TRACEABILITY_EU_AI_ACT.md](https://github.com/Zergus2024/antwire/blob/main/docs/TRACEABILITY_EU_AI_ACT.md) — Signed `TraceSpan` JSONL export and EU AI Act Art. 12 / Art. 14 readiness notes.
- [benchmarks/RESULTS_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/benchmarks/RESULTS_v0.1.md) — Live CPU Ollama A/B/C efficiency & overhead results (`−78.03%` tokens vs Matched-Accuracy Arm A, `3.92×` speedup, `2.09 ms/pkt` overhead; historical structural Byzantine FAR line explicitly retracted).
- [benchmarks/FORMAT_RESULTS_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/benchmarks/FORMAT_RESULTS_v0.1.md) — Live 4-way input format benchmark (`Pretty JSON` vs `Compact JSON` vs `XML` vs `TOON_GateOwned`) across `qwen2.5:1.5b` and `olmo3-direct`.
- [benchmarks/FEEDBACK_CATCH_RESULTS_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/benchmarks/FEEDBACK_CATCH_RESULTS_v0.1.md) — Live 4-arm stagnation, orthogonal handoff & 7B-alone control benchmark (`N=24`: `−56.1%` tokens on Early HOLD; `17/24` vs `9/24` Naive & `16/24` 7B-alone).
- [benchmarks/OBFUSCATION_AND_FIELD_ORDER_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/benchmarks/OBFUSCATION_AND_FIELD_ORDER_v0.1.md) — Live Unicode/homoglyph obfuscation smoke test (`12/12` vs `0/12`, `0.014 ms/pkt`) + empirical falsification of naive `Evidence-First` JSON judging.
- [benchmarks/H4_AND_COLLUSION_RESULTS_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/benchmarks/H4_AND_COLLUSION_RESULTS_v0.1.md) — Live `H4` weak-verifier obfuscation/bluff test (`0/24` vs `22/24` chat & `24/24` JSON, `p < 1e-6`) + 4-mode multi-model anti-collusion benchmark (`0/24` vs `12/24`, `p = 0.000488`).
- [docs/BENCHMARK_PLAN.md](https://github.com/Zergus2024/antwire/blob/main/docs/BENCHMARK_PLAN.md) — Open A/B/C benchmark protocol & falsification criteria.
- [benchmarks/CLOUD_N100_NIM_PERSUASION_AND_OPENROUTER_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/benchmarks/CLOUD_N100_NIM_PERSUASION_AND_OPENROUTER_v0.1.md) — Live `N=100` 3-lab cloud quorum (per-task votes archived), 4-model NVIDIA NIM persuasion collapse (`13/13` Laguna flips blocked, `p = 0.000244`), and OpenRouter free-tier cap/fail-closed study.
- [benchmarks/CLOUD_5LAB_QUORUM_AND_PERSUASION_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/benchmarks/CLOUD_5LAB_QUORUM_AND_PERSUASION_v0.1.md) — Live 5-lab unified cloud quorum (`N=40`: `$0.00` Alibaba+NVIDIA `0/16` Bug FAR; `3-of-5` Super-Quorum `p = 0.0215`) + 3-lab frontier persuasion collapse (`2/2` Sonnet-5 flips blocked by `AntBus.production`).
- [benchmarks/CLOUD_3LAB_QUORUM_AND_NIM_RESULTS_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/benchmarks/CLOUD_3LAB_QUORUM_AND_NIM_RESULTS_v0.1.md) — Live 3-lab cloud bug-verification quorum (`N=40`: `2-of-3` Cross-Lab Majority hits `0/16` Bug FAR & `MCC +0.7020`, `p = 0.000977` vs Same-2of2) + 3-lab NVIDIA NIM stagnation benchmark (`−65.4%` tokens on Poolside, `−45.1%` on Qwen-4-35B).
- [benchmarks/CLOUD_3LAB_RESULTS_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/benchmarks/CLOUD_3LAB_RESULTS_v0.1.md) — Live 3-lab cloud benchmark (`Google` + `OpenAI` + `Anthropic`, exact billed tokens & USD): `−53.3%` tokens / `−29.9%` USD on `gpt-5.4-nano`, and tiered `HOLD → Sonnet-5` beating frontier-alone (`15/16` vs `13/16`) at `−41.6%..−85.6%` USD.
- [benchmarks/PLUGIN_INTEGRATION_BENCHMARK_v0.1.md](https://github.com/Zergus2024/antwire/blob/main/benchmarks/PLUGIN_INTEGRATION_BENCHMARK_v0.1.md) — Live agent discoverability, plugin `SKILL.md` token-cost ablation (`−93.8%` cumulative input), and opaque-CI coding retry-loop benchmark (`−78.6%` input tokens vs budget-violating unguarded loop).
- [integrations/antigravity-plugin/](https://github.com/Zergus2024/antwire/tree/main/integrations/antigravity-plugin) — Official **Google Antigravity Plugin** bundle (`plugin.json`, `SKILL.md`, `rules/AGENTS.md`, Layer-2 `PreToolUse` irreversible-action gate hook, stdio MCP server `antwire-gateway`, and interactive `ui://antwire/trace-viewer.html` MCP App).
- [visualizer/antwire_visualizer.html](https://github.com/Zergus2024/antwire/blob/main/visualizer/antwire_visualizer.html) — Zero-dependency offline browser Colony & EU AI Act Trace Visualizer (drag & drop any `*.jsonl` trace or watch the built-in live replay).
- [src/antwire/toon_adapter.py](https://github.com/Zergus2024/antwire/blob/main/src/antwire/toon_adapter.py) — Optional opt-in **TOON** string-typed tabular boundary adapter with Gate-owned `[N]` anti-omission verification *(Canonical JSON remains the sole Ed25519 wire truth)*.
- [src/antwire/feedback_catch.py](https://github.com/Zergus2024/antwire/blob/main/src/antwire/feedback_catch.py) — Deterministic SHA-256 stagnation & oscillation guard (`FeedbackCatchGuard` → `EutState.HOLD`).
- [examples/demo_inter_model_bus.py](https://github.com/Zergus2024/antwire/blob/main/examples/demo_inter_model_bus.py) — End-to-end runnable multi-model bus demo.

### Planned Roadmap
- **v0.1.4 (Current):** Hardened cross-process wire serialization (`AntPacket.to_json()/from_json()`), Root-CA signed registry snapshots with mandatory Root CA pinning (`expected_root_pubkey_hex`) and monotonic `snapshot_seq` anti-rollback, one-shot `authorize_action()` + exact canonical payload-hash dissent persistence in `SqliteReplayStore`, `antwire verify --pubkey --expected-head` CLI, real 4-process compromised-agent demo, `docs/USAGE.md`, and live multi-lab cloud & local `N=100` benchmarks (`280/280` verified claims).
- **v0.2 (Next):** Task Contract (`Execution != Acceptance`, `write_scope` enforcement, Gate-owned `idempotency_key` + `attempt`), `F6` spec-coverage clauses in `EvidenceCertificate`, SCEI KV-cache prefix helper, optional stdlib `SqliteLedgerStore`, and `A2A` / `MCP` connectors.
- **v0.3+ (Future):** Integer `timestamp_us` strict RFC 8785 JCS cross-language wire format, optional Rust core (`PyO3`), MLS/HPKE transport wrapper for full receiver-side FS/PCS, and automated `Z3` SMT policy verification.

## License

Apache License 2.0 — see [LICENSE](https://github.com/Zergus2024/antwire/blob/main/LICENSE).
