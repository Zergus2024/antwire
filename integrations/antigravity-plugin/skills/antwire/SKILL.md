---
name: antwire
description: >-
  Use AntWire for multi-agent verification, retry-loop stagnation detection (FeedbackCatchGuard),
  Ed25519-signed packet & trace auditing, and total decidable Policy DSL admission checks.
  Activate when integrating AntWire into a project, auditing signed trace.jsonl files,
  breaking repeated failed agent retries, or gating irreversible multi-agent actions.
---

# AntWire — Epistemic Wire Protocol & Admission Gate Skill

Use this skill whenever the user is building a multi-agent workflow, auditing signed agent traces, stopping unproductive retry loops, or evaluating admission policies with `antwire`.

## 1. Choose the Right Component (Never Over-Engineer)

- **Stagnating / oscillating retry loop?** Use `antwire_feedback_check` (or `FeedbackCatchGuard(hash_mode="ast")` in Python). Zero keys or crypto setup required. When it returns `EutState.HOLD` with `switch_family_recommended=True`, stop repeating the same approach and switch strategy or model family.
- **Auditing a signed `trace.jsonl`?** Call `antwire_verify_trace` with `pubkey_hex` and (when available) `expected_head_sha256` to verify every Ed25519 signature, hash link, and detect trailing-`DENY` truncation.
- **Dry-running Policy DSL rules or inspecting a packet?** Call `antwire_evaluate_policy` (rule dry-run ONLY — never treat it as cryptographic authorization of a real action!) or `antwire_inspect_packet` (pin `ANTWIRE_TRUSTED_ROOT_PUBKEY_HEX` on the server so self-minted Root CAs are rejected rather than flagged `UNPINNED_CALLER_SUPPLIED_ROOT`).
- **Single trusted script calling one LLM + unit tests?** Do **not** force `AntBus` in-process — explain that cryptographic envelopes only create a real boundary across **separate processes, containers, or hosts** with isolated keys.

## 2. Integrating AntWire into User Code (`v0.1.2`)

Always follow these non-negotiable integration invariants:
1. **Production bus profile:** Prefer `AntBus.production(registry, db_path, ledger_signer)` so both persistent `SqliteReplayStore` and Ed25519-signed `SignedHashChainLedger` are enforced together.
2. **Never distribute `RootAuthority` private keys:** Export and share only the public `identities.json` (`reg.export_identities_json()`), and give each service only its own `EnclaveKeyPair` keyfile (`0o600` at creation on POSIX; KMS/HSM in production).
3. **Never let an untrusted orchestrator drop rejections:** Verifiers must share the Gate's `SqliteReplayStore` or deliver signed verdicts directly via `gate_bus.record_verified_packet(pkt)`.
4. **Isolate untrusted code outside signing processes:** Never `exec()` untrusted model code inside a process that holds `.key.json` or shares OS UID filesystem access to keys — use a separate OS user, container (`--network=none`), or microVM.
5. **Pair cross-family diversity with executable evidence:** Static cross-family prose review alone fails via high false refusals; use executable differential checks (`EvidenceCertificate`) and 2-of-2 cross-family quorum (`ACT_IRREVERSIBLE`) for high-stakes actions.
6. **Auto-fix pipelines (3 strict rules):**
   - Sign **`base_commit_sha` + exact `diff`** together in the payload and verify `HEAD == base_commit_sha` before applying that exact diff.
   - Keep **Gate and Applier as deterministic code** (never LLM agents).
   - **`admit()` is not apply permission:** always call `bus.authorize_action(admitted_pkt, action="ACT_IRREVERSIBLE")` (`>= 2` cross-family verifiers) before writing files or deploying.
   - If all agents run as subagents inside a single trusted controller, recommend plain sandboxed tests + optional `FeedbackCatchGuard` instead of `AntBus` — **but still keep `base_commit + diff_sha256` binding, one-time approval idempotency, and a full audit log of all allows/denials** (skipping `AntBus` must not drop auditability).

## 3. Opening the Interactive Inspector

Call `antwire_open_trace_viewer` (or `antwire_verify_trace`) to open the **AntWire Trace & Gate Inspector** in Antigravity's side pane, showing verified trace spans, recent `PreToolUse` gate events, and active `FeedbackCatchGuard` task states.
