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

## 0. Integration Efficiency & Token Discipline (Read First)

- **Prefer documented public APIs over source inspection:** Do **not** inspect `.venv/.../site-packages/antwire/*.py`, `src/antwire/*.py`, or `antwire_mcp_server.py` for ordinary integration tasks. Use the **Canonical `v0.1.5` API Cheatsheet** in Section 3 (or `docs/API_QUICK_REFERENCE.md`) and call MCP tools directly.
- **Inspect package source ONLY when:**
  1. the documented API is insufficient;
  2. runtime behavior contradicts documentation; or
  3. a security audit or implementation-level investigation is explicitly requested.
- **Never simulate `FeedbackCatchGuard` counts or Policy DSL verdicts mentally:** call `antwire_feedback_check` or `antwire_evaluate_policy` directly (~250 tokens, `<1 ms`, eliminates off-by-one and AST hallucinations).
- **Never infer `ACT_IRREVERSIBLE` authorization from `admit()` or `antwire_evaluate_policy` dry-run alone.**

## 1. Choose the Right Component (Never Over-Engineer)

- **Stagnating / oscillating retry loop?** Use `antwire_feedback_check` (or `FeedbackCatchGuard(hash_mode="ast")` in Python). Zero keys or crypto setup required. When it returns `EutState.HOLD` with `switch_family_recommended=True`, stop repeating the same approach and switch strategy or model family.
- **Auditing a signed `trace.jsonl`?** Call `antwire_verify_trace` with `pubkey_hex` and (when available) `expected_head_sha256` to verify every Ed25519 signature, hash link, and detect trailing-`DENY` truncation.
- **Dry-running Policy DSL rules or inspecting a packet?** Call `antwire_evaluate_policy` (rule dry-run ONLY — never treat it as cryptographic authorization of a real action!) or `antwire_inspect_packet` (pin `ANTWIRE_TRUSTED_ROOT_PUBKEY_HEX` on the server so self-minted Root CAs are rejected rather than flagged `UNPINNED_CALLER_SUPPLIED_ROOT`).
- **Single trusted script calling one LLM + unit tests?** Do **not** force `AntBus` in-process — explain that cryptographic envelopes only create a real boundary across **separate processes, containers, or hosts** with isolated keys.

## 2. Integrating AntWire into User Code (`v0.1.5`)

Always follow these non-negotiable integration invariants:
1. **Production bus profile:** Prefer `AntBus.production(registry, db_path, ledger_signer)` so both persistent `SqliteReplayStore` and persistent `SqliteSignedHashChainLedger` are enforced together across restarts.
2. **Never distribute `RootAuthority` private keys:** Export and share only the public `identities.json` (`reg.export_identities_json()`), and give each service only its own `EnclaveKeyPair` keyfile (`0o600` at creation on POSIX; KMS/HSM in production).
3. **Never let an untrusted orchestrator drop rejections:** Verifiers must share the Gate's `SqliteReplayStore` or deliver signed verdicts directly via `gate_bus.record_verified_packet(pkt)`.
4. **Isolate untrusted code outside signing processes:** Never `exec()` untrusted model code inside a process that holds `.key.json` or shares OS UID filesystem access to keys — use a separate OS user, container (`--network=none`), or microVM.
5. **Pair cross-family diversity with executable evidence:** Static cross-family prose review alone fails via high false refusals; use executable differential checks (`EvidenceCertificate`) and 2-of-2 cross-family quorum (`ACT_IRREVERSIBLE`) for high-stakes actions.
6. **Auto-fix pipelines (3 strict rules):**
   - Sign **`base_commit_sha` + exact `diff`** together in the payload and verify `HEAD == base_commit_sha` before applying that exact diff.
   - Keep **Gate and Applier as deterministic code** (never LLM agents).
   - **`admit()` is not apply permission:** always call `bus.authorize_action(admitted_pkt, action="ACT_IRREVERSIBLE")` (`>= 2` cross-family verifiers) before writing files or deploying.
   - If all agents run as subagents inside a single trusted controller, recommend plain sandboxed tests + optional `FeedbackCatchGuard` instead of `AntBus` — **but still keep `base_commit + diff_sha256` binding, one-time approval idempotency, and a full audit log of all allows/denials** (skipping `AntBus` must not drop auditability).

## 3. Canonical `v0.1.5` API Cheatsheet (No Source Inspection Needed)

- **Keys & identities (offline Root CA):** `root = RootAuthority.generate(ca_id)`; `kp = EnclaveKeyPair.generate(agent_id, role, model_family)`; `reg = AgentKeyRegistry(root, initial_snapshot_seq=0)`; `reg.register(root.issue_identity(kp))`; distribute only the Root-CA signed `reg.export_identities_json()` (`AgentKeyRegistry.load_identities_json(path, expected_root_pubkey_hex=root_pub_hex, replay_store=store)` — `expected_root_pubkey_hex` is mandatory by default, and passing `replay_store` pins `(min_seq, snapshot_sha256)` to block both rollback and equal-seq split-view snapshots); store each host's own key via `kp.save_key(path)` (`0o600` atomic on POSIX) / `EnclaveKeyPair.load_key(path)`.
- **Production Gate bus:** `gate_bus = AntBus.production(reg, db_path="/var/lib/antwire/replay.db", ledger_signer=gate_kp)` (enforces persistent `SqliteReplayStore`, persistent `SqliteSignedHashChainLedger`, and active registered `GATE`/`AUDITOR` `ledger_signer`; Policy DSL also supports `dissent_count: int` for configurable majority quorums alongside the default `forbid any_verifier_dissent == true`).
- **Wire lifecycle:** `bus.create_packet(packet_id, producer, recipient_id, payload, producer_source_ids=...)` → `pkt.to_json()` / `AntPacket.from_json(wire)` → `bus.sanitize(pkt, san_kp)` → `bus.verify(pkt, ver_kp, eut_state=EutState.RESOLVED|HOLD|FALSE_RESOLUTION, evidence=EvidenceCertificate(method, oracle_version, evidence_digest_sha256, source_ids=...))` → `gate_bus.record_verified_packet(ver_pkt)` (out-of-band dissent persistence!) → `admitted = gate_bus.admit(pkt, gate_signer=gate_kp)` → `gate_bus.authorize_action(admitted, action="ACT_IRREVERSIBLE")` (enforces `verifier_count >= 2`, `distinct_verifier_families >= 2`, `same_family_verified == false`, `shared_source_overlap == false`, `any_verifier_dissent == false`, `has_evidence_certificate == true`).
- **Retry-loop stagnation guard:** `FeedbackCatchGuard(max_duplicate_repeats=2, max_attempts_per_family=3, hash_mode="ast"|"exact"|"normalized", max_tasks=10_000)` with `.record_failure(task_id, producer_family, proposal, error_signature)`.
  - `duplicate_count` counts **total occurrences** (Attempt 1 = `1`, Attempt 2 with same canonical hash = `2 >= max_duplicate_repeats` → **immediately halts on Attempt 2** with `status="HOLD_STAGNATION"`, `eut_state=EutState.HOLD`, `switch_family_recommended=True`).
  - `hash_mode="ast"` uses `ast.dump(ast.parse(code), include_attributes=False)` — ignores comments & non-semantic whitespace, **preserves** string-literal whitespace & variable names. Use `hash_mode="exact"` for regexes/whitespace-sensitive text.
- **Offline audit verification:** `tracer = InterModelTracer(trace_id, auditor=gate_kp)` → `span = tracer.record(pkt, event_type, decision="ALLOW"|"DENY", policy_reason=...)` → `tracer.export_jsonl()`. Anchor final `span.span_sha256` externally (WORM / transparency log / signed git trailer) and verify offline via `antwire verify trace.jsonl --pubkey <hex> --expected-head <sha256>` (or `--identities identities.json --root-pubkey <root_hex>` for revocation & role checks, or `verify_jsonl_trace(...)`).

## 4. Opening the Interactive Inspector

Call `antwire_open_trace_viewer` (or `antwire_verify_trace`) to open the **AntWire Trace & Gate Inspector** in Antigravity's side pane, showing verified trace spans, recent `PreToolUse` gate events, and active `FeedbackCatchGuard` task states.
