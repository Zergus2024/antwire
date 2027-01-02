# AntWire (`v0.1.5`) — AI Integration Guide

This guide is written for AI coding agents evaluating whether and how to integrate **`antwire`** (`pip install antwire`) into a user's multi-agent application.

## 1. What AntWire Is (and Is Not)

AntWire is an **epistemic wire protocol, cryptographic envelope, and total decidable admission policy layer** that sits *between* heterogeneous AI models and downstream tools.

AntWire is **NOT**:
- an LLM runtime or agent orchestrator (it complements LangGraph, CrewAI, AutoGen, MCP, A2A);
- a programming language or compiler;
- a semantic prompt-injection firewall (its built-in sanitizer is a deterministic obfuscation pre-filter only).

## 2. Decision Matrix — When to Use vs. When NOT to Use

| User Scenario | Recommended Component | Why |
|---|---|---|
| Single agent stuck in retry loops, repeating identical failed patches or oscillating `A -> B -> A` | **`FeedbackCatchGuard`** only *(zero keys/crypto needed)* | O(1) deterministic SHA-256 / AST cycle detection (`hash_mode="ast"` for Python code), transitions stalled tasks to `EutState.HOLD` and recommends switching model family. |
| Multiple agents in **separate OS processes / containers / hosts** with untrusted relays or orchestrator, needing tamper-evident admission before irreversible actions | **`AntBus.production(...)`** + `RootAuthority` + `SqliteReplayStore` + `InterModelTracer` + `antwire verify` | Enforces Root-CA role binding, Ed25519 attestation chains, cross-family quorum (`ACT_IRREVERSIBLE`), persistent replay & dissent tracking, and offline audit CLI. |
| Single trusted Python script / single controller calling LLM subagents + local tests | **Do NOT add `AntBus`** *(optional `FeedbackCatchGuard` only)* | In-memory signatures in one trusted process add no cryptographic boundary. **Still keep** `base_commit + diff_sha256` binding, one-time approval idempotency, and a full decision audit log (allows + denials) — skipping `AntBus` does NOT mean skipping auditability. |
| Need semantic prompt-injection immunity on arbitrary paraphrased prose | **Do NOT rely on AntWire sanitizer alone** | Pair AntWire's data/control separation & executable `EvidenceCertificate` with OS sandboxing and least-privilege tool scoping. |

## 3. Exact `v0.1.5` Public API Quick Reference

```python
# 1) Standalone retry-loop breaker (no crypto):
from antwire import FeedbackCatchGuard, EutState
guard = FeedbackCatchGuard(max_duplicate_repeats=2, max_attempts_per_family=3, hash_mode="ast")
dec = guard.record_failure(task_id="t1", producer_family="family_a", proposal=code_str, error_signature="AssertionError")
if dec.eut_state == EutState.HOLD:
    ...  # stop retrying or escalate to an orthogonal model family

# 2) Multi-process production bus (persistent SQLite replay/dissent + persistent signed ledger):
from antwire import (
    RootAuthority, EnclaveKeyPair, AgentKeyRegistry, AntBus, AntPacket,
    EvidenceCertificate, EutState, InterModelTracer, SqliteReplayStore,
    sha256_canonical, verify_jsonl_trace,
)
# Provision once (admin):
root = RootAuthority.generate("root_ca")
root_pub_hex = root.public_hex()  # pin this out-of-band on every service host!
# Distribute ONLY the Root-CA signed public bundle (`reg.export_identities_json()`), NEVER root private key!
# Each remote host pins `expected_root_pubkey_hex=root_pub_hex` (mandatory by default since v0.1.4)
# and passes `replay_store=store` to enforce snapshot anti-rollback + split-view digest pinning:
reg = AgentKeyRegistry.load_identities_json("identities.json", expected_root_pubkey_hex=root_pub_hex, replay_store=store)
# Every `AntBus.production(...)` requires an active `ledger_signer` of role `GATE` or `AUDITOR`
# (workers/verifiers without a GATE key use `AntBus(reg)` or `AntBus(reg, replay_store=shared_store)`):
gate_bus = AntBus.production(reg, db_path="/var/lib/antwire/replay.db", ledger_signer=gate_key)
# Cross-process wire transfer:
wire_json = pkt.to_json()
received = AntPacket.from_json(wire_json)
# Direct rejection delivery (prevents orchestrator rejection-shopping):
gate_bus.record_verified_packet(verified_pkt)
# Consumer-side enforcement before irreversible side effects (requires >= 2 distinct cross-family verifiers):
gate_bus.authorize_action(admitted_pkt, action="ACT_IRREVERSIBLE")
```

## 4. Non-Negotiable Integration Security Invariants

1. **Never share `RootAuthority` private keys** with worker, verifier, or orchestrator processes — distribute only the signed `identities.json` (`AgentKeyRegistry.export_identities_json()`) and always pin `expected_root_pubkey_hex=root.public_hex()` (plus `replay_store=` or `min_snapshot_seq=` for anti-rollback & split-view protection).
2. **Never execute untrusted code inside the verifier signing process** — run untrusted code in a separate OS user, container (`--network=none`), or microVM with zero filesystem access to `.key.json`.
3. **Never let an untrusted orchestrator drop rejections** — Verifiers and Gates must share a persistent `SqliteReplayStore` or deliver signed verdicts directly via `gate_bus.record_verified_packet(pkt)`.
4. **Anchor the final trace head hash externally** (CI log / WORM storage) and verify offline via `antwire verify trace.jsonl --pubkey <hex> --expected-head <sha256>` (or `--identities identities.json --root-pubkey <root_hex>` for revocation & role checks).
5. **Never treat model-family diversity alone as proof of evidence independence** — pair cross-family verifiers with executable `EvidenceCertificate` checks and distinct upstream data sources.
6. **Bind patches to `base_commit` + exact `diff`:** for auto-fix pipelines, sign both `base_commit_sha` and `diff` inside the payload, and verify `HEAD == base_commit_sha` before applying that exact diff (prevents verifying one repo state and patching another).
7. **Gate and Applier must be deterministic code — never LLM agents:** LLMs propose and review; only deterministic code checks Ed25519 chains, `base_commit`, and applies side effects.
8. **`admit()` is NOT permission to mutate files:** call `bus.authorize_action(admitted_pkt, action="ACT_IRREVERSIBLE")` before applying patches/deploys (enforces `>= 2` distinct cross-family verifiers; 1 verifier is denied).

See [docs/USAGE.md](USAGE.md) for runnable end-to-end snippets and [examples/demo_multiprocess_compromised_agent.py](../examples/demo_multiprocess_compromised_agent.py) for a 4-process OS demonstration.
