# AntWire `v0.1.5` — API Quick Reference

Compact machine- and developer-oriented contract for integrating `antwire` without reading internal package source files.
*(Inspect package source only when: (1) this reference is insufficient, (2) runtime behavior contradicts docs, or (3) a security audit / implementation review is explicitly requested.)*

---

## 1. Component Selector (When to Use What)

| Scenario | Recommended Component | Do NOT Use |
|---|---|---|
| Single trusted local script / single-process subagents | Plain sandboxed tests + optional `FeedbackCatchGuard` + lightweight JSONL audit log (keep `base_commit + diff_sha256` + idempotency if mutating files) | `AntBus` / `RootAuthority` PKI in-process |
| Stagnating or oscillating agent retry loop | `FeedbackCatchGuard` (Python) or `antwire_feedback_check` (MCP) — zero keys/crypto | Full `AntBus` envelope stack |
| Multi-host / multi-process pipeline over an untrusted orchestrator | Full `AntBus.production(...)` + offline `RootAuthority` + isolated `EnclaveKeyPair` + `InterModelTracer` | In-memory `InMemoryReplayStore` or shared `RootAuthority` private key |
| Auditing an exported `trace.jsonl` offline | `antwire verify trace.jsonl --pubkey <hex> --expected-head <sha256>` (or `antwire_verify_trace`) | Trusting unanchored `trace.jsonl` against tail truncation |

---

## 2. Critical Non-Equivalence Invariants

Never treat these operations as interchangeable:

1. **`admit()` != `authorize_action(..., action="ACT_IRREVERSIBLE")`:**
   `admit()` records admission with `>= 1` verifier; irreversible actions (git commit/push, deploy, delete, publish) MUST additionally pass `authorize_action(admitted_pkt, action="ACT_IRREVERSIBLE")` (`verifier_count >= 2`, `distinct_verifier_families >= 2`, `same_family_verified == false`, `shared_source_overlap == false`, `any_verifier_dissent == false`, `has_evidence_certificate == true`).
2. **`record_verified_packet()` != `admit()`:**
   `gate_bus.record_verified_packet(ver_pkt)` verifies a remote verifier's signed chain and durably persists any non-`RESOLVED` dissent (`HOLD` / `FALSE_RESOLUTION`) into `SqliteReplayStore` so an untrusted orchestrator cannot drop rejections and verifier-shop. It does **not** admit the packet.
3. **`antwire_evaluate_policy` (MCP) != cryptographic authorization:**
   `antwire_evaluate_policy` is a **stateless Policy DSL dry-run** on caller-supplied booleans/integers (`dry_run_only: true`). Real enforcement requires `AntBus.production(...)` verifying Ed25519 chains, replay state, and `authorize_action(...)`.
4. **Skipping `AntBus` != skipping auditability:**
   Even inside a single trusted controller without `AntBus`, auto-fix/mutation pipelines must bind `base_commit_sha + diff_sha256`, enforce one-time approval idempotency, keep Gate/Applier deterministic (not an LLM), and log every allow/deny.

---

## 3. Public Classes & Minimal Signatures (`v0.1.5`)

### Keys & Root CA (`antwire.crypto`)
```python
from antwire import RootAuthority, EnclaveKeyPair, AgentKeyRegistry

# Offline Control Plane ONLY — never ship root.key.json to workers/verifiers/orchestrators
root = RootAuthority.generate("prod_root_ca")
root_pub_hex = root.public_hex()                 # pin this out-of-band on every service host!
kp = EnclaveKeyPair.generate(agent_id="ver_c1", role="VERIFIER", model_family="family_b")
kp.save_key("/secure/ver_c1.key.json")           # atomic 0o600 on POSIX; prefer KMS/HSM in prod
kp = EnclaveKeyPair.load_key("/secure/ver_c1.key.json")

reg = AgentKeyRegistry(root, initial_snapshot_seq=0)  # set >0 on CA restarts to preserve persisted high-water marks
reg.register(root.issue_identity(kp))
identities_json = reg.export_identities_json()   # Root-CA signed (identities + revoked + snapshot_seq)
reg = AgentKeyRegistry.load_identities_json(
    "identities.json",
    expected_root_pubkey_hex=root_pub_hex,       # mandatory by default since v0.1.4 (prevents rogue Root CA)
    replay_store=sqlite_store,                   # pins (min_seq, snapshot_sha256): blocks rollback AND same-seq equivocation
)
```

### Multi-Process Wire Bus (`antwire.bus`, `antwire.types`)
```python
from antwire import AntBus, AntPacket, EutState, EvidenceCertificate

# Gate host (deterministic code — never an LLM)
# IMPORTANT: Every `AntBus.production(...)` requires an active `ledger_signer` of role `GATE` or `AUDITOR`.
# Non-Gate worker processes (PRODUCER / SANITIZER / VERIFIER) that do not hold a GATE key use
# `AntBus(reg)` or `AntBus(reg, replay_store=shared_sqlite_store)` instead.
gate_bus = AntBus.production(
    registry=reg,
    db_path="/var/lib/antwire/replay.db",        # persistent SqliteReplayStore + SqliteSignedHashChainLedger
    ledger_signer=gate_kp,                       # MUST be an active registered GATE or AUDITOR key
)

# Producer -> Sanitizer -> Verifier C1 -> Verifier C2 -> Gate
pkt = prod_bus.create_packet(
    packet_id="pkt-001",
    producer=prod_kp,
    recipient_id="gate_applier",
    payload={"base_commit_sha": head_sha, "diff": unified_diff, "diff_sha256": diff_sha},
    producer_source_ids=("src:producer_ctx",),
)
wire = pkt.to_json()                             # cross-host transport
pkt = AntPacket.from_json(wire)

pkt = san_bus.sanitize(pkt, san_kp)
pkt = ver1_bus.verify(
    pkt,
    verifier=ver1_kp,
    eut_state=EutState.RESOLVED,                 # or EutState.HOLD / EutState.FALSE_RESOLUTION
    evidence=EvidenceCertificate(
        method="isolated_sandbox_exec",
        oracle_version="pytest-8.3",
        evidence_digest_sha256=report_sha256,
        source_ids=("src:ver1_oracle",),         # must be disjoint from producer & ver2
    ),
)
# Verifiers MUST deliver signed verdicts directly to Gate (or share SqliteReplayStore)
gate_bus.record_verified_packet(pkt)

# Gate admission + irreversible action gate (after C1 and C2 both verify)
admitted = gate_bus.admit(pkt, gate_signer=gate_kp)
gate_bus.authorize_action(admitted, action="ACT_IRREVERSIBLE")
# Then under repo lock: assert git HEAD == admitted.payload["base_commit_sha"] and apply admitted.payload["diff"]
```

### Retry-Loop Stagnation Guard (`antwire.feedback_catch`)
```python
from antwire import FeedbackCatchGuard

guard = FeedbackCatchGuard(
    max_duplicate_repeats=2,     # counts total occurrences: 2nd identical canonical proposal => HOLD on Attempt 2
    max_attempts_per_family=3,   # caps distinct failing retries per model family
    hash_mode="ast",             # "ast" (Python AST, ignores comments/non-semantic spaces, keeps strings & var names)
                                 # "exact" (byte-exact; use for regexes/whitespace-sensitive text)
                                 # "normalized" (strips whitespace/comments)
    max_tasks=10_000,
)
decision = guard.record_failure(
    task_id="issue-42",
    producer_family="family_a",
    proposal=candidate_code,
    error_signature="AssertionError: quoted comma split",
)
# decision.eut_state == EutState.HOLD, decision.status == "HOLD_STAGNATION",
# decision.duplicate_count, decision.switch_family_recommended, decision.tried_families
```

### Signed Audit Trace & Offline Verification (`antwire.trace`, `antwire.cli`)
```python
from antwire import InterModelTracer, verify_jsonl_trace

tracer = InterModelTracer(trace_id="run-001", auditor=gate_kp)
span = tracer.record(pkt, event_type="ACT_IRREVERSIBLE", decision="ALLOW", policy_reason="quorum_met")
jsonl_text = tracer.export_jsonl()
# Anchor final span.span_sha256 externally (WORM bucket / transparency log / signed git trailer)
verify_jsonl_trace(jsonl_text, pubkey_hex=gate_kp.ed25519_public_bytes().hex(), expected_head_sha256=span.span_sha256)
```
```bash
antwire verify trace.jsonl --pubkey <gate_ed25519_hex> --expected-head <anchored_head_sha256>
# Or enforce Root-CA revocation lists & {GATE, AUDITOR} roles directly:
antwire verify trace.jsonl --identities identities.json --root-pubkey <root_ca_hex> --expected-head <anchored_head_sha256>
```

### Complete Self-Contained Runnable Example (2-Verifier `ACT_IRREVERSIBLE`)
```python
import tempfile
from pathlib import Path
from antwire import (
    AgentKeyRegistry, AntBus, AntPacket, EnclaveKeyPair, EutState,
    EvidenceCertificate, InterModelTracer, RootAuthority, SqliteReplayStore,
    sha256_canonical, verify_jsonl_trace,
)

with tempfile.TemporaryDirectory() as td:
    wd = Path(td)
    db = wd / "gate.db"
    root = RootAuthority.generate("demo_root")
    root_pub_hex = root.public_hex()

    prod = EnclaveKeyPair.generate("prod_1", "PRODUCER", "fam_a")
    san = EnclaveKeyPair.generate("san_1", "SANITIZER", "det")
    v1 = EnclaveKeyPair.generate("ver_1", "VERIFIER", "fam_b")
    v2 = EnclaveKeyPair.generate("ver_2", "VERIFIER", "fam_c")
    gate = EnclaveKeyPair.generate("gate_1", "GATE", "policy")

    admin_reg = AgentKeyRegistry(root)
    for kp in (prod, san, v1, v2, gate):
        admin_reg.register(root.issue_identity(kp))
    id_file = wd / "identities.json"
    id_file.write_text(admin_reg.export_identities_json(), encoding="utf-8")

    # Worker / Verifier hosts load pinned public identities (no GATE key needed):
    reg = AgentKeyRegistry.load_identities_json(id_file, expected_root_pubkey_hex=root_pub_hex)
    pkt = AntBus(reg).create_packet("p-1", prod, "applier", {"diff": "+1"}, producer_source_ids=("src:prod",))
    pkt = AntBus(reg).sanitize(AntPacket.from_json(pkt.to_json()), san)
    pkt = AntBus(reg).verify(pkt, v1, EutState.RESOLVED, EvidenceCertificate("ci", "1.0", sha256_canonical({"ok": 1}), ("src:v1",)))
    pkt = AntBus(reg).verify(pkt, v2, EutState.RESOLVED, EvidenceCertificate("audit", "1.0", sha256_canonical({"ok": 2}), ("src:v2",)))

    # Gate host uses AntBus.production (requires GATE/AUDITOR ledger_signer + shared SQLite):
    store = SqliteReplayStore(db)
    gate_reg = AgentKeyRegistry.load_identities_json(id_file, expected_root_pubkey_hex=root_pub_hex, replay_store=store)
    store.close()
    gate_bus = AntBus.production(gate_reg, db_path=db, ledger_signer=gate)
    try:
        admitted = gate_bus.admit(AntPacket.from_json(pkt.to_json()), gate_signer=gate)
        auth = gate_bus.authorize_action(admitted, action="ACT_IRREVERSIBLE")
        assert auth.allowed and gate_bus.ledger.verify_chain(gate_reg)
        tracer = InterModelTracer("run-1", auditor=gate)
        span = tracer.record(admitted, "ACT_IRREVERSIBLE", "ALLOW", auth.reason)
        ok, msg, n = verify_jsonl_trace(tracer.export_jsonl(), registry=gate_reg, expected_head_sha256=span.span_sha256)
        assert ok and n == 1, msg
    finally:
        gate_bus.replay_store.close()
```

---

## 4. MCP Tools (`antwire_antwire-gateway`)

- `antwire_feedback_check`: deterministic `FeedbackCatchGuard` check — call directly instead of simulating AST/duplicate counts mentally.
- `antwire_evaluate_policy`: Policy DSL **dry-run** (`dry_run_only: true`, not cryptographic authorization).
- `antwire_inspect_packet`: verifies packet structure/chain (`ANTWIRE_TRUSTED_ROOT_PUBKEY_HEX` pins trusted Root CA).
- `antwire_verify_trace`: verifies `trace.jsonl` Ed25519 signatures, chain continuity, and `--expected-head` against tail truncation (emits `VERIFIED_UNPINNED_ROOT_WARNING` if `identities_path` is passed without `ANTWIRE_TRUSTED_ROOT_PUBKEY_HEX`).
- `antwire_open_trace_viewer`: opens the interactive Trace & Gate Inspector side pane.
