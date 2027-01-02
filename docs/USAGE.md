# AntWire — Practical Usage Guide (`docs/USAGE.md`)

> **Version note:** Standalone `FeedbackCatchGuard` and in-process `AntBus` work from `v0.1.1`. Cross-process wire serialization (`AntPacket.to_json()` / `from_json()`), key persistence (`save_key()` / `load_key()`), atomic `SqliteReplayStore` dissent tracking, and `--expected-head` shipped in `v0.1.2`. Root-CA signed registries, payload-hash dissent, and one-shot `authorize_action()` shipped in `v0.1.3`. Mandatory Root CA pinning (`expected_root_pubkey_hex`) and monotonic `snapshot_seq` anti-rollback shipped in `v0.1.4`. Equal-`snapshot_seq` split-view digest pinning, persistent `SqliteSignedHashChainLedger` in `AntBus.production()`, Policy DSL `dissent_count`, and CLI `--identities`/`--root-pubkey` revocation checks ship in **`v0.1.5`**.
>
> **When to use AntWire (and when NOT to):**
> - **Use `FeedbackCatchGuard` standalone (5 lines, zero crypto)** if you only want to stop an agent from burning tokens on identical/oscillating failed retries.
> - **Use `AntBus` + `SqliteReplayStore` + `InterModelTracer` across separate processes/services** when Producer, Verifier, and Policy Gate do NOT share trust (e.g., an untrusted worker or orchestrator might forge a `"VERIFIER_OK"` flag, swap code after verification, shop rejected outputs to another verifier, or replay old approvals), OR when an external auditor needs to verify a signed decision log offline via `antwire verify`.
> - **Do NOT use `AntBus` inside a single trusted Python process just to wrap unit tests** — if all private keys live in the same RAM, signatures add little over a plain function call.

---

## 1. Installation

```bash
pip install antwire
antwire --version
```

---

## 2. Standalone Loop & Stagnation Stop (`FeedbackCatchGuard`, 0 Crypto Setup)

Drop this around any retry loop to detect exact/cosmetic duplicates, `A -> B -> A` oscillations, or per-family budget exhaustion in `< 0.1 ms`:

```python
from antwire import EutState, FeedbackCatchGuard

guard = FeedbackCatchGuard(max_duplicate_repeats=2, max_attempts_per_family=3)

# Example: a model repeats the exact same failing patch twice (with only comment/whitespace changes)
for proposal in ["def f(x): return x + 1", "# retry\ndef f(x):  return x + 1"]:
    decision = guard.record_failure(
        task_id="task-42",
        producer_family="qwen2.5",
        proposal=proposal,
        error_signature="AssertionError: f(0) != 0",
    )
    if decision.eut_state == EutState.HOLD:
        assert decision.switch_family_recommended
        break
```

---

## 3. End-to-End 4-Role Cross-Process Wire Flow (Single-File Walkthrough)

The runnable walkthrough below simulates all 4 roles in one Python script for easy copy-paste; see **[examples/demo_multiprocess_compromised_agent.py](https://github.com/Zergus2024/antwire/blob/main/examples/demo_multiprocess_compromised_agent.py)** for 4 genuinely separate OS processes (`subprocess.run`, zero shared memory).

Each OS process or microservice holds **only its own private key file** (`chmod 0600`). Remote processes **never** receive the Root CA private key — only the public `identities.json` bundle.

> **Critical anti-rejection-shopping rule (operational deployment requirement):** AntWire cannot see rejections stored in a disconnected local database. To prevent a compromised orchestrator from dropping a `FALSE_RESOLUTION`/`HOLD` verdict and shopping an earlier packet copy to another verifier, **Verifiers MUST either share the Gate's persistent `SqliteReplayStore` OR send signed verdicts directly to the Gate via `gate_bus.record_verified_packet(pkt)`** (never relying solely on the untrusted orchestrator to forward rejections). Untrusted code under test MUST be executed inside an OS-level isolation boundary (separate OS user, container, or microVM) with zero filesystem access to signing keys.

```python
import tempfile
from pathlib import Path
from antwire import (
    AgentKeyRegistry,
    AntBus,
    AntPacket,
    EnclaveKeyPair,
    EutState,
    EvidenceCertificate,
    InterModelTracer,
    RootAuthority,
    SqliteReplayStore,
    StageName,
    sha256_canonical,
    verify_jsonl_trace,
)

with tempfile.TemporaryDirectory() as tmp:
    wd = Path(tmp)
    replay_db = wd / "shared_replay.db"

    # --- Step A: One-Time Provisioning (Admin / Control Plane) ---
    root = RootAuthority.generate("prod_root_ca")
    admin_reg = AgentKeyRegistry(root)
    for aid, role, fam in [
        ("worker_a", "PRODUCER", "family_alpha"),
        ("san_1", "SANITIZER", "deterministic_ast"),
        ("verifier_b", "VERIFIER", "family_beta"),
        ("verifier_c", "VERIFIER", "family_gamma"),
        ("policy_gate", "GATE", "deterministic_policy"),
    ]:
        kp = EnclaveKeyPair.generate(aid, role=role, model_family=fam)
        kp.save_key(wd / f"{aid}.key.json")
        admin_reg.register(root.issue_identity(kp))

    # Distribute ONLY this Root-CA signed public bundle + pinned Root CA pubkey (NO private keys!) to all services:
    (wd / "identities.json").write_text(admin_reg.export_identities_json(), encoding="utf-8")
    root_pub_hex = root.public_hex()
    gate_pub_hex = EnclaveKeyPair.load_key(wd / "policy_gate.key.json").ed25519_public_bytes().hex()

    # --- Step B: Process 1 (Producer — holds ONLY worker_a.key.json) ---
    prod_reg = AgentKeyRegistry.load_identities_json(wd / "identities.json", expected_root_pubkey_hex=root_pub_hex)
    prod_key = EnclaveKeyPair.load_key(wd / "worker_a.key.json")
    wire_untrusted = AntBus(prod_reg).create_packet(
        packet_id="job-001",
        producer=prod_key,
        recipient_id="deploy_runner",
        payload={"code": "def add(a, b): return a + b"},
        producer_source_ids=("src:worker_draft",),
    ).to_json()

    # --- Step C: Process 2 (Sanitizer — holds ONLY san_1.key.json) ---
    san_reg = AgentKeyRegistry.load_identities_json(wd / "identities.json", expected_root_pubkey_hex=root_pub_hex)
    san_key = EnclaveKeyPair.load_key(wd / "san_1.key.json")
    wire_sanitized = AntBus(san_reg).sanitize(AntPacket.from_json(wire_untrusted), san_key).to_json()

    # --- Step D1 & D2: Two Independent Cross-Family Verifiers (shared replay store, disjoint sources) ---
    ver_store = SqliteReplayStore(replay_db)
    ver_reg = AgentKeyRegistry.load_identities_json(
        wd / "identities.json",
        expected_root_pubkey_hex=root_pub_hex,
        replay_store=ver_store,
    )
    ver_b_key = EnclaveKeyPair.load_key(wd / "verifier_b.key.json")
    ver_c_key = EnclaveKeyPair.load_key(wd / "verifier_c.key.json")
    try:
        cert_b = EvidenceCertificate(
            method="isolated_sandbox_exec",
            oracle_version="pytest-8.3",
            evidence_digest_sha256=sha256_canonical({"passed": True, "tests": 12}),
            source_ids=("src:independent_ci_runner",),
        )
        pkt_v1 = AntBus(ver_reg, replay_store=ver_store).verify(
            AntPacket.from_json(wire_sanitized),
            verifier=ver_b_key,
            eut_state=EutState.RESOLVED,
            evidence=cert_b,
        )
        cert_c = EvidenceCertificate(
            method="cross_family_counterexample_audit",
            oracle_version="verifier-c-1.0",
            evidence_digest_sha256=sha256_canonical({"passed": True, "counterexamples": 0}),
            source_ids=("src:independent_audit_model",),
        )
        wire_verified = AntBus(ver_reg, replay_store=ver_store).verify(
            pkt_v1,
            verifier=ver_c_key,
            eut_state=EutState.RESOLVED,
            evidence=cert_c,
        ).to_json()
    finally:
        ver_store.close()

    # --- Step E: Process 4 (Policy Gate — AntBus.production + ADMIT + one-shot ACT_IRREVERSIBLE) ---
    gate_key = EnclaveKeyPair.load_key(wd / "policy_gate.key.json")
    gate_store = SqliteReplayStore(replay_db)
    gate_reg = AgentKeyRegistry.load_identities_json(
        wd / "identities.json",
        expected_root_pubkey_hex=root_pub_hex,
        replay_store=gate_store,
    )
    gate_store.close()
    gate_bus = AntBus.production(gate_reg, db_path=replay_db, ledger_signer=gate_key)
    try:
        admitted = gate_bus.admit(AntPacket.from_json(wire_verified), gate_signer=gate_key)
        assert admitted.stage == StageName.ADMITTED

        # REQUIRED before any irreversible mutation (file write, git push, deploy):
        # Enforces >= 2 distinct cross-family verifiers and one-shot execution per (packet_id, action).
        auth = gate_bus.authorize_action(admitted, action="ACT_IRREVERSIBLE")
        assert auth.allowed

        tracer = InterModelTracer("release-2027-01", auditor=gate_key)
        span = tracer.record(admitted, "ACT_IRREVERSIBLE", "ALLOW", auth.reason)
        trace_jsonl = tracer.export_jsonl()
    finally:
        gate_bus.replay_store.close()

    # --- Step F: External Offline Auditor (has ONLY gate_pub_hex + anchored head hash) ---
    ok, msg, count = verify_jsonl_trace(
        trace_jsonl,
        pubkey_hex=gate_pub_hex,
        expected_head_sha256=span.span_sha256,
    )
    assert ok and count == 1, msg
```

---

## 4. Offline CLI Verification (`antwire verify`)

```bash
antwire verify trace.jsonl --pubkey <64-char-ed25519-hex> --expected-head <final-span-sha256>
```

- Exit code `0`: every hash link matches, every Ed25519 signature verifies against `--pubkey`, and the final span matches `--expected-head` (blocking trailing-`DENY` truncation).
- Exit code `1`: any tamper, stripped signature, wrong key, or tail truncation.

---

## 5. Multi-Process Compromised-Orchestrator Demo (from GitHub Repo)

`examples/` is kept in the GitHub repository (not bundled into the PyPI wheel):

```bash
git clone https://github.com/Zergus2024/antwire.git
cd antwire
python examples/demo_multiprocess_compromised_agent.py
```

---

## 6. Honest Trust Boundaries

| Property | Enforced by AntWire? | Prerequisite / Boundary |
|---|---|---|
| Post-verification payload tampering (TOCTOU) | **Yes** (Ed25519 over canonical core digest) | Separate OS processes / isolated keys |
| Same-family self-verification | **Yes** (Root-CA bound `model_family`) | Root CA assigns honest `model_family` labels |
| Concurrent replay & rejection-shopping across restarts | **Yes** (atomic `SqliteReplayStore`, exact canonical payload-hash dissent) | **Exact-match & shared-store scope:** Verifiers & Gates must share one `SqliteReplayStore` (or deliver verdicts via `record_verified_packet()`). Payload-hash dissent blocks *exact* canonical payload re-submission under a new `packet_id` (not semantic rewrites, extra whitespace/fields, or fresh random E2E ciphertexts). |
| One-shot `authorize_action()` (`ACT_IRREVERSIBLE`) | **Yes** (`authorized_actions(packet_id, action)` in SQLite) | **Per-packet & shared-store scope:** Prevents re-authorizing the same `(packet_id, action)` on any Gate sharing that `SqliteReplayStore`. Does not deduplicate a brand-new verified packet with a new `packet_id` or across disconnected Gate DBs — pair with downstream idempotency keys where needed. |
| Root CA identity, revocation & snapshot anti-rollback | **Yes** (`expected_root_pubkey_hex` required by default + signed monotonic `snapshot_seq`) | Pass `replay_store=store` (or `min_snapshot_seq`) to `load_identities_json()` so a host cannot be rolled back to an older signed pre-revocation snapshot. Does not bundle online CRL/OCSP push across hosts. |
| Trailing-span truncation of `trace.jsonl` | **Yes** (`--expected-head`) | Operator anchors head hash externally (CI/WORM/S3 Object Lock) |
| Arbitrary paraphrased semantic prompt injection | **No** | Built-in sanitizer is a deterministic obfuscation pre-filter only |
| Verifying untrusted code safely | **External OS sandbox required** | A same-UID subprocess is NOT a sufficient boundary against `/proc`/filesystem scanning; run untrusted code in a separate OS user, container (`--network=none`), or microVM with **no access to agent key files** |
