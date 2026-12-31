# AntWire — Practical Usage Guide (`docs/USAGE.md`)

> **TL;DR — When to use AntWire (and when NOT to):**
> - **Use `FeedbackCatchGuard` standalone (5 lines, zero crypto)** if you only want to stop an agent from burning tokens on identical/oscillating failed retries (`−56%` tokens in our live benchmark).
> - **Use `AntBus` + `SqliteReplayStore` + `InterModelTracer` across separate processes/services** when Producer, Verifier, and Policy Gate do NOT share trust (e.g., an untrusted worker or orchestrator might forge a `"VERIFIER_OK"` flag, tamper with payloads after verification, shop rejected outputs to another verifier, or replay old approvals), OR when an external auditor needs to verify a signed decision log offline via `antwire verify`.
> - **Do NOT use `AntBus` inside a single trusted Python process just to wrap unit tests** — if all private keys live in the same RAM, cryptographic signatures add little over a plain function call.

---

## 1. Installation

```bash
pip install antwire
antwire --version
```

---

## 2. Standalone Loop & Stagnation Stop (`FeedbackCatchGuard`, 0 Crypto Setup)

Drop this around any retry loop to catch exact/cosmetic duplicates, `A -> B -> A` oscillations, or per-family budget exhaustion in `< 0.1 ms`:

```python
from antwire import EutState, FeedbackCatchGuard

guard = FeedbackCatchGuard(max_attempts_per_family=2, oscillation_window=4)

for attempt in range(5):
    proposal = call_your_model(...)
    decision = guard.observe(proposal, model_family="qwen2.5")
    if decision.eut_state == EutState.HOLD:
        # Escalate to a different model family or stop early instead of burning retries!
        print("Stopped stagnation:", decision.reason)
        break
```

---

## 3. Multi-Process Setup (Separate Keys Per Process — Real Trust Boundary)

Each OS process or microservice holds **only its own private key file** (`chmod 0600`). Remote Gate/Consumer/Auditor processes **never** receive the Root CA private key — only the public `identities.json` bundle.

### Step A — One-Time Provisioning (Admin / Control Plane)

```python
from pathlib import Path
from antwire import AgentKeyRegistry, EnclaveKeyPair, RootAuthority

keys_dir = Path("./antwire_keys")
keys_dir.mkdir(exist_ok=True)

root = RootAuthority.generate("prod_root_ca")
reg = AgentKeyRegistry(root)

for aid, role, fam in [
    ("worker_a", "PRODUCER", "qwen2.5"),
    ("san_1", "SANITIZER", "deterministic_ast"),
    ("verifier_b", "VERIFIER", "olmo3"),
    ("policy_gate", "GATE", "deterministic_policy"),
]:
    kp = EnclaveKeyPair.generate(aid, role=role, model_family=fam)
    kp.save_key(keys_dir / f"{aid}.key.json")
    reg.register(root.issue_identity(kp))

# Distribute ONLY this public bundle (NO private keys inside!) to all services:
(keys_dir / "identities.json").write_text(reg.export_identities_json(), encoding="utf-8")
# Save gate public key for offline auditors (`antwire verify`):
gate_kp = EnclaveKeyPair.load_key(keys_dir / "policy_gate.key.json")
(keys_dir / "gate.pub.hex").write_text(gate_kp.ed25519_public_bytes().hex(), encoding="utf-8")
```

### Step B — Wire Transfer Across Processes (`AntPacket.to_json()` / `AntPacket.from_json()`)

```python
# --- Process 1 (Producer): has ONLY worker_a.key.json + identities.json ---
from pathlib import Path
from antwire import AgentKeyRegistry, AntBus, AntPacket, EnclaveKeyPair

reg = AgentKeyRegistry.load_identities_json(Path("./antwire_keys/identities.json"))
prod_key = EnclaveKeyPair.load_key(Path("./antwire_keys/worker_a.key.json"))
pkt = AntBus(reg).create_packet(
    packet_id="job-001",
    producer=prod_key,
    recipient_id="deploy_runner",
    payload={"patch_sha256": "...", "code": "def add(a, b): return a + b"},
    producer_source_ids=("src:worker_draft",),
)
wire_json = pkt.to_json()  # Send over HTTP, Redis, Kafka, MCP, or file!
```

```python
# --- Process 2 (Verifier, different model family): has ONLY verifier_b.key.json ---
from antwire import AntPacket, EutState, EvidenceCertificate, sha256_canonical

sanitized_pkt = AntPacket.from_json(received_sanitized_json)
# Run your real sandbox/unit-test checks here...
cert = EvidenceCertificate(
    method="isolated_pytest",
    oracle_version="pytest-8.3",
    evidence_digest_sha256=sha256_canonical({"passed": True, "tests": 12}),
    source_ids=("src:independent_ci_runner",),
)
verified_pkt = bus.verify(sanitized_pkt, verifier=verifier_key, eut_state=EutState.RESOLVED, evidence=cert)
wire_json_out = verified_pkt.to_json()
```

```python
# --- Process 3 (Policy Gate): has ONLY policy_gate.key.json + persistent SqliteReplayStore ---
from antwire import AntBus, AntPacket, InterModelTracer, SqliteReplayStore

store = SqliteReplayStore("./antwire_state/replay.db")  # Atomic across restarts & concurrent Gates!
bus = AntBus(reg, replay_store=store)
tracer = InterModelTracer("release-2027-01", auditor=gate_key)

pkt_in = AntPacket.from_json(wire_json_out)
admitted = bus.admit(pkt_in, gate_signer=gate_key)
span = tracer.record(admitted, "ADMIT", "ALLOW", "allowed_by_permit")

# For high-impact actions requiring >=2 distinct verifier families:
# bus.authorize_action(admitted, "ACT_IRREVERSIBLE")

Path("trace.jsonl").write_text(tracer.export_jsonl(), encoding="utf-8")
# Anchor `span.span_sha256` externally (CI log, S3 Object Lock, WORM store) to prevent tail truncation!
```

---

## 4. Offline Audit Verification (`antwire verify`)

An external auditor who has **never seen any private key** can verify the exported JSONL file using the Gate's public key and externally anchored head hash:

```bash
antwire verify trace.jsonl --pubkey <64-char-ed25519-hex> --expected-head <final-span-sha256>
```

- Returns exit code **`0`** iff every hash link matches, every Ed25519 signature verifies against `--pubkey`, AND the final span matches `--expected-head` (blocking trailing-`DENY` truncation).
- Returns exit code **`1`** on any tamper, stripped signature, wrong key, or truncation.

---

## 5. Run the Multi-Process Compromised-Agent Demo

See a live side-by-side comparison of **separate OS processes** where a compromised orchestrator tries to forge approvals, tamper with code after verification, or replay/shop rejected packets:

```bash
python examples/demo_multiprocess_compromised_agent.py
```

---

## 6. Honest Trust Boundaries

| Property | Enforced by AntWire? | Boundary / Prerequisite |
|---|---|---|
| Tampering with packet payload after signing | **Yes** (Ed25519 over canonical core digest) | Producer/Verifier/Gate must run in separate processes with isolated keys |
| Same-family self-verification | **Yes** (Root-CA bound `model_family`) | Root CA must assign honest `model_family` labels at registration |
| Concurrent replay / rejection-shopping across restarts | **Yes** (`SqliteReplayStore` atomic `BEGIN IMMEDIATE`) | Gates must share the `SqliteReplayStore` (or distributed DB in prod) |
| Trailing-span truncation of `trace.jsonl` | **Yes** (`--expected-head`) | Operator must anchor head hash in an external append-only log/CI |
| Arbitrary paraphrased semantic prompt injection | **No** (not solved by regex!) | Built-in sanitizer is a deterministic obfuscation pre-filter only |
| Verifying code correctness without running tests | **No** | Verifier enclaves must execute real sandboxed checks inside their own process |
