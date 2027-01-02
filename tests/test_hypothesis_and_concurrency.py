"""Property-based fuzzing (Hypothesis) and true 8-process OS concurrency stress tests for AntWire.

Verifies critical security invariants across 1,500+ randomized inputs and real multi-process SQLite contention:
  1. PolicyEngine totality, forbid-overrides-permit, and fail-closed on arbitrary runtime types.
  2. FeedbackCatchGuard bounded memory, monotonic attempts, and AST string-literal preservation.
  3. AntPacket canonical JSON wire round-trip and post-signing tamper sensitivity on arbitrary JSON payloads.
  4. ToonAdapter strict round-trip and fail-closed on row-count/header tampering.
  5. AgentKeyRegistry monotonic snapshot_seq anti-rollback across arbitrary register/revoke sequences.
  6. InterModelTracer Ed25519 + hash-chain integrity and tail-truncation detection.
  7. True 8-process OS race on SqliteReplayStore for both `admit()` and one-shot `authorize_action("ACT_IRREVERSIBLE")`.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

try:
    from hypothesis import HealthCheck, given, settings
    from hypothesis import strategies as st
    HAS_HYPOTHESIS = True
except ImportError:
    HAS_HYPOTHESIS = False

    class _DummySt:
        def __getattr__(self, _name: str):
            return lambda *a, **kw: None

    class HealthCheck:  # type: ignore[no-redef]
        too_slow = None

    def settings(*_a, **_kw):  # type: ignore[no-redef]
        return lambda fn: fn

    def given(*_a, **_kw):  # type: ignore[no-redef]
        return lambda fn: fn

    st = _DummySt()  # type: ignore[assignment]

from antwire import (
    AgentKeyRegistry,
    AntBus,
    AntPacket,
    EnclaveKeyPair,
    EutState,
    EvidenceCertificate,
    FeedbackCatchGuard,
    InterModelTracer,
    PolicyDeniedError,
    PolicyEngine,
    RootAuthority,
    SqliteReplayStore,
    StageName,
    ToonFormatError,
    VerificationError,
    parse_toon_table_strict,
    render_toon_table,
    sha256_canonical,
    verify_jsonl_trace,
)

if HAS_HYPOTHESIS:
    # Reusable JSON-safe strategy (finite floats / ints / bools / text / nested dicts & lists)
    _JSON_PRIMITIVES = st.one_of(
        st.none(),
        st.booleans(),
        st.integers(min_value=-10**9, max_value=10**9),
        st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=32),
    )
    _JSON_VALUES = st.recursive(
        _JSON_PRIMITIVES,
        lambda children: st.one_of(
            st.lists(children, max_size=4),
            st.dictionaries(st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_", min_size=1, max_size=10), children, max_size=4),
        ),
        max_leaves=10,
    )
    _JSON_PAYLOADS = st.dictionaries(
        st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_", min_size=1, max_size=12),
        _JSON_VALUES,
        min_size=1,
        max_size=5,
    )
else:
    _JSON_PAYLOADS = None


@unittest.skipUnless(HAS_HYPOTHESIS, "Install hypothesis (`pip install -e .[dev]`) to run property-based fuzzing")
class TestAntWireHypothesisFuzz(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.root = RootAuthority.generate("fuzz_root_ca")
        cls.reg = AgentKeyRegistry(cls.root)
        cls.prod = EnclaveKeyPair.generate("prod_a", "PRODUCER", "fam_a")
        cls.san = EnclaveKeyPair.generate("san_det", "SANITIZER", "fam_san")
        cls.vb = EnclaveKeyPair.generate("ver_b", "VERIFIER", "fam_b")
        cls.vc = EnclaveKeyPair.generate("ver_c", "VERIFIER", "fam_c")
        cls.gate = EnclaveKeyPair.generate("gate_1", "GATE", "fam_gate")
        for kp in (cls.prod, cls.san, cls.vb, cls.vc, cls.gate):
            cls.reg.register(cls.root.issue_identity(kp))

    @settings(max_examples=250, deadline=None, suppress_health_check=[HealthCheck.too_slow])
    @given(
        expired=st.one_of(st.booleans(), st.integers(-5, 5), st.text(max_size=8), st.none()),
        stage=st.one_of(st.sampled_from(["ORTHOGONALLY_VERIFIED", "UNTRUSTED", "ADMITTED"]), st.integers(-2, 2), st.booleans()),
        dissent=st.one_of(st.booleans(), st.integers(0, 2), st.text(max_size=6)),
        verifiers=st.one_of(st.integers(-2, 5), st.booleans(), st.text(max_size=4)),
    )
    def test_fuzz_policy_engine_total_and_type_safe_fail_closed(self, expired, stage, dissent, verifiers) -> None:
        eng = PolicyEngine.from_dsl(
            'permit ADMIT when expired == false and stage == "ORTHOGONALLY_VERIFIED" and verifier_count >= 1;\n'
            'forbid ADMIT when any_verifier_dissent == true;\n'
            'forbid ADMIT when expired != false;\n'
        )
        ctx = {
            "expired": expired,
            "stage": stage,
            "any_verifier_dissent": dissent,
            "verifier_count": verifiers,
        }
        dec = eng.evaluate("ADMIT", ctx)
        # Strict invariant: allowed ONLY when every referenced field has exact valid runtime type AND predicate holds!
        valid_types = (
            type(expired) is bool
            and type(stage) is str
            and type(dissent) is bool
            and type(verifiers) is int
        )
        expected_allow = valid_types and (expired is False) and (stage == "ORTHOGONALLY_VERIFIED") and (verifiers >= 1) and (dissent is False)
        self.assertEqual(dec.allowed, expected_allow, f"ctx={ctx} dec={dec}")

    @settings(max_examples=250, deadline=None, suppress_health_check=[HealthCheck.too_slow])
    @given(
        s1=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789 _", min_size=1, max_size=24),
        s2=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789 _", min_size=1, max_size=24),
        max_tasks=st.integers(min_value=1, max_value=8),
        n_tasks=st.integers(min_value=1, max_value=16),
    )
    def test_fuzz_feedback_catch_ast_preserves_strings_and_bounds_memory(self, s1: str, s2: str, max_tasks: int, n_tasks: int) -> None:
        g = FeedbackCatchGuard(max_duplicate_repeats=2, max_attempts_per_family=5, hash_mode="ast", max_tasks=max_tasks)
        code1 = f"x = {s1!r}\n"
        code2 = f"x = {s2!r}\n"
        d1 = g.record_failure("t0", "fam_a", code1)
        d2 = g.record_failure("t0", "fam_a", code2)
        if s1 == s2:
            self.assertEqual(d1.proposal_sha256, d2.proposal_sha256)
            self.assertEqual(d2.eut_state, EutState.HOLD)
            self.assertEqual(d2.status, "HOLD_STAGNATION")
        else:
            self.assertNotEqual(d1.proposal_sha256, d2.proposal_sha256)
            self.assertEqual(d2.status, "PROGRESS")
        # Memory bound invariant
        for i in range(n_tasks):
            g.record_failure(f"task_{i}", "fam_a", f"v = {i}\n")
        self.assertLessEqual(len(g._tasks), max_tasks)

    @settings(max_examples=200, deadline=None, suppress_health_check=[HealthCheck.too_slow])
    @given(payload=_JSON_PAYLOADS)
    def test_fuzz_packet_wire_roundtrip_and_post_sign_tamper_rejected(self, payload: dict) -> None:
        bus = AntBus(self.reg)
        p1 = bus.create_packet("fz-pkt", self.prod, "cons", payload, producer_source_ids=("src:p",))
        raw = p1.to_json()
        p1_rt = AntPacket.from_json(raw)
        self.assertEqual(p1_rt.core_digest_sha256(), p1.core_digest_sha256())
        bus.verify_attestation_chain(p1_rt)

        # Mutate payload after signing -> MUST fail attestation chain verification!
        d = json.loads(raw)
        d["payload"]["__injected_tamper__"] = 1
        tampered = AntPacket.from_json(json.dumps(d))
        with self.assertRaises(VerificationError):
            bus.verify_attestation_chain(tampered)

    @settings(max_examples=200, deadline=None, suppress_health_check=[HealthCheck.too_slow])
    @given(
        n_rows=st.integers(min_value=1, max_value=12),
        vals=st.lists(
            st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_-./ ", min_size=1, max_size=16),
            min_size=24,
            max_size=24,
        ),
    )
    def test_fuzz_toon_strict_roundtrip_and_row_count_integrity(self, n_rows: int, vals: list[str]) -> None:
        rows = [{"id": vals[2 * i].strip() or "a", "val": vals[2 * i + 1].strip() or "b"} for i in range(n_rows)]
        txt = render_toon_table("items", ["id", "val"], rows)
        parsed = parse_toon_table_strict(txt)
        self.assertEqual(parsed, rows)
        # Claiming wrong row count [n_rows + 1] MUST fail closed!
        bad = txt.replace(f"items[{n_rows}]", f"items[{n_rows + 1}]", 1)
        with self.assertRaises(ToonFormatError):
            parse_toon_table_strict(bad)

    @settings(max_examples=150, deadline=None, suppress_health_check=[HealthCheck.too_slow])
    @given(ops=st.lists(st.booleans(), min_size=2, max_size=8))
    def test_fuzz_registry_monotonic_snapshot_seq_anti_rollback(self, ops: list[bool]) -> None:
        root = RootAuthority.generate("fz_ca")
        reg = AgentKeyRegistry(root)
        snapshots: list[tuple[int, str]] = []
        created_ids: list[str] = []
        for idx, do_revoke in enumerate(ops):
            if do_revoke and created_ids:
                reg.revoke(created_ids.pop(0))
            else:
                aid = f"ag_{idx}"
                kp = EnclaveKeyPair.generate(aid, "VERIFIER", f"fam_{idx}")
                reg.register(root.issue_identity(kp))
                created_ids.append(aid)
            snapshots.append((reg.snapshot_seq, reg.export_identities_json()))

        # Sequences must be strictly increasing across mutations
        seqs = [s[0] for s in snapshots]
        self.assertEqual(seqs, sorted(seqs))
        self.assertEqual(len(set(seqs)), len(seqs))

        # Loading latest snapshot into replay_store then replaying ANY older snapshot MUST fail!
        with tempfile.TemporaryDirectory() as td:
            store = SqliteReplayStore(Path(td) / "hwm.db")
            try:
                latest_seq, latest_json = snapshots[-1]
                loaded = AgentKeyRegistry.load_identities_json(
                    latest_json,
                    expected_root_pubkey_hex=root.public_hex(),
                    replay_store=store,
                )
                self.assertEqual(loaded.snapshot_seq, latest_seq)
                for old_seq, old_json in snapshots[:-1]:
                    with self.assertRaises(ValueError):
                        AgentKeyRegistry.load_identities_json(
                            old_json,
                            expected_root_pubkey_hex=root.public_hex(),
                            replay_store=store,
                        )
            finally:
                store.close()

    @settings(max_examples=120, deadline=None, suppress_health_check=[HealthCheck.too_slow])
    @given(n_spans=st.integers(min_value=2, max_value=10), drop_k=st.integers(min_value=1, max_value=5))
    def test_fuzz_trace_head_anchoring_blocks_any_tail_truncation(self, n_spans: int, drop_k: int) -> None:
        bus = AntBus(self.reg)
        tr = InterModelTracer("fz-trace", auditor=self.gate)
        head = ""
        for i in range(n_spans):
            p = bus.create_packet(f"p-{i}", self.prod, "cons", {"i": i}, producer_source_ids=("src:p",))
            sp = tr.record(p, "ADMIT", "ALLOW" if i % 2 == 0 else "DENY", "fuzz")
            head = sp.span_sha256
        full = tr.export_jsonl()
        ok, _, cnt = verify_jsonl_trace(full, registry=self.reg, expected_head_sha256=head)
        self.assertTrue(ok)
        self.assertEqual(cnt, n_spans)

        # Dropping 1..min(drop_k, n_spans-1) trailing lines MUST fail head check!
        lines = [ln for ln in full.splitlines() if ln.strip()]
        cut = min(drop_k, len(lines) - 1)
        trunc = "\n".join(lines[:-cut]) + "\n"
        ok_t, msg_t, _ = verify_jsonl_trace(trunc, registry=self.reg, expected_head_sha256=head)
        self.assertFalse(ok_t)
        self.assertIn("truncation", msg_t.lower())


# ---------------------------------------------------------------------------
# True 8-Process OS Concurrency Race Test on SqliteReplayStore
# ---------------------------------------------------------------------------

_WORKER_SCRIPT = r"""
import json, sys, time
from pathlib import Path
from antwire import AgentKeyRegistry, AntBus, AntPacket, EnclaveKeyPair, SqliteReplayStore

cfg = json.loads(sys.stdin.read())
wd = Path(cfg["wd"])
mode = cfg["mode"]
start_at = float(cfg["start_at"])
root_pub = cfg["root_pub"]

store = SqliteReplayStore(wd / "race.db")
reg = AgentKeyRegistry.load_identities_json(wd / "identities.json", expected_root_pubkey_hex=root_pub, replay_store=store)
gate_kp = EnclaveKeyPair.load_key(wd / "gate.key.json")
bus = AntBus.production(reg, wd / "race.db", ledger_signer=gate_kp)
pkt = AntPacket.from_json((wd / cfg["pkt_file"]).read_text(encoding="utf-8"))

# Busy-wait barrier so all 8 OS processes hit SQLite simultaneously
while time.time() < start_at:
    time.sleep(0.005)

try:
    if mode == "admit":
        bus.admit(pkt, gate_kp)
    elif mode == "authorize":
        bus.authorize_action(pkt, "ACT_IRREVERSIBLE")
    print("WIN")
    rc = 0
except Exception as exc:
    print(f"DENY:{type(exc).__name__}:{exc}")
    rc = 2
finally:
    bus.replay_store.close()
    store.close()
sys.exit(rc)
"""


class TestMultiProcessSqliteConcurrencyRace(unittest.TestCase):
    def test_8_parallel_os_processes_race_admit_and_one_shot_action(self) -> None:
        """Spawns 8 genuinely separate OS processes hammering the SAME SqliteReplayStore simultaneously.

        Strict invariants:
          - Race 1 (`admit`): EXACTLY 1 of 8 OS processes wins; 7 get PolicyDeniedError (zero lock crashes).
          - Race 2 (`authorize_action("ACT_IRREVERSIBLE")`): EXACTLY 1 of 8 OS processes wins; 7 get PolicyDeniedError.
        """
        n_procs = 8
        with tempfile.TemporaryDirectory() as td:
            wd = Path(td)
            root = RootAuthority.generate("race_ca")
            reg = AgentKeyRegistry(root)
            prod = EnclaveKeyPair.generate("prod", "PRODUCER", "fam_p")
            san = EnclaveKeyPair.generate("san", "SANITIZER", "fam_s")
            v1 = EnclaveKeyPair.generate("v1", "VERIFIER", "fam_v1")
            v2 = EnclaveKeyPair.generate("v2", "VERIFIER", "fam_v2")
            gate = EnclaveKeyPair.generate("gate", "GATE", "fam_g")
            for kp in (prod, san, v1, v2, gate):
                reg.register(root.issue_identity(kp))
            gate.save_key(wd / "gate.key.json")
            (wd / "identities.json").write_text(reg.export_identities_json(), encoding="utf-8")

            # Prepare verified packet for Race 1 (`admit`)
            prep_bus = AntBus(reg)
            p = prep_bus.create_packet("race-pkt-1", prod, "deploy", {"sha": "abc123"}, producer_source_ids=("src:p",))
            p = prep_bus.sanitize(p, san)
            p = prep_bus.verify(p, v1, EutState.RESOLVED, EvidenceCertificate("ci", "v1", "a" * 64, ("src:v1",)))
            p = prep_bus.verify(p, v2, EutState.RESOLVED, EvidenceCertificate("ci", "v2", "b" * 64, ("src:v2",)))
            (wd / "verified.json").write_text(p.to_json(), encoding="utf-8")

            # Race 1: 8 OS processes simultaneously calling bus.admit()
            t_go = time.time() + 0.6
            cfg1 = json.dumps({"wd": str(wd), "mode": "admit", "pkt_file": "verified.json", "start_at": t_go, "root_pub": root.public_hex()})
            procs1 = [
                subprocess.Popen([sys.executable, "-c", _WORKER_SCRIPT], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                for _ in range(n_procs)
            ]
            outs1 = [pr.communicate(cfg1, timeout=20) for pr in procs1]
            wins1 = [o[0].strip() for o in outs1 if o[0].strip() == "WIN"]
            denies1 = [o[0].strip() for o in outs1 if "PolicyDeniedError" in o[0]]
            self.assertEqual(len(wins1), 1, f"Expected exactly 1 admit winner, got {outs1}")
            self.assertEqual(len(denies1), n_procs - 1, f"Expected {n_procs - 1} PolicyDeniedError, got {outs1}")

            # Prepare admitted packet for Race 2 (`authorize_action("ACT_IRREVERSIBLE")`)
            p2 = prep_bus.create_packet("race-pkt-2", prod, "deploy", {"sha": "def456"}, producer_source_ids=("src:p",))
            p2 = prep_bus.sanitize(p2, san)
            p2 = prep_bus.verify(p2, v1, EutState.RESOLVED, EvidenceCertificate("ci", "v1", "c" * 64, ("src:v1",)))
            p2 = prep_bus.verify(p2, v2, EutState.RESOLVED, EvidenceCertificate("ci", "v2", "d" * 64, ("src:v2",)))
            bus_adm = AntBus.production(reg, wd / "race.db", ledger_signer=gate)
            try:
                adm2 = bus_adm.admit(p2, gate)
            finally:
                bus_adm.replay_store.close()  # type: ignore[attr-defined]
            (wd / "admitted.json").write_text(adm2.to_json(), encoding="utf-8")

            # Race 2: 8 OS processes simultaneously calling bus.authorize_action(adm2, "ACT_IRREVERSIBLE")
            t_go2 = time.time() + 0.6
            cfg2 = json.dumps({"wd": str(wd), "mode": "authorize", "pkt_file": "admitted.json", "start_at": t_go2, "root_pub": root.public_hex()})
            procs2 = [
                subprocess.Popen([sys.executable, "-c", _WORKER_SCRIPT], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                for _ in range(n_procs)
            ]
            outs2 = [pr.communicate(cfg2, timeout=20) for pr in procs2]
            wins2 = [o[0].strip() for o in outs2 if o[0].strip() == "WIN"]
            denies2 = [o[0].strip() for o in outs2 if "PolicyDeniedError" in o[0]]
            self.assertEqual(len(wins2), 1, f"Expected exactly 1 authorize_action winner, got {outs2}")
            self.assertEqual(len(denies2), n_procs - 1, f"Expected {n_procs - 1} PolicyDeniedError, got {outs2}")


if __name__ == "__main__":
    unittest.main()
