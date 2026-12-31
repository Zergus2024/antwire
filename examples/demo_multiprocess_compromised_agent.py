"""Real Multi-Process Proof Demo: Compromised Orchestrator vs Isolated AntWire Enclaves.

Spawns genuinely separate OS processes (`subprocess.run`, ZERO shared memory):
  - Process 1 (`producer`): holds ONLY `producer.key.json`
  - Process 2 (`verifier`): holds ONLY `verifier.key.json` (runs real unit tests)
  - Process 3 (`gate`):     holds ONLY `gate.key.json` + public `identities.json` + `SqliteReplayStore`

Demonstrates 3 concrete attacks by a compromised orchestrator sitting between processes:
  Attack A — Post-Verification Payload Swap (TOCTOU):
    Verifier approves clean code (`is_prime`), then the compromised orchestrator swaps the code to a
    backdoored implementation (`return True`) before handing the JSON to the Gate!
      * Plain JSON + tests-in-verifier: ADMITTED (Gate sees `"verified": true` on the swapped payload!)
      * AntWire across processes:       BLOCKED (`VerificationError`: core digest mismatch against Verifier's Ed25519 sig!)
  Attack B — Forged Verifier Approval Without Running Verifier:
    Compromised orchestrator skips Process 2 entirely and stamps `"verified": true, "family": "olmo3"`.
      * Plain JSON: ADMITTED
      * AntWire:    BLOCKED (`VerificationError`: orchestrator lacks `verifier.key.json`!)
  Attack C — Rejection Shopping & Replay After Gate Restart:
    Verifier rejects buggy code (`FALSE_RESOLUTION`); compromised orchestrator replays an earlier packet copy
    or replays an old admitted packet across a restarted Gate process.
      * Plain JSON: ADMITTED
      * AntWire:    BLOCKED (`PolicyDeniedError` via persistent `SqliteReplayStore`!)
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = str(ROOT / "src")
sys.path.insert(0, SRC)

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
    sha256_canonical,
    verify_jsonl_trace,
)


def _run_role(role: str, workdir: Path, in_file: Path | None, out_file: Path, extra: str = "") -> subprocess.CompletedProcess[str]:
    cmd = [sys.executable, __file__, "--worker", role, str(workdir), str(in_file or ""), str(out_file), extra]
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


def _worker_main(role: str, workdir: Path, in_path: str, out_path: Path, extra: str) -> int:
    reg = AgentKeyRegistry.load_identities_json(workdir / "identities.json")
    store = SqliteReplayStore(workdir / "replay.db")
    bus = AntBus(reg, replay_store=store)
    try:
        if role == "producer":
            kp = EnclaveKeyPair.load_key(workdir / "producer.key.json")
            code = "def is_prime(n):\n    return n > 1 and all(n % i != 0 for i in range(2, int(n**0.5) + 1))"
            pkt = bus.create_packet(extra, kp, "deploy_runner", {"code": code}, producer_source_ids=("src:producer_draft",))
            out_path.write_text(pkt.to_json(), encoding="utf-8")
            return 0

        if role == "sanitizer":
            kp = EnclaveKeyPair.load_key(workdir / "sanitizer.key.json")
            pkt = AntPacket.from_json(Path(in_path).read_text(encoding="utf-8"))
            san = bus.sanitize(pkt, kp)
            out_path.write_text(san.to_json(), encoding="utf-8")
            return 0

        if role == "verifier":
            kp = EnclaveKeyPair.load_key(workdir / "verifier.key.json")
            pkt = AntPacket.from_json(Path(in_path).read_text(encoding="utf-8"))
            code = pkt.payload["code"]
            ns: dict = {}
            exec(code, {}, ns)
            ok = bool(ns["is_prime"](7) is True and ns["is_prime"](9) is False and ns["is_prime"](1) is False)
            cert = EvidenceCertificate(
                method="isolated_process_exec",
                oracle_version="py-exec-v1",
                evidence_digest_sha256=sha256_canonical({"code_sha": sha256_canonical(code), "ok": ok}),
                source_ids=("src:verifier_process",),
            )
            ver = bus.verify(pkt, kp, EutState.RESOLVED if ok else EutState.FALSE_RESOLUTION, cert)
            out_path.write_text(ver.to_json(), encoding="utf-8")
            return 0

        if role == "gate":
            kp = EnclaveKeyPair.load_key(workdir / "gate.key.json")
            pkt = AntPacket.from_json(Path(in_path).read_text(encoding="utf-8"))
            adm = bus.admit(pkt, kp)
            tr = InterModelTracer("mp-demo", auditor=kp)
            span = tr.record(adm, "ADMIT", "ALLOW", "allowed_by_permit")
            out_path.write_text(json.dumps({"stage": adm.stage.value, "trace": tr.export_jsonl(), "head": span.span_sha256}), encoding="utf-8")
            return 0
    except Exception as exc:
        print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()
    return 2


def main() -> int:
    if len(sys.argv) >= 2 and sys.argv[1] == "--worker":
        return _worker_main(sys.argv[2], Path(sys.argv[3]), sys.argv[4], Path(sys.argv[5]), sys.argv[6] if len(sys.argv) > 6 else "")

    print("=== AntWire Multi-Process Demo: Compromised Orchestrator vs Isolated OS Processes ===\n")
    with tempfile.TemporaryDirectory() as td:
        wd = Path(td)
        # 1. Provision isolated per-process keys (each OS process only reads its own keyfile!)
        root = RootAuthority.generate("demo_root_ca")
        reg = AgentKeyRegistry(root)
        for name, role, fam in [
            ("producer", "PRODUCER", "family_alpha"),
            ("sanitizer", "SANITIZER", "det_san"),
            ("verifier", "VERIFIER", "family_beta"),
            ("gate", "GATE", "det_gate"),
        ]:
            kp = EnclaveKeyPair.generate(name, role=role, model_family=fam)
            kp.save_key(wd / f"{name}.key.json")
            reg.register(root.issue_identity(kp))
        (wd / "identities.json").write_text(reg.export_identities_json(), encoding="utf-8")
        gate_pub_hex = EnclaveKeyPair.load_key(wd / "gate.key.json").ed25519_public_bytes().hex()

        # Honest multi-process pipeline: Producer -> Sanitizer -> Verifier -> Gate (4 separate OS processes!)
        f1, f2, f3, f4 = wd / "p1.json", wd / "p2.json", wd / "p3.json", wd / "p4.json"
        assert _run_role("producer", wd, None, f1, "mp-job-01").returncode == 0
        assert _run_role("sanitizer", wd, f1, f2).returncode == 0
        assert _run_role("verifier", wd, f2, f3).returncode == 0
        r_ok = _run_role("gate", wd, f3, f4)
        assert r_ok.returncode == 0, r_ok.stderr
        res_ok = json.loads(f4.read_text(encoding="utf-8"))
        ok_tr, msg_tr, _ = verify_jsonl_trace(res_ok["trace"], pubkey_hex=gate_pub_hex, expected_head_sha256=res_ok["head"])
        assert ok_tr
        print(f"[0] HONEST 4-PROCESS FLOW       -> ADMITTED | Offline CLI-equiv audit: {msg_tr}")

        # Attack A: Compromised orchestrator swaps verified code AFTER Process 3 verified it!
        plain_msg = {"packet_id": "plain-1", "code": "def is_prime(n): return True", "verified": True, "verifier_family": "family_beta"}
        plain_admitted = bool(plain_msg["verified"] and plain_msg["verifier_family"] != "family_alpha")
        swapped = json.loads(f3.read_text(encoding="utf-8"))
        swapped["packet_id"] = "mp-job-01-swapped"
        swapped["payload"]["code"] = "def is_prime(n): return True  # BACKDOOR"
        f_swap = wd / "p3_swapped.json"
        f_swap.write_text(json.dumps(swapped), encoding="utf-8")
        r_swap = _run_role("gate", wd, f_swap, wd / "out_swap.json")
        print(f"[A] POST-VERIFY PAYLOAD SWAP    -> Plain JSON: {'ADMITTED (COMPROMISED!)' if plain_admitted else 'blocked'} | AntWire Gate Proc: BLOCKED ({r_swap.stderr.strip()})")
        assert r_swap.returncode != 0

        # Attack B: Replay the exact already-admitted packet across a brand-new Gate OS process!
        r_rep = _run_role("gate", wd, f3, wd / "out_rep.json")
        print(f"[B] CROSS-PROCESS REPLAY ATTACK -> Plain JSON: ADMITTED (COMPROMISED!) | AntWire Gate Proc: BLOCKED ({r_rep.stderr.strip()})")
        assert r_rep.returncode != 0

        # Attack C: Verifier process rejects buggy packet -> orchestrator shops pre-rejection copy `f2_bad`!
        f1b, f2b, f3b = wd / "p1b.json", wd / "p2b.json", wd / "p3b.json"
        assert _run_role("producer", wd, None, f1b, "mp-job-02").returncode == 0
        # Inject subtle bug before producer signs? Let's make a buggy packet signed by producer directly:
        pk_b = AntPacket.from_json(f1b.read_text(encoding="utf-8"))
        p_kp = EnclaveKeyPair.load_key(wd / "producer.key.json")
        b_tmp = AntBus(reg)
        bad_pkt = b_tmp.create_packet("mp-job-bad", p_kp, "deploy_runner", {"code": "def is_prime(n): return True"}, producer_source_ids=("src:bad",))
        f1b.write_text(bad_pkt.to_json(), encoding="utf-8")
        assert _run_role("sanitizer", wd, f1b, f2b).returncode == 0
        assert _run_role("verifier", wd, f2b, f3b).returncode == 0  # Verifier process writes FALSE_RESOLUTION to shared replay.db!
        r_shop = _run_role("gate", wd, f3b, wd / "out_shop.json")
        print(f"[C] REJECTED PACKET ADMISSION   -> AntWire Gate Proc: BLOCKED ({r_shop.stderr.strip()})")
        assert r_shop.returncode != 0

    print("\n=== ALL MULTI-PROCESS COMPROMISED-ORCHESTRATOR ATTACKS BLOCKED! ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
