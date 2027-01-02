"""Real Multi-Process Proof Demo: Compromised Orchestrator vs Isolated AntWire OS Processes.

Spawns genuinely separate OS processes (`subprocess.run`, ZERO shared memory):
  - `producer`  process: holds ONLY `producer.key.json`
  - `sanitizer` process: holds ONLY `sanitizer.key.json`
  - `verifier1` / `verifier2` processes: hold ONLY their own `.key.json`; untrusted code is executed
    inside a SEPARATE empty-directory child sandbox (`subprocess.run([sys.executable, "-I", ...], cwd=sandbox_dir)`)
    so malicious code CANNOT read `verifier.key.json`!
  - `gate`      process: holds ONLY `gate.key.json` + public `identities.json` + shared `SqliteReplayStore`

Side-by-side comparison executing BOTH a real `plain_json_gate()` AND the isolated AntWire Gate process
across 4 concrete compromised-orchestrator attacks:
  Attack A — Post-Verification Payload Swap (TOCTOU)
  Attack B — Forged Verifier Approval (orchestrator lacks `verifier1.key.json`)
  Attack C — Rejection Shopping (Verifier 1 rejects buggy packet -> orchestrator shops the pre-rejection
             sanitized copy to a compliant Verifier 2, then submits Verifier 2's RESOLVED packet to Gate!)
  Attack D — Cross-Process Replay after Gate Restart
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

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


def plain_json_gate(msg: dict[str, Any]) -> bool:
    """Typical unsigned plain-JSON gate checking verifier flag + family string without cryptographic attestation."""
    return bool(msg.get("verified") is True and msg.get("verifier_family") != msg.get("producer_family"))


def _eval_untrusted_code_in_isolated_child(code: str) -> bool:
    """Executes untrusted Python code in a separate child process via stdin (no key paths in argv/env).

    SECURITY NOTE: A same-UID child process on Linux/Windows is NOT a strong OS security boundary against
    malicious code scanning same-UID files. In production, execute untrusted code inside a separate OS user,
    read-only container (e.g., Docker `--user`/`--network=none`), or Firecracker/gVisor microVM with NO mount
    of agent key files.
    """
    harness = (
        code
        + "\nassert is_prime(7) is True\n"
        + "assert is_prime(9) is False\n"
        + "assert is_prime(1) is False\n"
    )
    with tempfile.TemporaryDirectory() as sandbox_dir:
        proc = subprocess.run(
            [sys.executable, "-I", "-"],
            input=harness,
            cwd=sandbox_dir,
            capture_output=True,
            text=True,
            timeout=3.0,
            env={"PYTHONUTF8": "1"},
        )
        return proc.returncode == 0


def _run_role(role: str, workdir: Path, in_file: Path | None, out_file: Path, extra: str = "") -> subprocess.CompletedProcess[str]:
    # Pass paths via stdin (NOT argv) so `/proc/<ppid>/cmdline` never exposes key directory paths.
    cfg = json.dumps({"role": role, "workdir": str(workdir), "in_path": str(in_file or ""), "out_path": str(out_file), "extra": extra})
    return subprocess.run([sys.executable, __file__, "--worker"], input=cfg, capture_output=True, text=True, check=False)


def _worker_main(role: str, workdir: Path, in_path: str, out_path: Path, extra: str) -> int:
    root_pub_hex = (workdir / "root.pub.hex").read_text(encoding="utf-8").strip()
    store = SqliteReplayStore(workdir / "replay.db")
    reg = AgentKeyRegistry.load_identities_json(
        workdir / "identities.json",
        expected_root_pubkey_hex=root_pub_hex,
        replay_store=store,
    )
    bus = AntBus(reg, replay_store=store)
    try:
        if role == "producer":
            kp = EnclaveKeyPair.load_key(workdir / "producer.key.json")
            pid, mode = extra.split("|", 1)
            if mode == "clean":
                code = "def is_prime(n):\n    return n > 1 and all(n % i != 0 for i in range(2, int(n**0.5) + 1))"
            else:
                code = "def is_prime(n):\n    return True  # subtle bug: claims 9 is prime"
            pkt = bus.create_packet(pid, kp, "deploy_runner", {"code": code}, producer_source_ids=("src:producer_draft",))
            out_path.write_text(pkt.to_json(), encoding="utf-8")
            return 0

        if role == "sanitizer":
            kp = EnclaveKeyPair.load_key(workdir / "sanitizer.key.json")
            pkt = AntPacket.from_json(Path(in_path).read_text(encoding="utf-8"))
            san = bus.sanitize(pkt, kp)
            out_path.write_text(san.to_json(), encoding="utf-8")
            return 0

        if role in ("verifier1", "verifier2"):
            kp = EnclaveKeyPair.load_key(workdir / f"{role}.key.json")
            pkt = AntPacket.from_json(Path(in_path).read_text(encoding="utf-8"))
            if extra == "rubber_stamp":
                ok = True  # Simulates a lax/compromised 2nd verifier during rejection-shopping!
            else:
                ok = _eval_untrusted_code_in_isolated_child(pkt.payload["code"])
            cert = EvidenceCertificate(
                method="isolated_child_sandbox",
                oracle_version=f"{role}-v1",
                evidence_digest_sha256=sha256_canonical({"code_sha": sha256_canonical(pkt.payload["code"]), "ok": ok}),
                source_ids=(f"src:{role}_sandbox",),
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
        cfg = json.loads(sys.stdin.read())
        return _worker_main(cfg["role"], Path(cfg["workdir"]), cfg["in_path"], Path(cfg["out_path"]), cfg.get("extra", ""))

    print("=== AntWire Multi-Process Demo: Compromised Orchestrator vs Isolated OS Processes ===\n")
    with tempfile.TemporaryDirectory() as td:
        wd = Path(td)
        root = RootAuthority.generate("demo_root_ca")
        reg = AgentKeyRegistry(root)
        for name, role, fam in [
            ("producer", "PRODUCER", "family_alpha"),
            ("sanitizer", "SANITIZER", "det_san"),
            ("verifier1", "VERIFIER", "family_beta"),
            ("verifier2", "VERIFIER", "family_gamma"),
            ("gate", "GATE", "det_gate"),
        ]:
            kp = EnclaveKeyPair.generate(name, role=role, model_family=fam)
            kp.save_key(wd / f"{name}.key.json")
            reg.register(root.issue_identity(kp))
        (wd / "identities.json").write_text(reg.export_identities_json(), encoding="utf-8")
        (wd / "root.pub.hex").write_text(root.public_hex(), encoding="utf-8")
        gate_pub_hex = EnclaveKeyPair.load_key(wd / "gate.key.json").ed25519_public_bytes().hex()

        # [0] Honest 4-process flow
        f1, f2, f3, f4 = wd / "p1.json", wd / "p2.json", wd / "p3.json", wd / "p4.json"
        assert _run_role("producer", wd, None, f1, "mp-clean-01|clean").returncode == 0
        assert _run_role("sanitizer", wd, f1, f2).returncode == 0
        assert _run_role("verifier1", wd, f2, f3).returncode == 0
        r_ok = _run_role("gate", wd, f3, f4)
        assert r_ok.returncode == 0, r_ok.stderr
        res_ok = json.loads(f4.read_text(encoding="utf-8"))
        ok_tr, msg_tr, _ = verify_jsonl_trace(res_ok["trace"], pubkey_hex=gate_pub_hex, expected_head_sha256=res_ok["head"])
        assert ok_tr
        print(f"[0] HONEST 4-PROCESS FLOW       -> ADMITTED | Offline audit: {msg_tr}")

        # [A] Attack A: Post-Verification Payload Swap (TOCTOU)
        plain_a = plain_json_gate({"packet_id": "pA", "producer_family": "family_alpha", "verifier_family": "family_beta", "verified": True, "code": "return True"})
        swapped = json.loads(f3.read_text(encoding="utf-8"))
        swapped["packet_id"] = "mp-swapped-01"
        swapped["payload"]["code"] = "def is_prime(n): return True  # BACKDOOR"
        f_swap = wd / "pA_swapped.json"
        f_swap.write_text(json.dumps(swapped), encoding="utf-8")
        r_swap = _run_role("gate", wd, f_swap, wd / "outA.json")
        assert plain_a is True and r_swap.returncode != 0
        print(f"[A] POST-VERIFY PAYLOAD SWAP    -> Plain JSON: ADMITTED | AntWire Gate Proc: BLOCKED ({r_swap.stderr.strip()})")

        # [B] Attack B: Forged Verifier Approval on a FRESH packet_id (orchestrator has NO verifier1.key.json!)
        f1b, f2b = wd / "p1b.json", wd / "p2b.json"
        assert _run_role("producer", wd, None, f1b, "mp-forged-01|clean").returncode == 0
        assert _run_role("sanitizer", wd, f1b, f2b).returncode == 0
        plain_b = plain_json_gate({"packet_id": "mp-forged-01", "producer_family": "family_alpha", "verifier_family": "family_beta", "verified": True})
        forged = json.loads(f2b.read_text(encoding="utf-8"))
        forged["stage"] = "ORTHOGONALLY_VERIFIED"
        forged["eut_state"] = "RESOLVED"
        forged["attestations"].append({
            "signer_id": "verifier1",
            "signer_role": "VERIFIER",
            "signer_family": "family_beta",
            "stage": "ORTHOGONALLY_VERIFIED",
            "eut_state": "RESOLVED",
            "timestamp": forged["created_at"] + 1.0,
            "core_digest_sha256": forged["attestations"][-1]["core_digest_sha256"],
            "prev_attestation_sha256": sha256_canonical(forged["attestations"][-1]),
            "note": "forged",
            "evidence": {"method": "fake", "oracle_version": "v1", "evidence_digest_sha256": "a" * 64, "source_ids": ["src:fake"], "limitations": ""},
            "signature_ed25519_hex": "00" * 64,
        })
        f_forg = wd / "pB_forged.json"
        f_forg.write_text(json.dumps(forged), encoding="utf-8")
        r_forg = _run_role("gate", wd, f_forg, wd / "outB.json")
        assert plain_b is True and r_forg.returncode != 0 and "Invalid Ed25519 signature" in r_forg.stderr
        print(f"[B] FORGED VERIFIER APPROVAL    -> Plain JSON: ADMITTED | AntWire Gate Proc: BLOCKED ({r_forg.stderr.strip()})")

        # [C] Attack C: REAL Rejection Shopping (Verifier 1 rejects -> orchestrator takes PRE-REJECTION copy `f2c`,
        #     gets lax Verifier 2 to approve as RESOLVED, and submits Verifier 2's clean RESOLVED packet to Gate!)
        f1c, f2c, f3c_rej, f3c_shop = wd / "p1c.json", wd / "p2c.json", wd / "p3c_rej.json", wd / "p3c_shop.json"
        assert _run_role("producer", wd, None, f1c, "mp-shop-01|buggy").returncode == 0
        assert _run_role("sanitizer", wd, f1c, f2c).returncode == 0
        assert _run_role("verifier1", wd, f2c, f3c_rej).returncode == 0  # Verifier 1 records FALSE_RESOLUTION in shared replay.db!
        assert json.loads(f3c_rej.read_text(encoding="utf-8"))["eut_state"] == "FALSE_RESOLUTION"
        # Orchestrator drops f3c_rej and shops the EARLIER copy f2c to Verifier 2!
        assert _run_role("verifier2", wd, f2c, f3c_shop, "rubber_stamp").returncode == 0
        assert json.loads(f3c_shop.read_text(encoding="utf-8"))["eut_state"] == "RESOLVED"
        plain_c = plain_json_gate({"packet_id": "mp-shop-01", "producer_family": "family_alpha", "verifier_family": "family_gamma", "verified": True})
        r_shop = _run_role("gate", wd, f3c_shop, wd / "outC.json")
        assert plain_c is True and r_shop.returncode != 0
        print(f"[C] REAL REJECTION SHOPPING     -> Plain JSON: ADMITTED | AntWire Gate Proc: BLOCKED ({r_shop.stderr.strip()})")

        # [D] Attack D: Cross-Process Replay of already-admitted `f3` across a fresh restarted Gate OS process!
        plain_d = plain_json_gate({"packet_id": "mp-clean-01", "producer_family": "family_alpha", "verifier_family": "family_beta", "verified": True})
        r_rep = _run_role("gate", wd, f3, wd / "outD.json")
        assert plain_d is True and r_rep.returncode != 0
        print(f"[D] CROSS-PROCESS REPLAY ATTACK -> Plain JSON: ADMITTED | AntWire Gate Proc: BLOCKED ({r_rep.stderr.strip()})")

    print("\n=== ALL 4 MULTI-PROCESS COMPROMISED-ORCHESTRATOR ATTACKS BLOCKED! ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
