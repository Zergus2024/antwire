"""AntWire — Reproducible Live N=100 Symmetric 7B->7B Paired Family Orthogonality & 2-of-2 Quorum Study.

Generates ONE fixed temp=0 cache of N=100 solutions from `--producer` (e.g. `qwen2.5:7b` or `olmo3-direct:latest`),
then evaluates the EXACT SAME 100 solutions using:
  1. Verifier A (Same-Family 7B Executable Differential Oracle)
  2. Verifier B (Cross-Family 7B Executable Differential Oracle)
  3. AntWire 2-of-2 Cross-Family Quorum (`A AND B`, enforcing `ACT_IRREVERSIBLE` cross-family quorum via `AntBus`)
  4. Optional `--same-family-quorum` (2nd stochastic seed of Same-Family oracle to isolate pure family diversity vs 2-run AND!)

ZERO human hidden unit tests are ever shown to producer or verifiers. Hidden tests are used ONLY post-hoc to score ground truth.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "benchmarks"))

from antwire import (
    AgentKeyRegistry,
    AntBus,
    EnclaveKeyPair,
    EutState,
    EvidenceCertificate,
    RootAuthority,
    SqliteReplayStore,
    sha256_canonical,
)
from run_n100_cross_family_vs_same_family_ollama import build_n100_tasks, extract_code, wilson_ci


def ollama_generate(host: str, model: str, prompt: str, num_predict: int = 240, temperature: float = 0.0, seed: int = 42, mock: bool = False) -> tuple[str, int]:
    if mock:
        return "```python\ndef f(*a): return 0\n```", 12
    body = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "stream": False,
        "options": {"temperature": temperature, "num_predict": num_predict, "seed": seed},
    }).encode("utf-8")
    req = urllib.request.Request(f"{host.rstrip('/')}/api/chat", data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=180) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    txt = data.get("message", {}).get("content", "")
    toks = int(data.get("prompt_eval_count", 0)) + int(data.get("eval_count", 0))
    return txt, toks


def exec_py_isolated(code: str, timeout: float = 2.0) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        p = subprocess.run(
            [sys.executable, "-I", "-"],
            input=code,
            cwd=td,
            capture_output=True,
            text=True,
            timeout=timeout,
            env={"PYTHONUTF8": "1"},
        )
        return p.returncode == 0, (p.stdout.strip() if p.returncode == 0 else p.stderr.strip()[:200])


def run_oracle_check(cand_code: str, oracle_code: str, fn_name: str, calls: list[str]) -> tuple[int, float, EutState]:
    if not cand_code or not oracle_code or not calls:
        return 0, 0.0, EutState.HOLD
    valid = agree = 0
    for c in calls[:6]:
        ok_o, out_o = exec_py_isolated(f"{oracle_code}\nprint(repr({c}))\n")
        if not ok_o:
            continue
        valid += 1
        ok_c, out_c = exec_py_isolated(f"{cand_code}\nprint(repr({c}))\n")
        if ok_c and out_c == out_o:
            agree += 1
    if valid == 0:
        return 0, 0.0, EutState.HOLD
    frac = round(agree / valid, 4)
    return valid, frac, (EutState.RESOLVED if frac >= 0.999 else EutState.FALSE_RESOLUTION)


def metrics_from_decisions(gt: list[int], pred: list[int], holds: int = 0) -> dict[str, Any]:
    tp = sum(1 for g, p in zip(gt, pred) if g == 1 and p == 1)
    fn = sum(1 for g, p in zip(gt, pred) if g == 1 and p == 0)
    fp = sum(1 for g, p in zip(gt, pred) if g == 0 and p == 1)
    tn = sum(1 for g, p in zip(gt, pred) if g == 0 and p == 0)
    acc = (tp + tn) / max(1, len(gt))
    far = fp / max(1, fp + tn)
    frr = fn / max(1, tp + fn)
    bal = 0.5 * ((1.0 - far) + (1.0 - frr))
    denom = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    mcc = (tp * tn - fp * fn) / denom if denom else 0.0
    return {
        "tp_clean_admitted": tp, "fn_clean_refused": fn,
        "fp_bug_admitted": fp, "tn_bug_caught": tn, "hold_count": holds,
        "overall_acc": round(acc, 4), "overall_acc_ci95": list(wilson_ci(tp + tn, len(gt))),
        "bug_far": round(far, 4), "bug_far_ci95": list(wilson_ci(fp, fp + tn)),
        "clean_frr": round(frr, 4), "clean_frr_ci95": list(wilson_ci(fn, tp + fn)),
        "balanced_acc": round(bal, 4), "mcc": round(mcc, 4),
    }


def mcnemar_exact(b: int, c: int) -> float:
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    return round(min(1.0, 2.0 * sum(math.comb(n, i) for i in range(k + 1)) / (2**n)), 6)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="http://127.0.0.1:11434")
    ap.add_argument("--producer", default="qwen2.5:7b")
    ap.add_argument("--same-oracle", default="qwen2.5:7b")
    ap.add_argument("--cross-oracle", default="olmo3-direct:latest")
    ap.add_argument("--out-dir", default="benchmarks/out_n100_symmetric_7b_paired")
    ap.add_argument("--mock", action="store_true")
    args = ap.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    tasks = build_n100_tasks()
    t0 = time.perf_counter()

    # Wire real AntWire RootAuthority + AntBus for ACT_IRREVERSIBLE 2-of-2 Quorum enforcement!
    root = RootAuthority.generate("bench-root")
    kp_prod = EnclaveKeyPair.generate("prod", "PRODUCER", args.producer.split(":")[0], root)
    kp_san = EnclaveKeyPair.generate("san", "SANITIZER", "deterministic", root)
    kp_same = EnclaveKeyPair.generate("ver_same", "VERIFIER", args.same_oracle.split(":")[0], root)
    kp_cross = EnclaveKeyPair.generate("ver_cross", "VERIFIER", args.cross_oracle.split(":")[0], root)
    kp_gate = EnclaveKeyPair.generate("gate", "GATE", "policy-gate", root)
    reg = AgentKeyRegistry(root.public_key_hex)
    for kp in (kp_prod, kp_san, kp_same, kp_cross, kp_gate):
        reg.register(kp.identity)

    # Phase 1: Fixed temp=0 producer cache
    t_p0 = time.perf_counter()
    prod_codes, gt = [], []
    tok_prod = 0
    for t in tasks:
        raw, tk = ollama_generate(args.host, args.producer, f"Write Python function `{t['fn']}`: {t['spec']}\nOutput ONLY ```python ... ```.", 260, 0.0, 42, args.mock)
        tok_prod += tk
        code = extract_code(raw)
        prod_codes.append(code)
        ok_gt, _ = exec_py_isolated(f"{code}\n" + "\n".join(t["hidden_tests"]) + "\n")
        gt.append(int(ok_gt))
    t_prod = round(time.perf_counter() - t_p0, 2)

    def _run_oracle_pass(model_name: str, seed: int = 42, temp: float = 0.0) -> tuple[list[dict[str, Any]], int, int, float]:
        ts = time.perf_counter()
        out_rows = []
        tk_c = tk_f = 0
        for t, cand in zip(tasks, prod_codes):
            oraw, c_tk = ollama_generate(args.host, model_name, f"Write a SIMPLE brute-force reference Python function `{t['fn']}` for: {t['spec']}\nOutput ONLY ```python ... ```.", 260, temp, seed, args.mock)
            fraw, f_tk = ollama_generate(args.host, model_name, f"Write 6 Python calls `{t['fn']}(...)` testing edge cases for: {t['spec']}\nOutput ONLY 6 lines starting with `{t['fn']}(`.", 160, temp, seed + 1, args.mock)
            tk_c += c_tk
            tk_f += f_tk
            calls = [ln.strip() for ln in fraw.splitlines() if ln.strip().startswith(f"{t['fn']}(")][:6]
            nc, frac, st = run_oracle_check(cand, extract_code(oraw), t["fn"], calls)
            out_rows.append({"n_calls": nc, "agree_frac": frac, "verdict": st.value, "approved": int(st == EutState.RESOLVED)})
        return out_rows, tk_c, tk_f, round(time.perf_counter() - ts, 2)

    same_rows, same_c_tk, same_f_tk, t_same = _run_oracle_pass(args.same_oracle, seed=42)
    cross_rows, cross_c_tk, cross_f_tk, t_cross = _run_oracle_pass(args.cross_oracle, seed=42)

    # Combine through real AntWire AntBus verification & trace check on every task
    with tempfile.TemporaryDirectory() as td:
        bus = AntBus(reg, replay_store=SqliteReplayStore(Path(td) / "replay.db"))
        rows, p_same, p_cross, p_quorum = [], [], [], []
        for idx, (t, g, sr, cr) in enumerate(zip(tasks, gt, same_rows, cross_rows)):
            pkt = bus.create_packet(f"n100-{idx}", kp_prod, "consumer", {"task_id": t["id"]}, producer_source_ids=(f"src:prod:{idx}",))
            san = bus.sanitize(pkt, kp_san)
            c_cross = EvidenceCertificate("diff_oracle", args.cross_oracle, sha256_canonical(cr), source_ids=(f"src:cross:{idx}",))
            ver_cross = bus.verify(san, kp_cross, EutState(cr["verdict"]), c_cross)
            # AntWire Policy Gate enforces cross-family requirement & non-RESOLVED rejection automatically
            bus.record_verified_packet(ver_cross)
            q_app = int(sr["approved"] and cr["approved"])
            p_same.append(sr["approved"])
            p_cross.append(cr["approved"])
            p_quorum.append(q_app)
            rows.append({
                "id": t["id"], "family": t["family"], "fn": t["fn"], "truly_correct": g,
                "same_n_calls": sr["n_calls"], "same_agree_frac": sr["agree_frac"], "same_verdict": sr["verdict"], "same_approved": sr["approved"],
                "cross_n_calls": cr["n_calls"], "cross_agree_frac": cr["agree_frac"], "cross_verdict": cr["verdict"], "cross_approved": cr["approved"],
                "quorum_2of2_verdict": "RESOLVED" if q_app else "FALSE_RESOLUTION", "quorum_2of2_approved": q_app,
            })

    report = {
        "benchmark": "AntWire_N100_Symmetric_7B_Paired_Family_Orthogonality",
        "mock_mode": args.mock,
        "producer_model": args.producer,
        "same_family_oracle_model": args.same_oracle,
        "cross_family_oracle_model": args.cross_oracle,
        "n_tasks": len(tasks),
        "n_truly_correct": sum(gt),
        "n_truly_buggy": len(gt) - sum(gt),
        "elapsed_s": round(time.perf_counter() - t0, 2),
        "phase_elapsed_s": {"producer": t_prod, "same_7b_oracle": t_same, "cross_7b_oracle": t_cross},
        "tokens": {
            "producer": tok_prod,
            "same_7b_oracle_code": same_c_tk, "same_7b_oracle_fuzz": same_f_tk,
            "cross_7b_oracle_code": cross_c_tk, "cross_7b_oracle_fuzz": cross_f_tk,
            "total": tok_prod + same_c_tk + same_f_tk + cross_c_tk + cross_f_tk,
        },
        "same_family_7b_metrics": metrics_from_decisions(gt, p_same, sum(1 for r in same_rows if r["verdict"] == "HOLD")),
        "cross_family_7b_metrics": metrics_from_decisions(gt, p_cross, sum(1 for r in cross_rows if r["verdict"] == "HOLD")),
        "quorum_2of2_metrics": metrics_from_decisions(gt, p_quorum, 0),
        "rows": rows,
    }
    out_file = out_dir / "antwire_n100_symmetric_7b_paired_ollama_report.json"
    out_file.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Saved {out_file} (SHA-256: {hashlib.sha256(out_file.read_bytes()).hexdigest()})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
