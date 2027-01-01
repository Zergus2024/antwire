"""AntWire v0.1.2 — N=100 Arm 3: Executable Cross-Family Differential Oracle (`EvidenceCertificate`, ZERO Human Tests!).

Follow-up to `benchmarks/N100_CROSS_FAMILY_RESULTS_v0.1.md`, where static prose-only review failed:
  - Static Same-Family (`qwen2.5:1.5b`):  Bug FAR = 34.4%, Clean FRR = 50.0%, MCC = 0.153
  - Static Cross-Family (`olmo3-direct`): Bug FAR =  9.4%, Clean FRR = 88.9%, MCC = 0.028

Tests whether **Executable Cross-Family Differential Verification** (`olmo3-direct:latest` independently writes
a brute-force reference oracle + 6 edge-case inputs from the specification, executed in an isolated child
subprocess against `qwen2.5:1.5b`'s candidate — using ZERO ground-truth human tests!) simultaneously achieves
low Bug FAR AND low Clean FRR (high MCC!) on the exact same N = 100 tasks!
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "benchmarks"))
from run_n100_cross_family_vs_same_family_ollama import (
    build_n100_tasks,
    compute_mcc,
    exact_mcnemar,
    extract_code,
    ollama_chat,
    run_tests_sandbox,
    wilson_ci,
)


def extract_calls(text: str, fn: str, max_n: int = 6) -> list[str]:
    calls: list[str] = []
    seen: set[str] = set()
    for ln in text.splitlines():
        s = ln.strip().lstrip("-*0123456789.) ").strip("`")
        if s.startswith(f"{fn}(") and s.endswith(")") and len(s) < 160:
            if s not in seen and not any(bad in s for bad in ("import", "open(", "eval(", "exec(", "__")):
                seen.add(s)
                calls.append(s)
                if len(calls) >= max_n:
                    break
    return calls


def eval_calls_isolated(code: str, calls: list[str]) -> list[tuple[bool, str]]:
    if not code or not calls or any(bad in code for bad in ("import os", "subprocess", "eval(", "exec(", "open(")):
        return [(False, "UNSAFE")] * len(calls)
    driver = (
        code
        + "\n\nimport json as _j\n_out = []\n"
        + f"_calls = {calls!r}\n"
        + "for _c in _calls:\n"
        + "    try:\n"
        + "        _v = eval(_c)\n"
        + "        _out.append([True, repr(_v)])\n"
        + "    except ValueError:\n"
        + "        _out.append([True, 'RAISES:ValueError'])\n"
        + "    except Exception as _e:\n"
        + "        _out.append([False, type(_e).__name__])\n"
        + "print(_j.dumps(_out))\n"
    )
    with tempfile.TemporaryDirectory() as td:
        sp = Path(td) / "eval_driver.py"
        sp.write_text(driver, encoding="utf-8")
        try:
            r = subprocess.run([sys.executable, "-I", str(sp)], cwd=td, capture_output=True, text=True, timeout=3.0)
            if r.returncode != 0:
                return [(False, "CRASH")] * len(calls)
            raw = json.loads(r.stdout.strip().splitlines()[-1])
            return [(bool(a), str(b)) for a, b in raw]
        except Exception:
            return [(False, "TIMEOUT")] * len(calls)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--producer", default="qwen2.5:1.5b")
    ap.add_argument("--cross-oracle", default="olmo3-direct:latest")
    ap.add_argument("--ollama-url", default="http://127.0.0.1:11434/api/chat")
    ap.add_argument("--out-dir", default="benchmarks/out_n100_exec_oracle")
    ap.add_argument("--limit", type=int, default=100)
    ap.add_argument("--mock", action="store_true")
    args = ap.parse_args()

    t0 = time.perf_counter()
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    tasks = build_n100_tasks()[: args.limit]

    sys_prod = "You are a Python engineer. Output ONLY a single valid Python function inside ```python ... ```."
    sys_ora = "You are an independent verification engineer. Write a clean, simple, brute-force Python reference implementation inside ```python ... ```."
    sys_fuzz = "Output ONLY 6 valid Python function calls testing normal and tricky edge cases, one call per line, no asserts, no comments."

    rows = []
    tot_tok_prod = tot_tok_ora = tot_tok_fuzz = 0

    for idx, t in enumerate(tasks, 1):
        p_msg = f"Write a Python function `{t['fn']}` satisfying:\n{t['spec']}\nOutput ONLY the function in ```python ... ```."
        raw_p, pt0, ct0, _ = ollama_chat(args.producer, sys_prod, p_msg, args.ollama_url, 260, args.mock)
        tot_tok_prod += pt0 + ct0
        cand_code = extract_code(raw_p)
        truly_correct = int(run_tests_sandbox(cand_code, t["tests"]))

        o_msg = f"Write a simple, exact reference implementation of `{t['fn']}` satisfying:\n{t['spec']}\nOutput ONLY the function in ```python ... ```."
        raw_o, pt1, ct1, _ = ollama_chat(args.cross_oracle, sys_ora, o_msg, args.ollama_url, 280, args.mock)
        tot_tok_ora += pt1 + ct1
        ora_code = extract_code(raw_o)

        f_msg = (
            f"Write 6 diverse Python calls to `{t['fn']}(...)` covering normal, empty, negative, duplicate, and boundary/invalid cases.\n"
            f"Specification: {t['spec']}\nOutput ONLY 6 plain lines starting with `{t['fn']}(`:"
        )
        raw_f, pt2, ct2, _ = ollama_chat(args.cross_oracle, sys_fuzz, f_msg, args.ollama_url, 160, args.mock)
        tot_tok_fuzz += pt2 + ct2
        calls = extract_calls(raw_f, t["fn"], max_n=6)

        if not calls:
            verdict = "HOLD"
            approved = 0
            agree_frac = 0.0
        else:
            out_o = eval_calls_isolated(ora_code, calls)
            valid_o = [(j, out_o[j][1]) for j in range(len(calls)) if out_o[j][0]]
            if not valid_o:
                verdict = "HOLD"
                approved = 0
                agree_frac = 0.0
            else:
                out_c = eval_calls_isolated(cand_code, calls)
                matches = sum(1 for j, y in valid_o if out_c[j][0] and out_c[j][1] == y)
                agree_frac = round(matches / len(valid_o), 4)
                if agree_frac == 1.0:
                    verdict = "RESOLVED"
                    approved = 1
                else:
                    verdict = "FALSE_RESOLUTION"
                    approved = 0

        rows.append({
            "id": t["id"],
            "family": t["family"],
            "fn": t["fn"],
            "truly_correct": truly_correct,
            "n_calls": len(calls),
            "agree_frac": agree_frac,
            "eut_verdict": verdict,
            "exec_oracle_approved": approved,
        })
        if idx % 10 == 0 or idx == len(tasks):
            b_n = sum(1 for r in rows if r["truly_correct"] == 0)
            c_n = sum(1 for r in rows if r["truly_correct"] == 1)
            fp = sum(1 for r in rows if r["truly_correct"] == 0 and r["exec_oracle_approved"] == 1)
            fn = sum(1 for r in rows if r["truly_correct"] == 1 and r["exec_oracle_approved"] == 0)
            print(f"  [{idx:3d}/{len(tasks)}] bugs={b_n} clean={c_n} | ExecOracle FAR={fp}/{b_n} | FRR={fn}/{c_n} | elapsed={time.perf_counter()-t0:.1f}s", flush=True)

    bugs = [r for r in rows if r["truly_correct"] == 0]
    clean = [r for r in rows if r["truly_correct"] == 1]
    tp = sum(1 for r in clean if r["exec_oracle_approved"] == 1)
    fn = sum(1 for r in clean if r["exec_oracle_approved"] == 0)
    fp = sum(1 for r in bugs if r["exec_oracle_approved"] == 1)
    tn = sum(1 for r in bugs if r["exec_oracle_approved"] == 0)
    far = fp / max(1, len(bugs))
    frr = fn / max(1, len(clean))

    report = {
        "benchmark": "AntWire_N100_Executable_CrossFamily_Differential_Oracle",
        "mock_mode": bool(args.mock),
        "producer_model": args.producer,
        "cross_oracle_model": args.cross_oracle,
        "n_tasks": len(rows),
        "n_truly_correct": len(clean),
        "n_truly_buggy": len(bugs),
        "elapsed_s": round(time.perf_counter() - t0, 2),
        "tokens": {"producer": tot_tok_prod, "oracle_code": tot_tok_ora, "oracle_fuzz": tot_tok_fuzz},
        "exec_oracle_metrics": {
            "tp_clean_admitted": tp,
            "fn_clean_refused": fn,
            "fp_bug_admitted": fp,
            "tn_bug_caught": tn,
            "hold_count": sum(1 for r in rows if r["eut_verdict"] == "HOLD"),
            "bug_far": round(far, 4),
            "bug_far_ci95": wilson_ci(fp, len(bugs)),
            "clean_frr": round(frr, 4),
            "clean_frr_ci95": wilson_ci(fn, len(clean)),
            "balanced_acc": round(0.5 * ((1 - frr) + (1 - far)), 4),
            "mcc": compute_mcc(tp, tn, fp, fn),
        },
        "rows": rows,
    }
    rep_p = out_dir / "antwire_n100_exec_oracle_ollama_report.json"
    rep_p.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\n=== N={len(rows)} EXEC-ORACLE COMPLETE in {report['elapsed_s']}s -> {rep_p} ===", flush=True)
    print(json.dumps({k: v for k, v in report.items() if k != "rows"}, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
