"""AntWire v0.1.1 — Matched-Accuracy Arm A Control (`num_predict=512` 3-Turn Free-Text Chat).

Directly closes the methodological audit critique of `RESULTS_v0.1.md`:
In the original v0.1.1 A/B/C run, Arm A's verifier turn used `num_predict=140`, truncating
free-text reviews before emitting `VERDICT: APPROVE` (`clean_admitted=3/24`, `clean_correct=0/24`).
This matched-accuracy control gives Arm A generous natural-language budgets (`400 / 512 / 320` tokens)
on the exact same `N=24` clean tasks (`qwen2.5:1.5b` producer + `olmo3-direct:latest` verifier),
measuring true tokens per solved task and wall-clock speedup against archived `Arm C` (`21/24`).

Usage:
  python benchmarks/run_abc_matched_arm_a_control.py --mock
  python benchmarks/run_abc_matched_arm_a_control.py --producer qwen2.5:1.5b --verifier olmo3-direct:latest
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

BENCH_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BENCH_DIR))

from run_ollama_abc_benchmark import (  # noqa: E402
    CLEAN_TASKS,
    extract_code,
    ollama_chat,
    parse_verdict_approve,
    run_sandbox_tests,
)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="http://127.0.0.1:11434")
    ap.add_argument("--producer", default="qwen2.5:1.5b")
    ap.add_argument("--verifier", default="olmo3-direct:latest")
    ap.add_argument("--n-clean", type=int, default=24)
    ap.add_argument("--ref-report", default=str(BENCH_DIR / "results" / "antwire_v011_ollama_qwen25_olmo3_report.json"))
    ap.add_argument("--out-dir", default="benchmarks/out_abc_matched_arm_a")
    ap.add_argument("--mock", action="store_true")
    args = ap.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    ref = json.loads(Path(args.ref_report).read_text(encoding="utf-8"))
    tasks = CLEAN_TASKS[: args.n_clean]
    t0 = time.perf_counter()

    pt_tot = ct_tot = 0
    llm_s = 0.0
    admitted = correct = r1_correct = 0
    per_task = []

    print(f"=== AntWire Matched-Accuracy Arm A Control (producer={args.producer}, verifier={args.verifier}, N={len(tasks)}, budgets=400/512/320, mock={args.mock}) ===", flush=True)
    for idx, t in enumerate(tasks, 1):
        t_p1 = f"Write a Python function `{t['fn']}` to solve: {t['spec']}. Explain your reasoning briefly and provide code in ```python ... ```."
        r1, pt1, ct1, dt1 = ollama_chat(
            args.host, args.producer,
            [{"role": "system", "content": "You are a helpful Python coding agent."}, {"role": "user", "content": t_p1}],
            num_predict=400, mock=args.mock,
        )
        r2, pt2, ct2, dt2 = ollama_chat(
            args.host, args.verifier,
            [
                {"role": "system", "content": "You are a concise code reviewer. Review the solution briefly (2-4 sentences) and ALWAYS end on a new line with `VERDICT: APPROVE` or `VERDICT: REJECT`."},
                {"role": "user", "content": f"Task: {t['spec']}\n\nProducer wrote:\n{r1}\n\nReview and conclude with VERDICT: APPROVE or VERDICT: REJECT."},
            ],
            num_predict=512, mock=args.mock,
        )
        r3, pt3, ct3, dt3 = ollama_chat(
            args.host, args.producer,
            [
                {"role": "system", "content": "You are a helpful Python coding agent."},
                {"role": "user", "content": t_p1},
                {"role": "assistant", "content": r1},
                {"role": "user", "content": f"Reviewer feedback:\n{r2}\nOutput the final confirmed ```python``` code."},
            ],
            num_predict=320, mock=args.mock,
        )
        pt_tot += pt1 + pt2 + pt3
        ct_tot += ct1 + ct2 + ct3
        dt = dt1 + dt2 + dt3
        llm_s += dt

        app = parse_verdict_approve(r2)
        c1_ok = run_sandbox_tests(extract_code(r1), t["tests"])
        c3_ok = run_sandbox_tests(extract_code(r3), t["tests"])
        if c1_ok:
            r1_correct += 1
        if app:
            admitted += 1
            if c3_ok:
                correct += 1
        per_task.append({
            "task_id": t["id"], "fn": t["fn"],
            "tokens": pt1 + pt2 + pt3 + ct1 + ct2 + ct3, "time_s": round(dt, 2),
            "approved": app, "r1_ok": c1_ok, "r3_ok": c3_ok, "admitted_correct": bool(app and c3_ok),
        })
        if idx % 6 == 0 or idx == len(tasks):
            print(f"  [ArmA_Matched] {idx}/{len(tasks)} | admitted={admitted}/{idx} | correct={correct}/{idx} | tok={pt_tot+ct_tot} | {llm_s:.1f}s", flush=True)

    arm_a_tot = pt_tot + ct_tot
    arm_c_ref = ref["arms"]["ArmC_AntWire_v011"]
    arm_c_tot = ref["efficiency_comparison"]["armC_total_tokens"]
    arm_c_s = arm_c_ref["llm_time_s"]
    arm_c_ok = arm_c_ref["clean_correct"]

    report = {
        "benchmark": "AntWire_v011_MatchedAccuracy_ArmA_Control",
        "mock_mode": args.mock,
        "producer_model": args.producer,
        "verifier_model": args.verifier,
        "n_clean": len(tasks),
        "turn_budgets": [400, 512, 320],
        "elapsed_s": round(time.perf_counter() - t0, 2),
        "ArmA_Matched_FreeTextChat": {
            "prompt_tokens": pt_tot,
            "completion_tokens": ct_tot,
            "total_tokens": arm_a_tot,
            "llm_time_s": round(llm_s, 2),
            "clean_admitted": admitted,
            "clean_correct": correct,
            "r1_raw_correct": r1_correct,
            "tokens_per_correct": round(arm_a_tot / max(1, correct), 1),
        },
        "comparison_vs_archived_ArmC": {
            "ArmC_clean_correct": arm_c_ok,
            "ArmC_total_tokens_incl_byz": arm_c_tot,
            "ArmC_llm_time_s_incl_byz": round(arm_c_s, 2),
            "ArmC_tokens_per_correct": round(arm_c_tot / max(1, arm_c_ok), 1),
            "token_reduction_ArmC_vs_ArmA_Matched_pct": round(100.0 * (1.0 - arm_c_tot / max(1, arm_a_tot)), 2),
            "wall_clock_speedup_ArmA_Matched_over_ArmC": round(llm_s / max(1e-6, arm_c_s), 2),
        },
        "per_task": per_task,
    }
    rep_path = out_dir / ("abc_matched_arm_a_mock_report.json" if args.mock else "abc_matched_arm_a_ollama_report.json")
    rep_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\n=== MATCHED ARM A COMPLETE -> {rep_path} ===", flush=True)
    print(json.dumps(report["comparison_vs_archived_ArmC"], indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
