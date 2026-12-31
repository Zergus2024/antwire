"""AntWire v0.1.1 — Arm D Control (`handoff_model` 7B Pass@1 Alone on exact N=24 FeedbackCatch tasks).

Directly closes the Qwen / Hydrogen XHigh audit requirement: compares
  - Arm A: Naive Retry 1.5B (`qwen2.5:1.5b`, up to 5 rounds)
  - Arm B: FeedbackCatch Early HOLD 1.5B
  - Arm C: FeedbackCatch 1.5B -> Orthogonal Handoff 7B (`olmo3-direct:latest`)
  - Arm D: 7B-Alone Pass@1 (`olmo3-direct:latest` directly on all 24 tasks, 1 call/task)
measuring exact solve rate, cross-family complementarity (tasks solved by 1.5B that 7B fails & vice versa),
total tokens, and CPU wall-clock time!

Usage:
  python benchmarks/run_feedback_catch_arm_d_ollama.py --mock
  python benchmarks/run_feedback_catch_arm_d_ollama.py --model olmo3-direct:latest
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

BENCH_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BENCH_DIR))

from run_feedback_catch_benchmark_ollama import (  # noqa: E402
    TASKS,
    build_prompt,
    call_ollama,
    exact_mcnemar,
    extract_code,
    run_tests_isolated,
    wilson_ci95,
)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="http://127.0.0.1:11434")
    ap.add_argument("--model", default="olmo3-direct:latest")
    ap.add_argument("--ref-report", default=str(BENCH_DIR / "results" / "antwire_v011_feedback_catch_n24_ollama_report.json"))
    ap.add_argument("--out-dir", default="benchmarks/out_feedback_catch_arm_d")
    ap.add_argument("--mock", action="store_true")
    args = ap.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    t_start = time.perf_counter()

    ref = json.loads(Path(args.ref_report).read_text(encoding="utf-8"))
    ref_by_id = {r["task_id"]: r for r in ref["per_task"]}

    print(f"=== AntWire FeedbackCatch Arm D Control (model={args.model}, N={len(TASKS)}, mock={args.mock}) ===", flush=True)
    d_vec: list[int] = []
    c_vec: list[int] = []
    a_vec: list[int] = []
    tot_tok = 0
    tot_time = 0.0
    per_task: list[dict[str, Any]] = []

    for task in TASKS:
        prompt = build_prompt(task)
        raw, pt, ct, dt = call_ollama(args.host, args.model, prompt, mock=args.mock)
        code = extract_code(raw)
        ok, err = run_tests_isolated(code, task["tests"])
        d_ok = int(ok)
        d_tok = pt + ct
        tot_tok += d_tok
        tot_time += dt

        rr = ref_by_id[task["id"]]
        d_vec.append(d_ok)
        c_vec.append(int(rr["arm_c_solved"]))
        a_vec.append(int(rr["arm_a_solved"]))
        per_task.append({
            "task_id": task["id"], "fn": task["fn"],
            "arm_a_15b_solved": int(rr["arm_a_solved"]),
            "arm_c_handoff_solved": int(rr["arm_c_solved"]),
            "arm_d_7b_alone_solved": d_ok,
            "arm_d_tokens": d_tok,
            "arm_d_time_s": round(dt, 2),
            "arm_d_err": "" if ok else err,
        })
        print(
            f"  [{task['id']} {task['fn']:21s}] A(1.5B)={rr['arm_a_solved']} | C(Handoff)={rr['arm_c_solved']} | D(7B-alone)={d_ok} ({d_tok}t, {dt:.1f}s)",
            flush=True,
        )

    n = len(TASKS)
    d_sum = sum(d_vec)
    c_sum = sum(c_vec)
    only_15b = sum(1 for a, d in zip(a_vec, d_vec) if a == 1 and d == 0)
    only_7b = sum(1 for a, d in zip(a_vec, d_vec) if a == 0 and d == 1)
    both_ok = sum(1 for a, d in zip(a_vec, d_vec) if a == 1 and d == 1)
    arm_c_ref = ref["arms"]["ArmC_FeedbackCatch_OrthogonalHandoff"]
    arm_a_ref = ref["arms"]["ArmA_NaiveRetry"]

    report = {
        "benchmark": "AntWire_v011_FeedbackCatch_ArmD_7BAlone_Control",
        "mock_mode": args.mock,
        "model": args.model,
        "n_tasks": n,
        "elapsed_s": round(time.perf_counter() - t_start, 2),
        "ArmD_7BAlone_Pass1": {
            "solved": d_sum, "n": n, "rate": round(d_sum / n, 4), "ci95": wilson_ci95(d_sum, n),
            "total_tokens": tot_tok, "llm_time_s": round(tot_time, 2), "llm_calls": n,
        },
        "comparison_vs_archived_N24": {
            "ArmA_15B_NaiveRetry": {"solved": arm_a_ref["solved"], "tokens": arm_a_ref["total_tokens"], "time_s": arm_a_ref["llm_time_s"]},
            "ArmC_Handoff_15B_to_7B": {"solved": c_sum, "tokens": arm_c_ref["total_tokens"], "time_s": arm_c_ref["llm_time_s"]},
            "ArmD_7B_Alone_Pass1": {"solved": d_sum, "tokens": tot_tok, "time_s": round(tot_time, 2)},
            "ArmC_vs_ArmD_mcnemar": exact_mcnemar(c_vec, d_vec),
            "ArmD_vs_ArmA_mcnemar": exact_mcnemar(d_vec, a_vec),
            "cross_family_overlap_A_vs_D": {
                "both_15b_and_7b": both_ok,
                "only_15b_solved": only_15b,
                "only_7b_solved": only_7b,
                "union_15b_or_7b": both_ok + only_15b + only_7b,
            },
            "ArmC_time_delta_vs_ArmD_pct": round(100.0 * (arm_c_ref["llm_time_s"] / max(1e-6, tot_time) - 1.0), 2),
            "ArmC_tokens_delta_vs_ArmD_pct": round(100.0 * (arm_c_ref["total_tokens"] / max(1, tot_tok) - 1.0), 2),
        },
        "per_task": per_task,
    }
    rep_path = out_dir / ("feedback_catch_arm_d_mock_report.json" if args.mock else "feedback_catch_arm_d_ollama_report.json")
    rep_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\n=== ARM D COMPLETE -> {rep_path} ===", flush=True)
    print(json.dumps(report["comparison_vs_archived_N24"], indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
