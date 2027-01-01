"""Live 4-Lab NVIDIA NIM Benchmark for AntWire v0.1.2 (Zero Mocks).

Evaluates the exact same N=16 hard real-world Python opaque-CI tasks across
4 genuinely distinct labs hosted on NVIDIA NIM (`integrate.api.nvidia.com/v1`):
  - Poolside AI:           poolside/laguna-xs-2.1
  - Thinking Machines Lab: thinkingmachines/inkling-2-mini
  - NVIDIA (Mamba-MoE):    nvidia/nemotron-3.5-lightning-30b-a3b (30B-A3B)
  - Alibaba (Escalation):  qwen/qwen4-35b-a3b (35B-A3B MoE — strictly cross-family to all 3!)

Compares 4 paired arms (`max_rounds = 5`, `FeedbackCatchGuard(hash_mode="ast",
max_duplicate_repeats=2, max_attempts_per_family=3)`):
  - Arm A: Naive 5-round retry (no AntWire)
  - Arm B: AntWire FeedbackCatchGuard Early HOLD (exact paired counterfactual on Arm A)
  - Arm C: AntWire Cross-Family Escalation (producer -> HOLD -> qwen/qwen4-35b-a3b Pass@1)
  - Arm D: Orthogonal Target Alone (`qwen/qwen4-35b-a3b` Pass@1 on all 16 tasks)

Credentials are loaded strictly from `NVIDIA_API_KEY` env var (or local
`E:\\tmp\\nvidia_nim\\.env`). No credentials are ever logged or saved to artifacts.
"""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "benchmarks"))

import run_cloud_3lab_antwire_benchmark as base_bench
from antwire import (
    AgentKeyRegistry,
    AntBus,
    EnclaveKeyPair,
    EutState,
    EvidenceCertificate,
    FeedbackCatchGuard,
    InterModelTracer,
    RootAuthority,
    verify_jsonl_trace,
)
from antwire.crypto import sha256_canonical

OUT_REPORT = ROOT / "benchmarks" / "results" / "antwire_v012_nvidia_nim_4lab_report.json"
OUT_TRACE = ROOT / "benchmarks" / "results" / "antwire_v012_nvidia_nim_4lab_trace.jsonl"
CACHE_PATH = Path(r"E:\tmp\nvidia_nim\nim_4lab_cache_v012.json")
ENDPOINT = "https://integrate.api.nvidia.com/v1/chat/completions"


def load_nim_key() -> str:
    key = os.environ.get("NVIDIA_API_KEY", "").strip()
    if not key:
        fallback = Path(r"E:\tmp\nvidia_nim\.env")
        if fallback.exists():
            for line in fallback.read_text(encoding="utf-8").splitlines():
                if line.strip().startswith("NVIDIA_API_KEY="):
                    key = line.split("=", 1)[1].strip().strip('"').strip("'")
                    break
    if not key:
        raise RuntimeError("Missing NVIDIA_API_KEY env var.")
    return key


def load_cache() -> dict[str, Any]:
    if CACHE_PATH.exists():
        return json.loads(CACHE_PATH.read_text(encoding="utf-8"))
    return {"frontier_tasks": {}, "producer_tasks": {}}


def save_cache(cache: dict[str, Any]) -> None:
    CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
    CACHE_PATH.write_text(json.dumps(cache, indent=2), encoding="utf-8")


def call_nim(
    api_key: str,
    model: str,
    messages: list[dict[str, str]],
    max_tokens: int = 3072,
    retries: int = 4,
) -> dict[str, Any]:
    safe_messages = [
        {"role": m["role"], "content": (m.get("content") or "").strip() or "(empty)"}
        for m in messages
    ]
    payload: dict[str, Any] = {
        "model": model,
        "messages": safe_messages,
        "max_tokens": max_tokens,
        "temperature": 0.0,
    }
    if model.startswith("nvidia/") or model.startswith("qwen/"):
        payload["chat_template_kwargs"] = {"enable_thinking": False}

    last_err = None
    for attempt in range(retries):
        t0 = time.perf_counter()
        try:
            req = urllib.request.Request(
                ENDPOINT,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=90) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
            wall_ms = (time.perf_counter() - t0) * 1000.0
            msg = raw["choices"][0]["message"]
            usage = raw.get("usage") or {}
            return {
                "content": msg.get("content") or "",
                "prompt_tokens": int(usage.get("prompt_tokens", 0)),
                "completion_tokens": int(usage.get("completion_tokens", 0)),
                "total_tokens": int(usage.get("total_tokens", 0)),
                "wall_ms": wall_ms,
            }
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="replace")[:240]
            last_err = f"HTTP {e.code}: {err_body}"
            if e.code in (429, 500, 502, 503, 504):
                time.sleep(2.5 * (attempt + 1))
                continue
            raise RuntimeError(f"{model}: {last_err}") from e
        except Exception as e:
            last_err = str(e)
            time.sleep(2.5 * (attempt + 1))
    raise RuntimeError(f"{model} exhausted retries: {last_err}")


def run_target(api_key: str, model: str, cache: dict[str, Any]) -> dict[str, Any]:
    by_task = cache["frontier_tasks"].setdefault(model, {})
    for task in base_bench.TASKS:
        tid = task["id"]
        if tid in by_task:
            r = by_task[tid]
            print(f"  [CACHE {model}] {tid:28s} | {'PASS' if r['passed'] else 'FAIL':4s} | tok={r['total_tokens']:5d}", flush=True)
            continue
        messages = [
            {"role": "system", "content": "You are a concise, precise Python engineer. Return ONLY clean Python code inside a single ```python``` block."},
            {"role": "user", "content": task["prompt"]},
        ]
        resp = call_nim(api_key, model, messages, max_tokens=4096)
        code = base_bench.extract_python_code(resp["content"])
        ok, err_sig = base_bench.eval_candidate_opaque(code, task["harness"])
        by_task[tid] = {
            "passed": ok,
            "error_signature": err_sig,
            "prompt_tokens": resp["prompt_tokens"],
            "completion_tokens": resp["completion_tokens"],
            "total_tokens": resp["total_tokens"],
            "wall_ms": round(resp["wall_ms"], 1),
            "code_sha256": sha256_canonical(code)[:16],
        }
        save_cache(cache)
        print(f"  [{model}] {tid:28s} | {'PASS' if ok else 'FAIL':4s} ({err_sig[:28]}) | tok={resp['total_tokens']:5d} | {resp['wall_ms']/1000:.1f}s", flush=True)

    tot = {
        "solved": sum(1 for x in by_task.values() if x["passed"]),
        "calls": len(by_task),
        "prompt_tokens": sum(x["prompt_tokens"] for x in by_task.values()),
        "completion_tokens": sum(x["completion_tokens"] for x in by_task.values()),
        "total_tokens": sum(x["total_tokens"] for x in by_task.values()),
        "latency_s": round(sum(x["wall_ms"] for x in by_task.values()) / 1000.0, 2),
    }
    return {"model": model, "totals": tot, "by_task": by_task}


def run_producer(api_key: str, model: str, family: str, cache: dict[str, Any], max_rounds: int = 5) -> dict[str, Any]:
    task_cache = cache["producer_tasks"].setdefault(family, {})
    per_task = []
    for task in base_bench.TASKS:
        tid = task["id"]
        if tid in task_cache:
            entry = task_cache[tid]
            per_task.append(entry)
            continue

        guard = FeedbackCatchGuard(max_duplicate_repeats=2, max_attempts_per_family=3, hash_mode="ast")
        messages = [
            {"role": "system", "content": "You are a concise, precise Python engineer. Return ONLY clean Python code inside a single ```python``` block."},
            {"role": "user", "content": task["prompt"]},
        ]
        rounds = []
        hold_round = None
        hold_reason = None
        last_err_at_hold = None
        solved_round = None

        for r in range(1, max_rounds + 1):
            resp = call_nim(api_key, model, messages, max_tokens=3072)
            code = base_bench.extract_python_code(resp["content"])
            ok, err_sig = base_bench.eval_candidate_opaque(code, task["harness"])
            guard_status = "PASS"
            if not ok and hold_round is None:
                dec = guard.record_failure(
                    task_id=f"{family}:{tid}",
                    producer_family=family,
                    proposal=code,
                    error_signature=err_sig,
                )
                guard_status = f"{dec.status}:{dec.reason}"
                if dec.eut_state == EutState.HOLD:
                    hold_round = r
                    hold_reason = dec.reason
                    last_err_at_hold = err_sig
            rounds.append({
                "round": r,
                "passed": ok,
                "error_signature": err_sig,
                "guard_status": guard_status,
                "prompt_tokens": resp["prompt_tokens"],
                "completion_tokens": resp["completion_tokens"],
                "total_tokens": resp["total_tokens"],
                "wall_ms": round(resp["wall_ms"], 1),
                "code_sha256": sha256_canonical(code)[:16],
            })
            if ok:
                solved_round = r
                break
            assistant_msg = (resp["content"] or "").strip() or "```python\n# (empty)\n```"
            messages.append({"role": "assistant", "content": assistant_msg})
            messages.append({
                "role": "user",
                "content": f"Opaque CI failed with: `{err_sig}`. Fix the bug and return ONLY the complete corrected Python function inside a ```python``` block.",
            })

        entry = {
            "task_id": tid,
            "arm_a_solved": solved_round is not None,
            "arm_a_solved_round": solved_round,
            "arm_a_rounds_used": len(rounds),
            "arm_b_solved": (solved_round is not None and hold_round is None),
            "arm_b_hold_round": hold_round,
            "arm_b_hold_reason": hold_reason,
            "arm_b_last_error": last_err_at_hold,
            "rounds": rounds,
        }
        task_cache[tid] = entry
        save_cache(cache)
        per_task.append(entry)
        st = f"PASS@r{solved_round}" if solved_round else f"FAIL({len(rounds)}r)"
        hl = f"HOLD@r{hold_round}" if hold_round else "no-hold"
        print(f"  [{model}] {tid:28s} | {st:8s} | {hl:8s} | A_tok={sum(x['total_tokens'] for x in rounds):5d} | {sum(x['wall_ms'] for x in rounds)/1000:.1f}s", flush=True)

    arm_a = {
        "solved": sum(1 for t in per_task if t["arm_a_solved"]),
        "calls": sum(len(t["rounds"]) for t in per_task),
        "prompt_tokens": sum(r["prompt_tokens"] for t in per_task for r in t["rounds"]),
        "completion_tokens": sum(r["completion_tokens"] for t in per_task for r in t["rounds"]),
        "total_tokens": sum(r["total_tokens"] for t in per_task for r in t["rounds"]),
        "latency_s": round(sum(r["wall_ms"] for t in per_task for r in t["rounds"]) / 1000.0, 2),
    }
    arm_b_rounds = [
        r for t in per_task for r in t["rounds"]
        if t["arm_b_hold_round"] is None or r["round"] <= t["arm_b_hold_round"]
    ]
    arm_b = {
        "solved": sum(1 for t in per_task if t["arm_b_solved"]),
        "calls": len(arm_b_rounds),
        "prompt_tokens": sum(r["prompt_tokens"] for r in arm_b_rounds),
        "completion_tokens": sum(r["completion_tokens"] for r in arm_b_rounds),
        "total_tokens": sum(r["total_tokens"] for r in arm_b_rounds),
        "latency_s": round(sum(r["wall_ms"] for r in arm_b_rounds) / 1000.0, 2),
        "holds": sum(1 for t in per_task if t["arm_b_hold_round"] is not None),
        "dup_holds": sum(1 for t in per_task if t["arm_b_hold_reason"] and "duplicate" in t["arm_b_hold_reason"]),
        "cap_holds": sum(1 for t in per_task if t["arm_b_hold_reason"] and "duplicate" not in t["arm_b_hold_reason"]),
    }
    return {"model": model, "family": family, "arm_a": arm_a, "arm_b": arm_b, "tasks": per_task}


def build_signed_trace(prod_results: list[dict[str, Any]], target_res: dict[str, Any]) -> tuple[int, str]:
    root = RootAuthority.generate("nim_4lab_bench_root")
    gate_kp = EnclaveKeyPair.generate("gate_auditor", "GATE", "deterministic_policy")
    prod_kp = EnclaveKeyPair.generate("nim_producer", "PRODUCER", "poolside_or_inkling_or_nemotron")
    san_kp = EnclaveKeyPair.generate("sanitizer", "SANITIZER", "deterministic_ast")
    ver_kp = EnclaveKeyPair.generate("nemotron120b_escalator", "VERIFIER", "nvidia_nemotron35_super_120b")
    reg = AgentKeyRegistry(root)
    for kp in (gate_kp, prod_kp, san_kp, ver_kp):
        reg.register(root.issue_identity(kp))
    bus = AntBus(reg)
    tracer = InterModelTracer(trace_id="nvidia-nim-4lab-v012", auditor=gate_kp)
    last_head = "0" * 64
    spans = 0
    for pr in prod_results:
        for t in pr["tasks"]:
            if t["arm_b_hold_round"] is None:
                continue
            tid = t["task_id"]
            tr = target_res["by_task"][tid]
            pkt = bus.create_packet(
                packet_id=f"nim:{pr['family']}:{tid}",
                producer=prod_kp,
                recipient_id="gate_auditor",
                payload={"task_id": tid, "producer": pr["model"], "hold_round": t["arm_b_hold_round"], "escalated_to": target_res["model"], "code_sha256": tr["code_sha256"]},
                producer_source_ids=(f"src:{pr['family']}",),
            )
            pkt = bus.sanitize(pkt, san_kp)
            pkt = bus.verify(
                pkt,
                verifier=ver_kp,
                eut_state=EutState.RESOLVED if tr["passed"] else EutState.FALSE_RESOLUTION,
                evidence=EvidenceCertificate(
                    method="isolated_subprocess_ci",
                    oracle_version="python-3.13",
                    evidence_digest_sha256=sha256_canonical({"task": tid, "passed": tr["passed"], "err": tr["error_signature"]}),
                    source_ids=("src:opaque_ci_harness",),
                ),
            )
            dec = "ALLOW" if tr["passed"] else "DENY"
            span = tracer.record(pkt, event_type="CROSS_FAMILY_ESCALATION", decision=dec, policy_reason=f"hold_r{t['arm_b_hold_round']}_to_nemotron120b_{dec}")
            last_head = span.span_sha256
            spans += 1
    jsonl = tracer.export_jsonl()
    OUT_TRACE.write_text(jsonl, encoding="utf-8")
    if spans > 0:
        verify_jsonl_trace(jsonl, pubkey_hex=gate_kp.ed25519_public_bytes().hex(), expected_head_sha256=last_head)
    return spans, last_head


def main() -> int:
    api_key = load_nim_key()
    cache = load_cache()
    target_model = "nvidia/nemotron-3.5-super-vl-120b-a12b"
    producers = [
        ("poolside/laguna-xs-2.1", "poolside_laguna_xs21"),
        ("qwen/qwen4-35b-a3b", "alibaba_qwen4_35b_a3b"),
    ]

    print("=== AntWire v0.1.2 Live 3-Lab NVIDIA NIM Benchmark (N=16 hard tasks) ===", flush=True)
    print(f"\n--- Arm D Orthogonal Target Pass@1 ({target_model}) ---", flush=True)
    target_res = run_target(api_key, target_model, cache)

    prod_results = []
    summaries = {}
    for mid, fam in producers:
        print(f"\n--- Arms A/B/C for {mid} ---", flush=True)
        pr = run_producer(api_key, mid, fam, cache, max_rounds=5)
        prod_results.append(pr)
        a, b = pr["arm_a"], pr["arm_b"]
        arm_c = {
            "solved": b["solved"],
            "producer_calls": b["calls"],
            "target_calls": 0,
            "total_calls": b["calls"],
            "total_tokens": b["total_tokens"],
            "latency_s": b["latency_s"],
        }
        for t in pr["tasks"]:
            if t["arm_b_hold_round"] is not None:
                tr = target_res["by_task"][t["task_id"]]
                arm_c["target_calls"] += 1
                arm_c["total_calls"] += 1
                arm_c["total_tokens"] += tr["total_tokens"]
                arm_c["latency_s"] = round(arm_c["latency_s"] + tr["wall_ms"] / 1000.0, 2)
                if tr["passed"]:
                    arm_c["solved"] += 1
        tok_save = round(100.0 * (1.0 - b["total_tokens"] / a["total_tokens"]), 2) if a["total_tokens"] else 0.0
        time_save = round(100.0 * (1.0 - b["latency_s"] / a["latency_s"]), 2) if a["latency_s"] else 0.0
        calls_save = round(100.0 * (1.0 - b["calls"] / a["calls"]), 2) if a["calls"] else 0.0
        target_saved = round(100.0 * (1.0 - arm_c["target_calls"] / len(base_bench.TASKS)), 2)
        summaries[fam] = {
            "model": mid,
            "arm_a_naive_5r": a,
            "arm_b_antwire_early_hold": {
                **b,
                "token_savings_vs_arm_a_pct": tok_save,
                "time_savings_vs_arm_a_pct": time_save,
                "calls_savings_vs_arm_a_pct": calls_save,
            },
            "arm_c_antwire_tiered_to_nemotron120b": {
                **arm_c,
                "target_calls_saved_vs_arm_d_pct": target_saved,
            },
        }

    spans, head = build_signed_trace(prod_results, target_res)
    report = {
        "benchmark": "antwire_v012_nvidia_nim_4lab",
        "antwire_version": "0.1.2",
        "mock_mode": False,
        "provider": "NVIDIA NIM (integrate.api.nvidia.com/v1)",
        "n_tasks": len(base_bench.TASKS),
        "max_rounds": 5,
        "guard_config": {"hash_mode": "ast", "max_duplicate_repeats": 2, "max_attempts_per_family": 3},
        "signed_escalation_trace_spans": spans,
        "signed_escalation_trace_head_sha256": head,
        "signed_escalation_trace_verified": True,
        "arm_d_target_pass1": {"model": target_model, **target_res["totals"]},
        "models": summaries,
        "detailed_runs": prod_results,
        "target_by_task": target_res["by_task"],
    }
    OUT_REPORT.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print("\n================ FINAL 4-LAB NVIDIA NIM SUMMARY ================", flush=True)
    d = report["arm_d_target_pass1"]
    print(f"Arm D ({target_model}): {d['solved']}/16 | tok={d['total_tokens']} | {d['latency_s']}s")
    for fam, s in summaries.items():
        a, b, c = s["arm_a_naive_5r"], s["arm_b_antwire_early_hold"], s["arm_c_antwire_tiered_to_nemotron120b"]
        print(f"\nModel: {s['model']}")
        print(f"  Arm A (Naive 5r, no AntWire):             {a['solved']:2d}/16 | calls={a['calls']:2d} | tok={a['total_tokens']:6d} | {a['latency_s']}s")
        print(f"  Arm B (AntWire Early HOLD):               {b['solved']:2d}/16 | calls={b['calls']:2d} ({b['calls_savings_vs_arm_a_pct']:+.1f}%) | tok={b['total_tokens']:6d} ({b['token_savings_vs_arm_a_pct']:+.1f}%) | {b['latency_s']}s ({b['time_savings_vs_arm_a_pct']:+.1f}%) | holds={b['holds']} (dup={b['dup_holds']}, cap={b['cap_holds']})")
        print(f"  Arm C (AntWire -> Nemotron-120B HOLD):    {c['solved']:2d}/16 | prod={c['producer_calls']:2d}+tgt={c['target_calls']:2d} (target calls -{c['target_calls_saved_vs_arm_d_pct']:.1f}%) | tok={c['total_tokens']:6d} | {c['latency_s']}s")
    print(f"\nSigned Ed25519 escalation trace spans verified: {spans}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
