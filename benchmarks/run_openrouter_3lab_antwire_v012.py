"""Live OpenRouter Free-Tier 3-Lab Benchmark (Liquid LFM-3 + Google Gemma-4-31B + Zhipu GLM-5.3).

Strictly budgets <= 44 API calls (inside OpenRouter's 50 req/day free tier, $0.00 spend!):
  - Part A (<= 24 calls): Live `liquid/lfm-3-1.7b:free` (non-Transformer Liquid architecture)
    retry-loop stagnation counterfactual (Naive 4-round retry vs AntWire FeedbackCatchGuard Early HOLD)
    on 6 hard opaque-CI tasks.
  - Part B (20 calls): Live 2-Lab Executable Bug-Verification Quorum (`google/gemma-4-31b-it:free`
    vs `z-ai/glm-5.3:free`) on 10 balanced real corpus tasks (5 Clean / 5 Truly Buggy) +
    live `AntBus.production` signed Ed25519 trace verification.
"""
from __future__ import annotations

import json
import os
import tempfile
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
import run_cloud_3lab_verification_quorum as q_bench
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

ENDPOINT = "https://openrouter.ai/api/v1/chat/completions"
CACHE_DIR = Path(os.environ.get("ANTWIRE_BENCH_CACHE_DIR", str(Path(tempfile.gettempdir()) / "antwire_openrouter")))
OR_CACHE = CACHE_DIR / "or_3lab_v012_cache.json"
KAGGLE_QUORUM_CACHE = Path(os.environ.get("ANTWIRE_KAGGLE_QUORUM_CACHE", str(CACHE_DIR / "cloud_3lab_quorum_cache_v012.json")))
OUT_REPORT = ROOT / "benchmarks" / "results" / "antwire_v012_openrouter_3lab_free_report.json"
OUT_TRACE = ROOT / "benchmarks" / "results" / "antwire_v012_openrouter_3lab_free_trace.jsonl"


def load_or_key() -> str:
    key = os.environ.get("OPENROUTER_API_KEY", "").strip()
    if not key:
        raise RuntimeError("Missing OPENROUTER_API_KEY environment variable")
    return key


def call_openrouter(api_key: str, model: str, messages: list[dict[str, str]], max_tokens: int = 1400, retries: int = 5) -> dict[str, Any]:
    payload = {
        "model": model,
        "messages": [{"role": m["role"], "content": m["content"] or "(empty)"} for m in messages],
        "max_tokens": max_tokens,
        "temperature": 0.0,
    }
    last_err = None
    for attempt in range(retries):
        t0 = time.perf_counter()
        try:
            req = urllib.request.Request(
                ENDPOINT,
                data=json.dumps(payload).encode("utf-8"),
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "Content-Type": "application/json",
                    "HTTP-Referer": "https://github.com/Zergus2024/antwire",
                    "X-Title": "AntWire-Benchmark-v0.1.2",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=90) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
            wall_ms = (time.perf_counter() - t0) * 1000.0
            msg = raw["choices"][0]["message"]
            usage = raw.get("usage") or {}
            return {
                "content": (msg.get("content") or ""),
                "prompt_tokens": int(usage.get("prompt_tokens", 0)),
                "completion_tokens": int(usage.get("completion_tokens", 0)),
                "total_tokens": int(usage.get("total_tokens", 0)),
                "latency_ms": round(wall_ms, 1),
            }
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", errors="replace")[:240]
            last_err = f"HTTP {e.code}: {body}"
            if e.code in (429, 500, 502, 503, 504, 529):
                time.sleep(min(25.0, 3.5 * (attempt + 1)))
                continue
            return {"content": "", "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0, "latency_ms": 0.0, "error": last_err}
        except Exception as e:
            last_err = str(e)
            time.sleep(3.0 * (attempt + 1))
    return {"content": "", "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0, "latency_ms": 0.0, "error": str(last_err)}


def main() -> int:
    api_key = load_or_key()
    cache = json.loads(OR_CACHE.read_text(encoding="utf-8")) if OR_CACHE.exists() else {"part_a_liquid": {}, "part_b_quorum": {}}
    api_calls_made = 0

    print("=== OpenRouter 3-Lab Free Benchmark (Liquid LFM-3 + Gemma-4-31B + GLM-5.3, <=44 calls) ===", flush=True)

    # ---------------- PART A: Liquid LFM-3-1.7B Retry-Loop Stagnation (6 tasks x max 4 rounds <= 24 calls) ----------------
    liquid_model = "liquid/lfm-3-1.7b:free"
    part_a_tasks = base_bench.TASKS[:6]
    la_map = cache.setdefault("part_a_liquid", {})
    print(f"\n--- Part A: {liquid_model} on {len(part_a_tasks)} Hard Opaque-CI Tasks (4 rounds) ---", flush=True)

    arm_a_solved = arm_b_solved = 0
    arm_a_tok = arm_b_tok = 0
    arm_a_ms = arm_b_ms = 0.0
    dup_holds = cap_holds = 0

    for task in part_a_tasks:
        tid = task["id"]
        if tid not in la_map:
            msgs = [{"role": "user", "content": task["prompt"]}]
            rounds = []
            for r_idx in range(1, 5):
                resp = call_openrouter(api_key, liquid_model, msgs, max_tokens=1100)
                api_calls_made += 1
                code = base_bench.extract_python_code(resp["content"])
                passed, fb = base_bench.eval_candidate_opaque(code, task["harness"])
                rounds.append({
                    "round": r_idx, "passed": passed, "code": code,
                    "tokens": resp["total_tokens"], "latency_ms": resp["latency_ms"],
                    "feedback": fb[:200], "error": resp.get("error"),
                })
                if passed:
                    break
                msgs.append({"role": "assistant", "content": resp["content"] or "(empty)"})
                msgs.append({"role": "user", "content": f"CI failed: {fb[:240]}\nFix the bug and return ONLY corrected Python inside ```python```."})
            la_map[tid] = rounds
            OR_CACHE.parent.mkdir(parents=True, exist_ok=True)
            OR_CACHE.write_text(json.dumps(cache, indent=2), encoding="utf-8")

        rounds = la_map[tid]
        # Arm A (Naive 4-round retry)
        a_sol = any(r["passed"] for r in rounds)
        arm_a_solved += int(a_sol)
        arm_a_tok += sum(r["tokens"] for r in rounds)
        arm_a_ms += sum(r["latency_ms"] for r in rounds)

        # Arm B (Paired counterfactual AntWire FeedbackCatchGuard, AST mode, max_attempts_per_family=3)
        guard = FeedbackCatchGuard(max_duplicate_repeats=2, max_attempts_per_family=3, hash_mode="ast")
        b_sol = False
        for r in rounds:
            arm_b_tok += r["tokens"]
            arm_b_ms += r["latency_ms"]
            if r["passed"]:
                b_sol = True
                break
            dec = guard.record_failure(task_id=tid, producer_family="liquid_lfm3", proposal=r["code"], error_signature=r["feedback"])
            if dec.eut_state == EutState.HOLD:
                if "duplicate" in dec.reason.lower() or "oscillat" in dec.reason.lower():
                    dup_holds += 1
                else:
                    cap_holds += 1
                break
        arm_b_solved += int(b_sol)
        print(f"  [Liquid {tid}] rounds={len(rounds)} | ArmA={a_sol} ({sum(r['tokens'] for r in rounds)} tok) | ArmB={b_sol}", flush=True)

    tok_save_pct = round(100.0 * (arm_a_tok - arm_b_tok) / max(1, arm_a_tok), 2)
    ms_save_pct = round(100.0 * (arm_a_ms - arm_b_ms) / max(1.0, arm_a_ms), 2)
    print(f"  -> Liquid LFM-3: ArmA={arm_a_solved}/6 ({arm_a_tok} tok) vs ArmB={arm_b_solved}/6 ({arm_b_tok} tok, -{tok_save_pct}% tok, -{ms_save_pct}% ms, dup_holds={dup_holds}, cap_holds={cap_holds})", flush=True)

    # ---------------- PART B: 2-Lab OpenRouter Free Quorum (Gemma-4-31B + GLM-5.3 on 10 balanced real tasks = 20 calls) ----------------
    k_cache = json.loads(KAGGLE_QUORUM_CACHE.read_text(encoding="utf-8"))
    corpus = k_cache["corpus"]
    clean_ids = [t["id"] for t in q_bench.ALL_TASKS if corpus[t["id"]]["truly_clean"]][:5]
    buggy_ids = [t["id"] for t in q_bench.ALL_TASKS if not corpus[t["id"]]["truly_clean"]][:5]
    sel_ids = clean_ids + buggy_ids
    sel_tasks = [t for t in q_bench.ALL_TASKS if t["id"] in set(sel_ids)]
    truth = [corpus[t["id"]]["truly_clean"] for t in sel_tasks]

    or_verifiers = [
        ("or_google_gemma4_31b", "google/gemma-4-31b-it:free"),
        ("or_zhipu_glm53", "z-ai/glm-5.3:free"),
    ]
    pb_map = cache.setdefault("part_b_quorum", {})
    for vkey, vmodel in or_verifiers:
        vmap = pb_map.setdefault(vkey, {})
        print(f"\n--- Part B Verifier: {vkey} ({vmodel}) on N={len(sel_tasks)} (5 Clean / 5 Buggy) ---", flush=True)
        for t in sel_tasks:
            tid = t["id"]
            if tid in vmap:
                continue
            cand_code = corpus[tid]["code"]
            prompt = (
                "You are an independent adversarial Python test engineer. Write a thorough self-contained assertion test script "
                "(using ONLY Python stdlib `assert` statements and `try/except`) to test whether the candidate function strictly satisfies EVERY requirement and edge case in the specification.\n"
                "Assume the candidate function/class is ALREADY defined in global scope вЂ” do NOT redefine it and do NOT import it. "
                "Be 100% faithful to the specification (do NOT invent unrequested constraints or reject valid implementations).\n\n"
                f"SPEC:\n{t['prompt']}\n\nCANDIDATE TO AUDIT:\n```python\n{cand_code}\n```\n\n"
                "Return ONLY the executable Python test script inside a single ```python``` block."
            )
            resp = call_openrouter(api_key, vmodel, [{"role": "user", "content": prompt}], max_tokens=1600)
            api_calls_made += 1
            test_code = base_bench.extract_python_code(resp["content"])
            verdict, detail = q_bench.run_verifier_test_suite(cand_code, test_code)
            vmap[tid] = {
                "verdict": verdict, "approved": (verdict == "RESOLVED"),
                "detail": detail, "tokens": resp["total_tokens"], "latency_ms": resp["latency_ms"],
                "error": resp.get("error"),
            }
            OR_CACHE.write_text(json.dumps(cache, indent=2), encoding="utf-8")
        appr = [vmap[t["id"]]["approved"] for t in sel_tasks]
        m = q_bench.compute_metrics(truth, appr)
        print(f"  -> [{vkey}] Acc={m['overall_acc']*100:.1f}% | BugFAR={m['bug_far']*100:.1f}% ({m['fp_bug_admitted']}/5) | CleanFRR={m['clean_frr']*100:.1f}% | MCC={m['mcc']:+.4f}", flush=True)

    v_g4 = [pb_map["or_google_gemma4_31b"][t["id"]]["approved"] for t in sel_tasks]
    v_glm = [pb_map["or_zhipu_glm53"][t["id"]]["approved"] for t in sel_tasks]
    v_q2 = [a and b for a, b in zip(v_g4, v_glm)]
    quorum_metrics = {
        "or_google_gemma4_31b": q_bench.compute_metrics(truth, v_g4),
        "or_zhipu_glm53": q_bench.compute_metrics(truth, v_glm),
        "or_2of2_Gemma4_AND_GLM53": q_bench.compute_metrics(truth, v_q2),
    }

    # Sign trace via AntBus + InterModelTracer
    root = RootAuthority.generate("or_3lab_root")
    gate_kp = EnclaveKeyPair.generate("gate_or", "GATE", "deterministic_policy")
    prod_kp = EnclaveKeyPair.generate("prod_nano", "PRODUCER", "openai_nano")
    san_kp = EnclaveKeyPair.generate("san_det", "SANITIZER", "deterministic_ast")
    vg_kp = EnclaveKeyPair.generate("v_gemma4", "VERIFIER", "google_gemma4")
    vz_kp = EnclaveKeyPair.generate("v_glm53", "VERIFIER", "zhipu_glm53")
    reg = AgentKeyRegistry(root)
    for kp in (gate_kp, prod_kp, san_kp, vg_kp, vz_kp):
        reg.register(root.issue_identity(kp))
    bus = AntBus(reg)
    tracer = InterModelTracer(trace_id="openrouter-3lab-free-v012", auditor=gate_kp)
    last_head = "0" * 64
    for idx, t in enumerate(sel_tasks):
        tid = t["id"]
        pkt = bus.create_packet(f"or:{tid}", prod_kp, "gate_or", {"task_id": tid}, producer_source_ids=("src:prod",))
        pkt = bus.sanitize(pkt, san_kp)
        pkt = bus.verify(pkt, vg_kp, EutState.RESOLVED if v_g4[idx] else EutState.FALSE_RESOLUTION, EvidenceCertificate("exec_probe", "gemma4", sha256_canonical({"t": tid, "ok": v_g4[idx]}), ("src:gemma4",)))
        pkt = bus.verify(pkt, vz_kp, EutState.RESOLVED if v_glm[idx] else EutState.FALSE_RESOLUTION, EvidenceCertificate("exec_probe", "glm53", sha256_canonical({"t": tid, "ok": v_glm[idx]}), ("src:glm53",)))
        dec = "ALLOW" if v_q2[idx] else "DENY"
        span = tracer.record(pkt, event_type="OR_QUORUM_2OF2", decision=dec, policy_reason=f"gemma4={v_g4[idx]},glm53={v_glm[idx]}")
        last_head = span.span_sha256
    jsonl = tracer.export_jsonl()
    OUT_TRACE.write_text(jsonl, encoding="utf-8")
    ok, msg, cnt = verify_jsonl_trace(jsonl, pubkey_hex=gate_kp.ed25519_public_bytes().hex(), expected_head_sha256=last_head)
    assert ok and cnt == len(sel_tasks), f"Trace verify failed: {msg}"

    report = {
        "benchmark": "antwire_v012_openrouter_3lab_free",
        "antwire_version": "0.1.2",
        "mock_mode": False,
        "spend_usd": 0.0,
        "api_calls_live_this_run": api_calls_made,
        "part_a_liquid_lfm3_stagnation": {
            "model": liquid_model,
            "n_tasks": len(part_a_tasks),
            "arm_a_naive_solved": arm_a_solved,
            "arm_a_tokens": arm_a_tok,
            "arm_a_wall_ms": round(arm_a_ms, 1),
            "arm_b_early_hold_solved": arm_b_solved,
            "arm_b_tokens": arm_b_tok,
            "arm_b_wall_ms": round(arm_b_ms, 1),
            "dup_holds": dup_holds,
            "cap_holds": cap_holds,
            "token_savings_pct": tok_save_pct,
            "time_savings_pct": ms_save_pct,
        },
        "part_b_2lab_quorum": {
            "n_tasks": len(sel_tasks),
            "n_clean": 5,
            "n_buggy": 5,
            "policies": quorum_metrics,
        },
        "trace_spans": len(sel_tasks),
        "trace_head_sha256": last_head,
        "trace_verified": True,
    }
    OUT_REPORT.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("\n================ OPENROUTER 3-LAB FREE SUMMARY ================", flush=True)
    print(json.dumps(report, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
