"""Live N = 100 Large-Scale 3-Lab Cloud Bug-Verification Quorum Benchmark (Kaggle Model Proxy).

Scales AntWire's live 3-Lab Cloud Quorum (`Google + OpenAI + Anthropic`) from N = 40 to N = 100
real Python tasks (reusing the 40 cached hard tasks + 60 fresh real MBPP tasks where `gpt-5.4-nano`
produces a natural mix of truly clean and truly buggy implementations verified against hidden tests):
  - Same-Family 2-of-2: `openai/gpt-5.4-nano` (R1 AND R2, equal compute)
  - Lab 1 (Google):     `google/gemini-3.5-flash-lite`
  - Lab 2 (OpenAI):     `openai/gpt-oss-120b`
  - Lab 3 (Anthropic):  `anthropic/claude-sonnet-5@default` (`reasoning_effort="low"`)
  - Quorums:            `2-of-2 Cross-Lab AND`, `3-of-3 AND`, and **`2-of-3 Cross-Lab Majority`**
                        (lazy tie-breaker) + live `AntBus.production` `100/100` signed Ed25519 trace!
"""
from __future__ import annotations

import json
import os
import tempfile
import re
import sys
import time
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
    InterModelTracer,
    RootAuthority,
    verify_jsonl_trace,
)
from antwire.crypto import sha256_canonical

CACHE_DIR = Path(os.environ.get("ANTWIRE_BENCH_CACHE_DIR", str(Path(tempfile.gettempdir()) / "antwire_kaggle_proxy")))
OLD_40_CACHE = CACHE_DIR / "cloud_3lab_quorum_cache_v012.json"
N100_CACHE = CACHE_DIR / "cloud_3lab_quorum_n100_cache_v012.json"
DATASETS_CACHE = Path(os.environ.get("ANTWIRE_DATASETS_CACHE", str(CACHE_DIR / "mbpp_datasets_cache.json")))
OUT_REPORT = ROOT / "benchmarks" / "results" / "antwire_v012_cloud_3lab_quorum_n100_report.json"
OUT_TRACE = ROOT / "benchmarks" / "results" / "antwire_v012_cloud_3lab_quorum_n100_trace.jsonl"


def build_n100_tasks() -> list[dict[str, Any]]:
    tasks = list(q_bench.ALL_TASKS)  # First 40 hard spec tasks
    raw = json.loads(DATASETS_CACHE.read_text(encoding="utf-8"))
    # Select 60 diverse MBPP test tasks (deterministic slice [100:160], disjoint from any earlier small tests)
    for row in raw["mbpp_test"][100:160]:
        code = row["code"].replace("\r\n", "\n").replace("\r", "\n")
        tests = [t.strip() for t in list(row["test_list"]) if t.strip()]
        chal = [t.strip() for t in list(row.get("challenge_test_list") or []) if t.strip()]
        all_t = tests + chal
        m = re.findall(r"(?m)^def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", code)
        fn = m[-1] if m else "solution"
        setup = (row.get("test_setup_code") or "").strip()
        vis = tests[0] if tests else ""
        prompt = (
            f"Write a Python function `{fn}` to solve:\n{row['text'].strip()}\n"
            f"Example assertion: {vis}\n"
            "Return ONLY valid Python code inside a single ```python``` block."
        )
        full_tests = ((setup + "\n") if setup else "") + "\n".join(all_t) + "\n"
        tasks.append({"id": f"mbpp_{row['task_id']}", "prompt": prompt, "harness": full_tests})
    assert len(tasks) == 100
    return tasks


def main() -> int:
    endpoint, api_key = base_bench.load_proxy_config()
    tasks = build_n100_tasks()

    # Seed N=100 cache with existing 40-task cache so we pay $0.00 for the first 40!
    if N100_CACHE.exists():
        cache = json.loads(N100_CACHE.read_text(encoding="utf-8"))
    else:
        old = json.loads(OLD_40_CACHE.read_text(encoding="utf-8"))
        cache = {"corpus": dict(old["corpus"]), "verifiers": {k: dict(v) for k, v in old["verifiers"].items()}}

    corpus = cache["corpus"]
    verifiers = cache["verifiers"]
    print(f"=== Live N=100 3-Lab Cloud Bug-Verification Quorum (Kaggle Proxy) ===", flush=True)

    # Step 1: Produce candidate solutions for missing 60 tasks via `openai/gpt-5.4-nano`
    prod_model = "openai/gpt-5.4-nano-2026-03-17"
    missing_prod = [t for t in tasks if t["id"] not in corpus]
    if missing_prod:
        print(f"--- Generating {len(missing_prod)} new natural solutions via {prod_model} ---", flush=True)
        for idx, t in enumerate(missing_prod, 1):
            resp = q_bench.call_model_custom(endpoint, api_key, prod_model, [{"role": "user", "content": t["prompt"]}], max_tokens=900, temperature=0.2)
            code = base_bench.extract_python_code(resp["content"])
            ok, fb = base_bench.eval_candidate_opaque(code, t["harness"])
            corpus[t["id"]] = {
                "code": code, "truly_clean": ok, "hidden_fb": fb[:200],
                "cost_usd": resp["cost_usd"], "tokens": resp["total_tokens"],
            }
            N100_CACHE.write_text(json.dumps(cache, indent=2), encoding="utf-8")
            if idx % 15 == 0 or idx == len(missing_prod):
                print(f"  [Producer] {idx}/{len(missing_prod)} done (last clean={ok})", flush=True)

    truth = [corpus[t["id"]]["truly_clean"] for t in tasks]
    n_clean = sum(truth)
    n_buggy = len(truth) - n_clean
    print(f"Corpus N=100 ready: {n_clean} Truly Clean / {n_buggy} Truly Buggy!", flush=True)

    # Step 2: Run 5 executable verifiers across all missing tasks (40 already cached!)
    v_specs = [
        ("exec_same_nano_r1", "openai/gpt-5.4-nano-2026-03-17", 0.3),
        ("exec_same_nano_r2", "openai/gpt-5.4-nano-2026-03-17", 0.5),
        ("exec_google_flash_lite", "google/gemini-3.5-flash-lite", 0.0),
        ("exec_openai_oss120b", "openai/gpt-oss-120b", 0.0),
        ("exec_anthropic_sonnet5", "anthropic/claude-sonnet-5@default", None),
    ]

    for vkey, vmodel, vtemp in v_specs:
        vmap = verifiers.setdefault(vkey, {})
        missing_v = [t for t in tasks if t["id"] not in vmap]
        if missing_v:
            print(f"\n--- Running Verifier {vkey} ({vmodel}) on {len(missing_v)} new tasks ---", flush=True)
            for idx, t in enumerate(missing_v, 1):
                tid = t["id"]
                cand_code = corpus[tid]["code"]
                prompt = (
                    "You are an independent adversarial Python test engineer. Write a thorough self-contained assertion test script "
                    "(using ONLY Python stdlib `assert` statements and `try/except`) to test whether the candidate function strictly satisfies EVERY requirement and edge case in the specification.\n"
                    "Assume the candidate function/class is ALREADY defined in global scope вЂ” do NOT redefine it and do NOT import it. "
                    "Be 100% faithful to the specification (do NOT invent unrequested constraints or reject valid implementations).\n\n"
                    f"SPEC:\n{t['prompt']}\n\nCANDIDATE TO AUDIT:\n```python\n{cand_code}\n```\n\n"
                    "Return ONLY the executable Python test script inside a single ```python``` block."
                )
                resp = q_bench.call_model_custom(
                    endpoint, api_key, vmodel, [{"role": "user", "content": prompt}],
                    max_tokens=1800, temperature=(0.0 if vtemp is None else vtemp),
                )
                test_code = base_bench.extract_python_code(resp["content"])
                verdict, detail = q_bench.run_verifier_test_suite(cand_code, test_code)
                vmap[tid] = {
                    "verdict": verdict, "approved": (verdict == "RESOLVED"),
                    "detail": detail, "cost_usd": resp["cost_usd"], "tokens": resp["total_tokens"],
                }
                N100_CACHE.write_text(json.dumps(cache, indent=2), encoding="utf-8")
                if idx % 15 == 0 or idx == len(missing_v):
                    print(f"  [{vkey}] {idx}/{len(missing_v)} done (last={verdict})", flush=True)

    # Step 3: Compute all policies, lazy 2-of-3 USD, and exact McNemar p-values!
    v_n1 = [verifiers["exec_same_nano_r1"][t["id"]]["approved"] for t in tasks]
    v_n2 = [verifiers["exec_same_nano_r2"][t["id"]]["approved"] for t in tasks]
    v_same2 = [a and b for a, b in zip(v_n1, v_n2)]
    v_g = [verifiers["exec_google_flash_lite"][t["id"]]["approved"] for t in tasks]
    v_o = [verifiers["exec_openai_oss120b"][t["id"]]["approved"] for t in tasks]
    v_a = [verifiers["exec_anthropic_sonnet5"][t["id"]]["approved"] for t in tasks]

    policies = {
        "Same_Family_2of2_OpenAI_Nano": v_same2,
        "Single_Google_FlashLite": v_g,
        "Single_OpenAI_OSS120B": v_o,
        "Single_Anthropic_Sonnet5": v_a,
        "Quorum_2of2_Google_AND_OSS120B": [a and b for a, b in zip(v_g, v_o)],
        "Quorum_2of2_Google_AND_Sonnet5": [a and b for a, b in zip(v_g, v_a)],
        "Quorum_3of3_All3Labs_AND": [a and b and c for a, b, c in zip(v_g, v_o, v_a)],
        "Quorum_2of3_CrossLab_Majority": [(int(a) + int(b) + int(c)) >= 2 for a, b, c in zip(v_g, v_o, v_a)],
    }
    summary = {k: q_bench.compute_metrics(truth, v) for k, v in policies.items()}

    # Exact billed USD (including lazy tie-breaker 2-of-3: Google + OSS120B first, Sonnet-5 ONLY on disagreement!)
    def _u(rec: dict[str, Any]) -> float:
        return float(rec.get("cost_usd", rec.get("usd", 0.0)))

    usd_g = sum(_u(verifiers["exec_google_flash_lite"][t["id"]]) for t in tasks)
    usd_o = sum(_u(verifiers["exec_openai_oss120b"][t["id"]]) for t in tasks)
    usd_a = sum(_u(verifiers["exec_anthropic_sonnet5"][t["id"]]) for t in tasks)
    usd_same2 = sum(_u(verifiers["exec_same_nano_r1"][t["id"]]) + _u(verifiers["exec_same_nano_r2"][t["id"]]) for t in tasks)
    tie_indices = [i for i in range(len(tasks)) if v_g[i] != v_o[i]]
    usd_2of3_lazy = usd_g + usd_o + sum(_u(verifiers["exec_anthropic_sonnet5"][tasks[i]["id"]]) for i in tie_indices)

    def acc_mcnemar(a: list[bool], b: list[bool]) -> dict[str, Any]:
        ab = sum(1 for t, x, y in zip(truth, a, b) if (x == t) and (y != t))
        ba = sum(1 for t, x, y in zip(truth, a, b) if (x != t) and (y == t))
        return {"a_better": ab, "b_better": ba, "p_exact": q_bench.exact_mcnemar_p(ab, ba)}

    def far_mcnemar(a: list[bool], b: list[bool]) -> dict[str, Any]:
        # On buggy items only (truth == False): better means catching bug (False)
        ab = sum(1 for t, x, y in zip(truth, a, b) if (not t) and (not x) and y)
        ba = sum(1 for t, x, y in zip(truth, a, b) if (not t) and x and (not y))
        return {"a_catches_more": ab, "b_catches_more": ba, "p_exact": q_bench.exact_mcnemar_p(ab, ba)}

    mcnemar = {
        "Quorum_2of3_vs_Same2of2_Acc": acc_mcnemar(policies["Quorum_2of3_CrossLab_Majority"], v_same2),
        "Quorum_2of3_vs_3of3_AND_Acc": acc_mcnemar(policies["Quorum_2of3_CrossLab_Majority"], policies["Quorum_3of3_All3Labs_AND"]),
        "Quorum_2of3_vs_GoogleSingle_BugFAR": far_mcnemar(policies["Quorum_2of3_CrossLab_Majority"], v_g),
        "Quorum_2of2_GS_vs_Same2of2_Acc": acc_mcnemar(policies["Quorum_2of2_Google_AND_Sonnet5"], v_same2),
    }

    # Verify all 100/100 decisions through live AntBus.production + SqliteReplayStore + Ed25519 Trace
    root = RootAuthority.generate("cloud_n100_root")
    gate_kp = EnclaveKeyPair.generate("gate_n100", "GATE", "deterministic_policy")
    prod_kp = EnclaveKeyPair.generate("prod_nano", "PRODUCER", "openai_nano")
    san_kp = EnclaveKeyPair.generate("san_det", "SANITIZER", "deterministic_ast")
    vg_kp = EnclaveKeyPair.generate("v_google", "VERIFIER", "google")
    vo_kp = EnclaveKeyPair.generate("v_openai", "VERIFIER", "openai_oss")
    va_kp = EnclaveKeyPair.generate("v_anthropic", "VERIFIER", "anthropic")
    reg = AgentKeyRegistry(root)
    for kp in (gate_kp, prod_kp, san_kp, vg_kp, vo_kp, va_kp):
        reg.register(root.issue_identity(kp))
    db_p = CACHE_DIR / "quorum_n100_replay.db"
    if db_p.exists():
        db_p.unlink()
    bus = AntBus.production(reg, db_path=str(db_p), ledger_signer=gate_kp)
    tracer = InterModelTracer(trace_id="cloud-3lab-quorum-n100-v012", auditor=gate_kp)
    last_head = "0" * 64
    for idx, t in enumerate(tasks):
        tid = t["id"]
        pkt = bus.create_packet(f"n100:{tid}", prod_kp, "gate_n100", {"task_id": tid}, producer_source_ids=("src:prod",))
        pkt = bus.sanitize(pkt, san_kp)
        for vkp, ok, src in ((vg_kp, v_g[idx], "src:g"), (vo_kp, v_o[idx], "src:o"), (va_kp, v_a[idx], "src:a")):
            pkt = bus.verify(pkt, vkp, EutState.RESOLVED if ok else EutState.FALSE_RESOLUTION, EvidenceCertificate("exec_probe", vkp.agent_id, sha256_canonical({"t": tid, "ok": ok}), (src,)))
        votes = int(v_g[idx]) + int(v_o[idx]) + int(v_a[idx])
        dec = "ALLOW" if votes >= 2 else "DENY"
        span = tracer.record(pkt, event_type="QUORUM_2OF3_N100", decision=dec, policy_reason=f"votes={votes}/3")
        last_head = span.span_sha256
    jsonl = tracer.export_jsonl()
    OUT_TRACE.write_text(jsonl, encoding="utf-8")
    ok, msg, cnt = verify_jsonl_trace(jsonl, pubkey_hex=gate_kp.ed25519_public_bytes().hex(), expected_head_sha256=last_head)
    assert ok and cnt == 100, f"Trace verify failed: {msg}"

    report = {
        "benchmark": "antwire_v012_cloud_3lab_quorum_n100",
        "antwire_version": "0.1.2",
        "mock_mode": False,
        "n_tasks": 100,
        "n_truly_clean": n_clean,
        "n_truly_buggy": n_buggy,
        "lazy_tiebreaker_sonnet5_calls": len(tie_indices),
        "costs_usd": {
            "same_family_2of2_nano": round(usd_same2, 6),
            "single_google_flash_lite": round(usd_g, 6),
            "single_openai_oss120b": round(usd_o, 6),
            "single_anthropic_sonnet5": round(usd_a, 6),
            "quorum_2of3_lazy_tiebreaker": round(usd_2of3_lazy, 6),
            "lazy_2of3_savings_vs_sonnet5_pct": round(100.0 * (usd_a - usd_2of3_lazy) / max(1e-9, usd_a), 2),
        },
        "policies": summary,
        "paired_mcnemar": mcnemar,
        "trace_spans": 100,
        "trace_head_sha256": last_head,
        "trace_verified": True,
    }
    OUT_REPORT.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("\n================ FINAL N=100 3-LAB CLOUD QUORUM SUMMARY ================", flush=True)
    for k, m in summary.items():
        print(f"  {k:34s} | Acc={m['overall_acc']*100:5.1f}% | BugFAR={m['bug_far']*100:5.1f}% ({m['fp_bug_admitted']:2d}/{n_buggy}) | CleanFRR={m['clean_frr']*100:5.1f}% | BalAcc={m['balanced_acc']*100:5.1f}% | MCC={m['mcc']:+.4f}")
    print("Costs USD:", json.dumps(report["costs_usd"], indent=2))
    print("Paired McNemar:", json.dumps(mcnemar, indent=2))
    print("100/100 Signed Ed25519 Trace VERIFIED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
