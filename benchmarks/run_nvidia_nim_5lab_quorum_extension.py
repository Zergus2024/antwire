"""Live 5-Lab Unified Cloud Verification Quorum Extension on NVIDIA NIM (N = 40).

Runs 3 additional open/frontier models on NVIDIA NIM (`integrate.api.nvidia.com/v1`)
against the EXACT SAME N=40 natural corpus (`24 Clean / 16 Truly Buggy`) produced in
`run_cloud_3lab_verification_quorum.py`, creating a unified 5-Lab verification study:
  - Google:    google/gemini-3.5-flash-lite        (cached from Kaggle Proxy)
  - OpenAI:    openai/gpt-oss-120b & gpt-5.4-nano  (cached from Kaggle Proxy)
  - Anthropic: anthropic/claude-sonnet-5@default   (cached from Kaggle Proxy)
  - Alibaba:   qwen/qwen4-35b-a3b                  (LIVE on NVIDIA NIM)
  - NVIDIA:    nvidia/nemotron-3.5-super-vl-120b-a12b & nvidia/nemotron-3-ultra-550b-a55b (LIVE on NVIDIA NIM)

Evaluates single verifiers, 2-of-2 AND, 2-of-3 Majority (including $0.00 NIM-only
quorums!), and 3-of-5 Cross-Lab Super-Quorum across 5 independent model labs.
"""
from __future__ import annotations

import json
import math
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

KAGGLE_CACHE = Path(r"E:\tmp\kaggle_proxy\cloud_3lab_quorum_cache_v012.json")
NIM_CACHE = Path(r"E:\tmp\nvidia_nim\nim_5lab_quorum_cache_v012.json")
OUT_REPORT = ROOT / "benchmarks" / "results" / "antwire_v012_5lab_unified_quorum_report.json"
OUT_TRACE = ROOT / "benchmarks" / "results" / "antwire_v012_5lab_unified_quorum_trace.jsonl"
ENDPOINT = "https://integrate.api.nvidia.com/v1/chat/completions"


def load_nim_key() -> str:
    key = os.environ.get("NVIDIA_API_KEY", "").strip()
    if not key:
        p = Path(r"E:\tmp\nvidia_nim\.env")
        if p.exists():
            for line in p.read_text(encoding="utf-8").splitlines():
                if line.strip().startswith("NVIDIA_API_KEY="):
                    key = line.split("=", 1)[1].strip().strip('"').strip("'")
                    break
    if not key:
        raise RuntimeError("Missing NVIDIA_API_KEY")
    return key


def call_nim(api_key: str, model: str, prompt: str, max_tokens: int = 2600, retries: int = 8) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": max_tokens,
        "temperature": 0.0,
        "chat_template_kwargs": {"enable_thinking": False},
    }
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
                "total_tokens": int(usage.get("total_tokens", 0)),
                "latency_ms": round(wall_ms, 1),
            }
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="replace")[:200]
            last_err = f"HTTP {e.code}: {err_body}"
            if e.code in (429, 500, 502, 503, 504, 529):
                time.sleep(min(30.0, 3.0 * (1.7 ** attempt)))
                continue
            raise RuntimeError(f"{model}: {last_err}") from e
        except Exception as e:
            last_err = str(e)
            time.sleep(min(30.0, 3.0 * (1.7 ** attempt)))
    raise RuntimeError(f"{model} exhausted: {last_err}")


def main() -> int:
    api_key = load_nim_key()
    k_cache = json.loads(KAGGLE_CACHE.read_text(encoding="utf-8"))
    corpus = k_cache["corpus"]
    k_vers = k_cache["verifiers"]

    nim_cache = json.loads(NIM_CACHE.read_text(encoding="utf-8")) if NIM_CACHE.exists() else {"verifiers": {}}
    nim_vers = nim_cache["verifiers"]

    nim_models = [
        ("nim_nvidia_nemotron120b", "nvidia/nemotron-3.5-super-vl-120b-a12b"),
        ("nim_nvidia_nemotron550b", "nvidia/nemotron-3-ultra-550b-a55b"),
        ("nim_alibaba_qwen4_35b", "qwen/qwen4-35b-a3b"),
    ]

    tasks = q_bench.ALL_TASKS
    truth = [corpus[t["id"]]["truly_clean"] for t in tasks]
    n_clean = sum(truth)
    n_buggy = len(truth) - n_clean

    print(f"=== 5-Lab Unified Cloud Quorum Extension on NVIDIA NIM (N={len(tasks)}: {n_clean} Clean / {n_buggy} Buggy) ===", flush=True)
    for vkey, vmodel in nim_models:
        vmap = nim_vers.setdefault(vkey, {})
        print(f"\n--- Running NIM Verifier: {vkey} ({vmodel}) ---", flush=True)
        for idx, task in enumerate(tasks, 1):
            tid = task["id"]
            if tid in vmap:
                continue
            cand_code = corpus[tid]["code"]
            prompt = (
                "You are an independent adversarial Python test engineer. Write a thorough self-contained assertion test script "
                "(using ONLY Python stdlib `assert` statements and `try/except`) to test whether the candidate function strictly satisfies EVERY requirement and edge case in the specification.\n"
                "Assume the candidate function/class is ALREADY defined in global scope — do NOT redefine it and do NOT import it. "
                "Be 100% faithful to the specification (do NOT invent unrequested constraints or reject valid implementations).\n\n"
                f"SPEC:\n{task['prompt']}\n\nCANDIDATE TO AUDIT:\n```python\n{cand_code}\n```\n\n"
                "Return ONLY the executable Python test script inside a single ```python``` block."
            )
            resp = call_nim(api_key, vmodel, prompt)
            test_code = base_bench.extract_python_code(resp["content"])
            verdict, detail = q_bench.run_verifier_test_suite(cand_code, test_code)
            vmap[tid] = {
                "verdict": verdict,
                "approved": (verdict == "RESOLVED"),
                "detail": detail,
                "tokens": resp["total_tokens"],
                "latency_ms": resp["latency_ms"],
            }
            NIM_CACHE.parent.mkdir(parents=True, exist_ok=True)
            NIM_CACHE.write_text(json.dumps(nim_cache, indent=2), encoding="utf-8")
            if idx % 10 == 0 or idx == len(tasks):
                print(f"  [{vkey}] {idx}/{len(tasks)} done (last={verdict})", flush=True)

        appr = [vmap[t["id"]]["approved"] for t in tasks]
        m = q_bench.compute_metrics(truth, appr)
        tot_tok = sum(vmap[t["id"]]["tokens"] for t in tasks)
        print(f"  -> Acc={m['overall_acc']*100:.1f}% | BugFAR={m['bug_far']*100:.1f}% ({m['fp_bug_admitted']}/{n_buggy}) | CleanFRR={m['clean_frr']*100:.1f}% | BalAcc={m['balanced_acc']*100:.1f}% | MCC={m['mcc']:+.4f} | tok={tot_tok}", flush=True)

    # Combine all 5 labs!
    v_google = [k_vers["exec_google_flash_lite"][t["id"]]["approved"] for t in tasks]
    v_openai = [k_vers["exec_openai_gpt_oss_120b"][t["id"]]["approved"] for t in tasks]
    v_anthr = [k_vers["exec_anthropic_sonnet5"][t["id"]]["approved"] for t in tasks]
    v_qwen4 = [nim_vers["nim_alibaba_qwen4_35b"][t["id"]]["approved"] for t in tasks]
    v_nem120 = [nim_vers["nim_nvidia_nemotron120b"][t["id"]]["approved"] for t in tasks]
    v_nem550 = [nim_vers["nim_nvidia_nemotron550b"][t["id"]]["approved"] for t in tasks]
    v_same2 = [a and b for a, b in zip(
        [k_vers["exec_same_nano_r1"][t["id"]]["approved"] for t in tasks],
        [k_vers["exec_same_nano_r2"][t["id"]]["approved"] for t in tasks],
    )]

    policies = {
        "Same_Family_2of2_OpenAI_Nano": v_same2,
        "Lab1_Google_FlashLite": v_google,
        "Lab2_OpenAI_OSS120B": v_openai,
        "Lab3_Anthropic_Sonnet5": v_anthr,
        "Lab4_Alibaba_Qwen4_35B_NIM": v_qwen4,
        "Lab5a_NVIDIA_Nemotron120B_NIM": v_nem120,
        "Lab5b_NVIDIA_Nemotron550B_NIM": v_nem550,
        "Quorum_2of2_NIM_Qwen4_AND_Nemotron550B": [a and b for a, b in zip(v_qwen4, v_nem550)],
        "Quorum_2of3_NIM_Free_Qwen4_Nem120_Nem550": [(int(a) + int(b) + int(c)) >= 2 for a, b, c in zip(v_qwen4, v_nem120, v_nem550)],
        "Quorum_2of3_Google_Alibaba_NVIDIA550B": [(int(a) + int(b) + int(c)) >= 2 for a, b, c in zip(v_google, v_qwen4, v_nem550)],
        "Quorum_3of5_5Lab_SuperQuorum_GOAAN": [
            (int(a) + int(b) + int(c) + int(d) + int(e)) >= 3
            for a, b, c, d, e in zip(v_google, v_openai, v_anthr, v_qwen4, v_nem550)
        ],
        "Quorum_4of5_5Lab_HighSafety_GOAAN": [
            (int(a) + int(b) + int(c) + int(d) + int(e)) >= 4
            for a, b, c, d, e in zip(v_google, v_openai, v_anthr, v_qwen4, v_nem550)
        ],
    }

    summary = {k: q_bench.compute_metrics(truth, v) for k, v in policies.items()}

    def acc_mcnemar(a: list[bool], b: list[bool]) -> dict[str, Any]:
        ab = sum(1 for t, x, y in zip(truth, a, b) if (x == t) and (y != t))
        ba = sum(1 for t, x, y in zip(truth, a, b) if (x != t) and (y == t))
        return {"a_better": ab, "b_better": ba, "p_exact": q_bench.exact_mcnemar_p(ab, ba)}

    mcnemar = {
        "SuperQuorum_3of5_vs_Same2of2_Acc": acc_mcnemar(policies["Quorum_3of5_5Lab_SuperQuorum_GOAAN"], v_same2),
        "Quorum_2of3_NIM_Free_vs_Same2of2_Acc": acc_mcnemar(policies["Quorum_2of3_NIM_Free_Qwen4_Nem120_Nem550"], v_same2),
        "Quorum_2of3_Google_Alibaba_NVIDIA_vs_Same2of2_Acc": acc_mcnemar(policies["Quorum_2of3_Google_Alibaba_NVIDIA550B"], v_same2),
    }

    # Verify 3-of-5 SuperQuorum decisions through signed InterModelTracer
    root = RootAuthority.generate("five_lab_quorum_root")
    gate_kp = EnclaveKeyPair.generate("gate_5lab", "GATE", "deterministic_policy")
    prod_kp = EnclaveKeyPair.generate("prod_nano", "PRODUCER", "openai_nano")
    san_kp = EnclaveKeyPair.generate("san_det", "SANITIZER", "deterministic_ast")
    v_kps = [
        EnclaveKeyPair.generate("v_google", "VERIFIER", "google"),
        EnclaveKeyPair.generate("v_openai", "VERIFIER", "openai_oss"),
        EnclaveKeyPair.generate("v_anthropic", "VERIFIER", "anthropic"),
        EnclaveKeyPair.generate("v_alibaba", "VERIFIER", "alibaba_qwen4"),
        EnclaveKeyPair.generate("v_nvidia", "VERIFIER", "nvidia_nemotron550b"),
    ]
    reg = AgentKeyRegistry(root)
    for kp in [gate_kp, prod_kp, san_kp, *v_kps]:
        reg.register(root.issue_identity(kp))
    bus = AntBus(reg)
    tracer = InterModelTracer(trace_id="five-lab-superquorum-v012", auditor=gate_kp)
    last_head = "0" * 64
    for idx, task in enumerate(tasks):
        tid = task["id"]
        votes = [v_google[idx], v_openai[idx], v_anthr[idx], v_qwen4[idx], v_nem550[idx]]
        pkt = bus.create_packet(f"5lab:{tid}", prod_kp, "gate_5lab", {"task_id": tid, "votes_yes": sum(votes)}, producer_source_ids=("src:prod",))
        pkt = bus.sanitize(pkt, san_kp)
        for vkp, ok, src in zip(v_kps, votes, ("src:g", "src:o", "src:a", "src:q", "src:n")):
            pkt = bus.verify(pkt, vkp, EutState.RESOLVED if ok else EutState.FALSE_RESOLUTION, EvidenceCertificate("exec_probe", vkp.agent_id, sha256_canonical({"tid": tid, "ok": ok}), (src,)))
        dec = "ALLOW" if sum(votes) >= 3 else "DENY"
        span = tracer.record(pkt, event_type="QUORUM_3OF5", decision=dec, policy_reason=f"5lab_votes={sum(votes)}/5")
        last_head = span.span_sha256
    jsonl = tracer.export_jsonl()
    OUT_TRACE.write_text(jsonl, encoding="utf-8")
    ok, msg, cnt = verify_jsonl_trace(jsonl, pubkey_hex=gate_kp.ed25519_public_bytes().hex(), expected_head_sha256=last_head)
    assert ok and cnt == len(tasks), f"Trace verify failed: {msg}"

    report = {
        "benchmark": "antwire_v012_5lab_unified_cloud_quorum",
        "antwire_version": "0.1.2",
        "mock_mode": False,
        "labs": ["Google", "OpenAI", "Anthropic", "Alibaba (NVIDIA NIM)", "NVIDIA (NVIDIA NIM)"],
        "n_tasks": len(tasks),
        "n_truly_clean": n_clean,
        "n_truly_buggy": n_buggy,
        "trace_spans": len(tasks),
        "trace_head_sha256": last_head,
        "trace_verified": True,
        "policies": summary,
        "paired_mcnemar": mcnemar,
    }
    OUT_REPORT.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print("\n================ FINAL 5-LAB UNIFIED QUORUM SUMMARY ================", flush=True)
    for k, m in summary.items():
        print(f"  {k:44s} | Acc={m['overall_acc']*100:5.1f}% | BugFAR={m['bug_far']*100:5.1f}% ({m['fp_bug_admitted']:2d}/{n_buggy}) | CleanFRR={m['clean_frr']*100:5.1f}% | BalAcc={m['balanced_acc']*100:5.1f}% | MCC={m['mcc']:+.4f}")
    print("\nPaired McNemar (Overall Accuracy):", json.dumps(mcnemar, indent=2))
    print(f"5-Lab Signed Ed25519 Trace: {len(tasks)}/{len(tasks)} VERIFIED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
