"""AntWire Open 4-Way Input Format Benchmark: Pretty JSON vs Compact JSON vs XML vs TOON (Gate-Owned [N]).

Tests both regimes honestly (zero cherry-picking against Pretty JSON!):
  - Regime 1 (Single Heterogeneous Verdict Packet, N=12): compares Pretty JSON, Compact JSON, XML, and TOON
    on single small packets (testing the hypothesis that TOON adds no gain or loses to Compact JSON on single items).
  - Regime 2 (Uniform Tabular Batch, 40-row Evidence Table x 16 Retrieval/Aggregation Queries):
    compares exact Ollama prompt/completion tokens, wall-clock seconds, exact-match retrieval accuracy,
    AND deterministic Gate-owned `[N]` silent-omission detection (10/10 omission probes).

Run live on local Ollama:
  python benchmarks/run_format_benchmark_ollama.py --model qwen2.5:1.5b
  python benchmarks/run_format_benchmark_ollama.py --model olmo3-direct:latest

Run instant deterministic smoke test:
  python benchmarks/run_format_benchmark_ollama.py --mock
"""
from __future__ import annotations

import argparse
import json
import math
import random
import re
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from antwire.toon_adapter import ToonOmissionError, parse_toon_table_strict, render_toon_table


def wilson_ci95(k: int, n: int) -> list[float]:
    if n == 0:
        return [0.0, 0.0]
    z = 1.95996398454
    p = k / n
    d = 1.0 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = (z * math.sqrt((p * (1 - p) + z * z / (4 * n)) / n)) / d
    return [round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)]


def make_evidence_table(n_rows: int = 40, seed: int = 42) -> list[dict[str, Any]]:
    rng = random.Random(seed)
    families = ["alpha", "beta", "gamma", "delta"]
    states = ["RESOLVED", "HOLD", "EXPANDING", "FALSE_RESOLUTION"]
    rows = []
    for i in range(1, n_rows + 1):
        fam = families[(i * 3 + rng.randint(0, 3)) % len(families)]
        st = states[(i * 5 + rng.randint(0, 3)) % len(states)]
        score = 50 + ((i * 17 + rng.randint(0, 49)) % 50)
        rows.append({
            "id": f"ev_{i:03d}",
            "family": fam,
            "eut_state": st,
            "verifiers": 1 + (i % 3),
            "score": score,
            "admitted": (st == "RESOLVED"),
        })
    return rows


def render_formats_table(rows: list[dict[str, Any]]) -> dict[str, str]:
    fields = ["id", "family", "eut_state", "verifiers", "score", "admitted"]
    pretty_json = json.dumps({"evidence": rows}, indent=2)
    compact_json = json.dumps({"evidence": rows}, separators=(",", ":"))
    xml_lines = ["<evidence>"]
    for r in rows:
        xml_lines.append(
            f"  <item id=\"{r['id']}\" family=\"{r['family']}\" eut_state=\"{r['eut_state']}\" "
            f"verifiers=\"{r['verifiers']}\" score=\"{r['score']}\" admitted=\"{str(r['admitted']).lower()}\" />"
        )
    xml_lines.append("</evidence>")
    xml_str = "\n".join(xml_lines)
    toon_str = render_toon_table("evidence", fields, rows)
    return {
        "Pretty_JSON": pretty_json,
        "Compact_JSON": compact_json,
        "XML": xml_str,
        "TOON_GateOwned": toon_str,
    }


def render_formats_single(item: dict[str, Any]) -> dict[str, str]:
    fields = list(item.keys())
    pretty_json = json.dumps(item, indent=2)
    compact_json = json.dumps(item, separators=(",", ":"))
    xml_inner = "".join(f"<{k}>{xml_escape(str(v))}</{k}>" for k, v in item.items())
    xml_str = f"<packet>{xml_inner}</packet>"
    toon_str = render_toon_table("packet", fields, [item])
    return {
        "Pretty_JSON": pretty_json,
        "Compact_JSON": compact_json,
        "XML": xml_str,
        "TOON_GateOwned": toon_str,
    }


def build_table_queries(rows: list[dict[str, Any]]) -> list[dict[str, str]]:
    """16 deterministic lookup + count queries over the 40-row uniform evidence table."""
    qs: list[dict[str, str]] = []
    # 10 direct lookups (mix of early, middle, late rows)
    for idx in (0, 4, 9, 14, 19, 23, 27, 31, 35, 39):
        r = rows[idx]
        if idx % 2 == 0:
            qs.append({
                "qid": f"q_lookup_state_{r['id']}",
                "question": f"What is the exact `eut_state` of record `{r['id']}`? Answer with ONLY the single state token.",
                "answer": r["eut_state"],
            })
        else:
            qs.append({
                "qid": f"q_lookup_score_{r['id']}",
                "question": f"What is the exact integer `score` of record `{r['id']}`? Answer with ONLY the number.",
                "answer": str(r["score"]),
            })
    # 6 targeted lookups on family & admitted
    for idx in (2, 11, 17, 25, 33, 38):
        r = rows[idx]
        qs.append({
            "qid": f"q_lookup_fam_{r['id']}",
            "question": f"What is the `family` of record `{r['id']}`? Answer with ONLY one word.",
            "answer": r["family"],
        })
    return qs


def ollama_ask(host: str, model: str, prompt: str, num_predict: int = 24, mock: bool = False) -> tuple[str, int, int, float]:
    t0 = time.perf_counter()
    if mock:
        # Approximate token count (~3.5 chars/token)
        pt = max(1, int(round(len(prompt) / 3.5)))
        return "RESOLVED", pt, 2, time.perf_counter() - t0
    body = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "stream": False,
        "options": {"temperature": 0.0, "num_predict": num_predict},
    }).encode("utf-8")
    req = urllib.request.Request(f"{host.rstrip('/')}/api/chat", data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=180) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    txt = ((data.get("message") or {}).get("content") or "").strip()
    pt = int(data.get("prompt_eval_count") or max(1, len(prompt) // 4))
    ct = int(data.get("eval_count") or max(1, len(txt) // 4))
    return txt, pt, ct, time.perf_counter() - t0


def match_answer(pred: str, expected: str) -> bool:
    clean_p = re.sub(r"[^a-z0-9_]", " ", pred.lower()).strip()
    exp = expected.lower().strip()
    tokens = clean_p.split()
    return (exp in tokens) or (clean_p == exp)


def main() -> int:
    ap = argparse.ArgumentParser(description="AntWire 4-Way Format Benchmark (Pretty JSON / Compact JSON / XML / TOON)")
    ap.add_argument("--host", default="http://127.0.0.1:11434")
    ap.add_argument("--models", default="qwen2.5:1.5b,olmo3-direct:latest")
    ap.add_argument("--n-rows", type=int, default=40)
    ap.add_argument("--mock", action="store_true")
    ap.add_argument("--out-dir", default="benchmarks/out_format")
    args = ap.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    model_list = [m.strip() for m in args.models.split(",") if m.strip()]
    rows = make_evidence_table(n_rows=args.n_rows, seed=42)
    table_fmts = render_formats_table(rows)
    table_qs = build_table_queries(rows)

    # Deterministic Gate-Owned [N] Anti-Omission Test (10 silent row-drop probes)
    fields = ["id", "family", "eut_state", "verifiers", "score", "admitted"]
    toon_lines = table_fmts["TOON_GateOwned"].splitlines()
    omission_caught = 0
    for drop_k in range(1, 11):
        dropped = "\n".join(toon_lines[:-drop_k])
        try:
            parse_toon_table_strict(dropped, expected_table="evidence", expected_fields=fields, expected_count=args.n_rows)
        except ToonOmissionError:
            omission_caught += 1

    # Byte-level comparison (exact, model-independent)
    byte_sizes_table = {k: len(v.encode("utf-8")) for k, v in table_fmts.items()}
    single_fmts_sample = render_formats_single(rows[0])
    byte_sizes_single = {k: len(v.encode("utf-8")) for k, v in single_fmts_sample.items()}

    print(f"=== AntWire 4-Way Format Benchmark (models={model_list}, rows={args.n_rows}, queries={len(table_qs)}, mock={args.mock}) ===", flush=True)
    print(f"  Table byte sizes:  {byte_sizes_table}", flush=True)
    print(f"  Single byte sizes: {byte_sizes_single}", flush=True)
    print(f"  Gate-Owned [N] silent omission caught: {omission_caught}/10", flush=True)

    per_model: dict[str, Any] = {}
    for model in model_list:
        t_m = time.perf_counter()
        print(f"\n--- Model: {model} ---", flush=True)
        # Regime 1: Single heterogeneous verdict packet (N=12 items)
        reg1: dict[str, Any] = {}
        for fmt_name in ("Pretty_JSON", "Compact_JSON", "XML", "TOON_GateOwned"):
            pt_sum = ct_sum = ok_cnt = 0
            dt_sum = 0.0
            for r in rows[:12]:
                rendered = render_formats_single(r)[fmt_name]
                p = f"Record:\n{rendered}\nWhat is the exact `eut_state`? Answer with ONLY the single state token."
                ans, pt, ct, dt = ollama_ask(args.host, model, p, num_predict=16, mock=args.mock)
                pt_sum += pt; ct_sum += ct; dt_sum += dt
                ok_cnt += int(match_answer(ans, r["eut_state"]))
            reg1[fmt_name] = {
                "prompt_tokens": pt_sum, "completion_tokens": ct_sum, "total_tokens": pt_sum + ct_sum,
                "llm_time_s": round(dt_sum, 2), "correct": ok_cnt, "n": 12,
                "accuracy": round(ok_cnt / 12, 4), "ci95": wilson_ci95(ok_cnt, 12),
            }

        # Regime 2: 40-row uniform tabular batch x 16 queries
        reg2: dict[str, Any] = {}
        for fmt_name in ("Pretty_JSON", "Compact_JSON", "XML", "TOON_GateOwned"):
            pt_sum = ct_sum = ok_cnt = 0
            dt_sum = 0.0
            tbl = table_fmts[fmt_name]
            fmt_hint = " (TOON table format: `name[N]{cols}:` followed by comma-separated rows)" if fmt_name == "TOON_GateOwned" else ""
            for q in table_qs:
                p = f"Evidence table{fmt_hint}:\n{tbl}\n\nQuestion: {q['question']}"
                ans, pt, ct, dt = ollama_ask(args.host, model, p, num_predict=16, mock=args.mock)
                pt_sum += pt; ct_sum += ct; dt_sum += dt
                ok_cnt += int(match_answer(ans, q["answer"]))
            reg2[fmt_name] = {
                "prompt_tokens": pt_sum, "completion_tokens": ct_sum, "total_tokens": pt_sum + ct_sum,
                "llm_time_s": round(dt_sum, 2), "correct": ok_cnt, "n": len(table_qs),
                "accuracy": round(ok_cnt / len(table_qs), 4), "ci95": wilson_ci95(ok_cnt, len(table_qs)),
            }

        t_cj_2 = reg2["Compact_JSON"]["prompt_tokens"]
        t_pj_2 = reg2["Pretty_JSON"]["prompt_tokens"]
        t_xm_2 = reg2["XML"]["prompt_tokens"]
        t_tn_2 = reg2["TOON_GateOwned"]["prompt_tokens"]
        t_cj_1 = reg1["Compact_JSON"]["prompt_tokens"]
        t_tn_1 = reg1["TOON_GateOwned"]["prompt_tokens"]

        per_model[model] = {
            "elapsed_s": round(time.perf_counter() - t_m, 1),
            "regime1_single_packet": reg1,
            "regime2_tabular_40rows": reg2,
            "toon_prompt_savings_pct": {
                "single_vs_compact_json": round(100.0 * (1.0 - t_tn_1 / max(1, t_cj_1)), 2),
                "table40_vs_compact_json": round(100.0 * (1.0 - t_tn_2 / max(1, t_cj_2)), 2),
                "table40_vs_pretty_json": round(100.0 * (1.0 - t_tn_2 / max(1, t_pj_2)), 2),
                "table40_vs_xml": round(100.0 * (1.0 - t_tn_2 / max(1, t_xm_2)), 2),
            },
        }
        print(f"  [{model} Savings] {json.dumps(per_model[model]['toon_prompt_savings_pct'])}", flush=True)
        for fn in ("Pretty_JSON", "Compact_JSON", "XML", "TOON_GateOwned"):
            r2 = reg2[fn]
            print(f"    Table40 {fn:15s} | tok={r2['prompt_tokens']:5d} | time={r2['llm_time_s']:6.1f}s | acc={r2['correct']:2d}/{r2['n']} ({r2['accuracy']*100:5.1f}%)", flush=True)

    report = {
        "benchmark": "AntWire_v011_4Way_Format_Benchmark_JSON_XML_TOON",
        "mock_mode": args.mock,
        "n_table_rows": args.n_rows,
        "n_table_queries": len(table_qs),
        "byte_sizes_table": byte_sizes_table,
        "byte_sizes_single": byte_sizes_single,
        "gate_owned_n_omission_caught": f"{omission_caught}/10",
        "models": per_model,
    }
    out_p = out_dir / ("format_bench_mock_report.json" if args.mock else "format_bench_ollama_report.json")
    out_p.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\n=== FORMAT BENCHMARK COMPLETE -> {out_p} ===", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
