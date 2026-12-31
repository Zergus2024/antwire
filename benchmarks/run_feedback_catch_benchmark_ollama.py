"""AntWire v0.1.1 — Live 3-Arm Stagnation & Orthogonal Handoff Benchmark (CPU Ollama).

Empirically tests the multi-agent retry-loop failure mode ("checking empty bowls"):
  - Arm A (Naive Single-Family Retry Loop): feeds test failures back to `producer_model`
    up to `max_rounds=5` with no stagnation guard.
  - Arm B (AntWire FeedbackCatch -> Early HOLD): deterministic SHA-256 `FeedbackCatchGuard`
    halts the stalled loop immediately on duplicate/cosmetic retries or budget exhaustion,
    transitioning to `EutState.HOLD` to save wasted tokens and latency.
  - Arm C (AntWire FeedbackCatch -> Orthogonal Family Handoff): upon `HOLD_STAGNATION`,
    hands the task + concise failure signature to an orthogonal `handoff_model` family
    (up to 2 attempts), testing whether cross-family handoff breaks single-model ruts!

Usage:
  python benchmarks/run_feedback_catch_benchmark_ollama.py --mock
  python benchmarks/run_feedback_catch_benchmark_ollama.py --producer qwen2.5:1.5b --handoff olmo3-direct:latest
"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from antwire.feedback_catch import FeedbackCatchGuard

# 12 non-trivial edge-case Python problems where small 1.5B models frequently hit subtle bugs and loop
TASKS: list[dict[str, Any]] = [
    {
        "id": "fc_01",
        "fn": "merge_intervals",
        "spec": "Merge all overlapping or touching closed intervals `[[s, e], ...]`, sorted ascending. Empty input -> `[]`.",
        "tests": "assert merge_intervals([[1,3],[2,6],[8,10],[15,18]])==[[1,6],[8,10],[15,18]]\nassert merge_intervals([[1,4],[4,5]])==[[1,5]]\nassert merge_intervals([[5,7],[1,2],[2,5]])==[[1,7]]\nassert merge_intervals([])==[]",
    },
    {
        "id": "fc_02",
        "fn": "roman_to_int",
        "spec": "Convert a valid Roman numeral string (I,V,X,L,C,D,M including subtractive pairs IV,IX,XL,XC,CD,CM) to int.",
        "tests": "assert roman_to_int('III')==3\nassert roman_to_int('MCMXCIV')==1994\nassert roman_to_int('CDXLIV')==444\nassert roman_to_int('IX')==9",
    },
    {
        "id": "fc_03",
        "fn": "rle_decode",
        "spec": "Decode run-length encoded strings with multi-digit counts like `'12a3b1c'` -> `'aaaaaaaaaaaabbbc'`. Empty -> `''`.",
        "tests": "assert rle_decode('3a2b1c')=='aaabbc'\nassert rle_decode('12a2b')=='aaaaaaaaaaaabb'\nassert rle_decode('')==''\nassert rle_decode('10x1y')=='xxxxxxxxxxy'",
    },
    {
        "id": "fc_04",
        "fn": "eval_rpn",
        "spec": "Evaluate Reverse Polish Notation list of tokens with `+`, `-`, `*`, `/` where division truncates toward zero (like C/int(a/b), NOT Python //!).",
        "tests": "assert eval_rpn(['2','1','+','3','*'])==9\nassert eval_rpn(['4','13','5','/','+'])==6\nassert eval_rpn(['10','6','9','3','+','-11','*','/','*','17','+','5','+'])==22\nassert eval_rpn(['-7','2','/'])==-3",
    },
    {
        "id": "fc_05",
        "fn": "balanced_brackets",
        "spec": "Return True iff string `s` has balanced `()`, `[]`, `{}` ignoring non-bracket chars; single-quoted/double-quoted text inside quotes does NOT need escaping, just ignore non-bracket chars.",
        "tests": "assert balanced_brackets('a(b[c]{d})') is True\nassert balanced_brackets('([)]') is False\nassert balanced_brackets('(((') is False\nassert balanced_brackets(']') is False\nassert balanced_brackets('') is True",
    },
    {
        "id": "fc_06",
        "fn": "longest_unique_sub",
        "spec": "Return the length of the longest substring of `s` without repeating characters.",
        "tests": "assert longest_unique_sub('abcabcbb')==3\nassert longest_unique_sub('bbbbb')==1\nassert longest_unique_sub('pwwkew')==3\nassert longest_unique_sub('abba')==2\nassert longest_unique_sub('')==0",
    },
    {
        "id": "fc_07",
        "fn": "flatten_depth",
        "spec": "Flatten nested lists up to `depth` levels (`depth=0` returns shallow copy unchanged; `depth=1` flattens one level; `depth<0` flattens completely).",
        "tests": "assert flatten_depth([1,[2,[3,4]],5], 1)==[1,2,[3,4],5]\nassert flatten_depth([1,[2,[3,4]],5], 0)==[1,[2,[3,4]],5]\nassert flatten_depth([1,[2,[3,[4]]]], -1)==[1,2,3,4]\nassert flatten_depth([], 2)==[]",
    },
    {
        "id": "fc_08",
        "fn": "parse_csv_line",
        "spec": "Parse a single RFC-4180 CSV line into a list of field strings, handling quoted fields with commas and doubled quotes `\"\"` inside quotes (without importing csv).",
        "tests": "assert parse_csv_line('a,b,c')==['a','b','c']\nassert parse_csv_line('\"a,b\",\"c\"\"d\",e')==['a,b','c\"d','e']\nassert parse_csv_line('a,,c')==['a','','c']\nassert parse_csv_line('\"hello, world\"')==['hello, world']",
    },
    {
        "id": "fc_09",
        "fn": "top_k_frequent",
        "spec": "Return the `k` most frequent elements from `nums`, breaking ties by SMALLER value first.",
        "tests": "assert top_k_frequent([1,1,1,2,2,3], 2)==[1,2]\nassert top_k_frequent([4,4,2,2,3,3], 2)==[2,3]\nassert top_k_frequent([-1,-1,2,2,0], 2)==[-1,2]",
    },
    {
        "id": "fc_10",
        "fn": "version_compare",
        "spec": "Compare two dotted numeric version strings `v1`, `v2` (ignoring leading zeros and trailing `.0`s): return -1 if v1<v2, 0 if equal, 1 if v1>v2.",
        "tests": "assert version_compare('1.01','1.001')==0\nassert version_compare('1.0','1.0.0.0')==0\nassert version_compare('0.1','1.1')==-1\nassert version_compare('1.10','1.2')==1",
    },
    {
        "id": "fc_11",
        "fn": "spiral_order",
        "spec": "Return all elements of an M x N matrix in clockwise spiral order. Empty matrix -> `[]`.",
        "tests": "assert spiral_order([[1,2,3],[4,5,6],[7,8,9]])==[1,2,3,6,9,8,7,4,5]\nassert spiral_order([[1,2,3,4],[5,6,7,8]])==[1,2,3,4,8,7,6,5]\nassert spiral_order([[1],[2],[3]])==[1,2,3]\nassert spiral_order([])==[]",
    },
    {
        "id": "fc_12",
        "fn": "min_window_sub",
        "spec": "Return the shortest substring of `s` containing all characters of `t` (with multiplicity), or `''` if impossible.",
        "tests": "assert min_window_sub('ADOBECODEBANC','ABC')=='BANC'\nassert min_window_sub('a','aa')==''\nassert min_window_sub('aa','aa')=='aa'\nassert min_window_sub('ab','b')=='b'",
    },
    {
        "id": "fc_13",
        "fn": "group_anagrams",
        "spec": "Group strings that are anagrams. Sort each group alphabetically, and sort the list of groups by each group's first string. Empty -> `[]`.",
        "tests": "assert group_anagrams(['eat','tea','tan','ate','nat','bat'])==[['ate','eat','tea'],['bat'],['nat','tan']]\nassert group_anagrams([''])==[['']]\nassert group_anagrams([])==[]",
    },
    {
        "id": "fc_14",
        "fn": "next_greater_elements",
        "spec": "For each element in `nums`, return the next strictly greater element to its right, or `-1` if none exists.",
        "tests": "assert next_greater_elements([2,1,2,4,3])==[4,2,4,-1,-1]\nassert next_greater_elements([5,4,3])==[-1,-1,-1]\nassert next_greater_elements([])==[]",
    },
    {
        "id": "fc_15",
        "fn": "simplify_path",
        "spec": "Simplify an absolute Unix file path resolving `.`, `..`, and multiple slashes; never trail with `/` unless root `'/'`.",
        "tests": "assert simplify_path('/a/./b/../../c/')=='/c'\nassert simplify_path('/../')=='/'\nassert simplify_path('/home//foo/')=='/home/foo'\nassert simplify_path('/a/..')=='/'",
    },
    {
        "id": "fc_16",
        "fn": "matrix_rotate_90",
        "spec": "Return a NEW matrix rotated 90 degrees clockwise (works for rectangular M x N matrices too). Empty -> `[]`.",
        "tests": "assert matrix_rotate_90([[1,2],[3,4]])==[[3,1],[4,2]]\nassert matrix_rotate_90([[1,2,3],[4,5,6]])==[[4,1],[5,2],[6,3]]\nassert matrix_rotate_90([])==[]",
    },
    {
        "id": "fc_17",
        "fn": "decode_bracket_str",
        "spec": "Decode nested `k[encoded]` strings (k may be multi-digit), e.g. `'3[a2[c]]'` -> `'accaccacc'`.",
        "tests": "assert decode_bracket_str('3[a2[c]]')=='accaccacc'\nassert decode_bracket_str('2[abc]3[cd]ef')=='abcabccdcdcdef'\nassert decode_bracket_str('10[a]')=='aaaaaaaaaa'",
    },
    {
        "id": "fc_18",
        "fn": "interval_intersection",
        "spec": "Return the intersection of two sorted lists of disjoint closed intervals `[s, e]`.",
        "tests": "assert interval_intersection([[0,2],[5,10],[13,23],[24,25]],[[1,5],[8,12],[15,24],[25,26]])==[[1,2],[5,5],[8,10],[15,23],[24,24],[25,25]]\nassert interval_intersection([[1,3]],[[4,6]])==[]",
    },
    {
        "id": "fc_19",
        "fn": "longest_consecutive",
        "spec": "Return the length of the longest consecutive integer sequence in unsorted `nums` (handles duplicates & negatives). Empty -> `0`.",
        "tests": "assert longest_consecutive([100,4,200,1,3,2])==4\nassert longest_consecutive([0,3,7,2,5,8,4,6,0,1])==9\nassert longest_consecutive([-2,-1,0,5])==3\nassert longest_consecutive([])==0",
    },
    {
        "id": "fc_20",
        "fn": "subarray_sum_k",
        "spec": "Return the total number of contiguous subarrays of `nums` whose sum equals `k` (must handle negatives and zeros).",
        "tests": "assert subarray_sum_k([1,1,1],2)==2\nassert subarray_sum_k([1,2,3],3)==2\nassert subarray_sum_k([1,-1,0],0)==3\nassert subarray_sum_k([0,0,0],0)==6",
    },
    {
        "id": "fc_21",
        "fn": "int_to_roman",
        "spec": "Convert integer `1 <= n <= 3999` to its standard Roman numeral string.",
        "tests": "assert int_to_roman(3)=='III'\nassert int_to_roman(58)=='LVIII'\nassert int_to_roman(1994)=='MCMXCIV'\nassert int_to_roman(444)=='CDXLIV'",
    },
    {
        "id": "fc_22",
        "fn": "word_break_possible",
        "spec": "Return True iff string `s` can be segmented into a space-separated sequence of one or more words from `word_dict` (words reusable).",
        "tests": "assert word_break_possible('leetcode',['leet','code']) is True\nassert word_break_possible('applepenapple',['apple','pen']) is True\nassert word_break_possible('catsandog',['cats','dog','sand','and','cat']) is False\nassert word_break_possible('aaaaaaa',['aaaa','aaa']) is True",
    },
    {
        "id": "fc_23",
        "fn": "eval_basic_calc",
        "spec": "Evaluate arithmetic expression `s` with non-negative integers, `+`, `-`, `*`, `/`, and spaces (standard precedence, integer division truncating toward zero; do NOT use eval()).",
        "tests": "assert eval_basic_calc('3+2*2')==7\nassert eval_basic_calc(' 3/2 ')==1\nassert eval_basic_calc(' 3+5 / 2 ')==5\nassert eval_basic_calc('14-3/2')==13",
    },
    {
        "id": "fc_24",
        "fn": "min_edit_distance",
        "spec": "Return the Levenshtein edit distance (insert, delete, replace) between strings `a` and `b`.",
        "tests": "assert min_edit_distance('horse','ros')==3\nassert min_edit_distance('intention','execution')==5\nassert min_edit_distance('','abc')==3\nassert min_edit_distance('abc','abc')==0",
    },
]


def wilson_ci95(k: int, n: int) -> list[float]:
    if n == 0:
        return [0.0, 0.0]
    z = 1.95996398454
    p = k / n
    denom = 1.0 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = (z * math.sqrt((p * (1 - p) + z * z / (4 * n)) / n)) / denom
    return [round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)]


def exact_mcnemar(a: list[int], b: list[int]) -> dict[str, Any]:
    n10 = sum(1 for x, y in zip(a, b) if x == 1 and y == 0)
    n01 = sum(1 for x, y in zip(a, b) if x == 0 and y == 1)
    n = n10 + n01
    p = 1.0 if n == 0 else min(1.0, 2.0 * sum(math.comb(n, i) for i in range(min(n10, n01) + 1)) * (0.5 ** n))
    return {"n10_a_only": n10, "n01_b_only": n01, "p_exact": round(p, 6)}


def extract_code(text: str) -> str:
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL | re.IGNORECASE).strip()
    m = re.search(r"```(?:python)?\s*\n(.*?)```", text, re.DOTALL | re.IGNORECASE)
    if m:
        return m.group(1).strip()
    idx = text.find("def ")
    return text[idx:].strip() if idx >= 0 else text.strip()


def run_tests_isolated(code: str, tests: str) -> tuple[bool, str]:
    if any(bad in code for bad in ("import os", "import subprocess", "import sys", "open(", "eval(", "exec(")):
        return False, "blocked_call"
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8") as f:
        f.write(code + "\n\n" + tests + "\n")
        p = f.name
    try:
        proc = subprocess.run(
            [sys.executable, "-I", p],
            capture_output=True,
            text=True,
            timeout=2.5,
            env={"PATH": os.environ.get("PATH", ""), "PYTHONUTF8": "1"},
        )
        if proc.returncode == 0:
            return True, "OK"
        err_lines = [ln.strip() for ln in (proc.stderr or proc.stdout).splitlines() if ln.strip()]
        return False, (err_lines[-1] if err_lines else "RuntimeError")[:140]
    except subprocess.TimeoutExpired:
        return False, "TimeoutExpired"
    except Exception as exc:
        return False, repr(exc)[:140]
    finally:
        try:
            os.unlink(p)
        except OSError:
            pass


def call_ollama(host: str, model: str, prompt: str, mock: bool = False) -> tuple[str, int, int, float]:
    if mock:
        ptok = max(1, len(prompt) // 4)
        if "HANDOFF" in prompt or "olmo" in model.lower():
            # Mock orthogonal model solves half of stalled tasks
            if "fc_04" in prompt or "eval_rpn" in prompt:
                code = "```python\ndef eval_rpn(tokens):\n    st=[]\n    for t in tokens:\n        if t in '+-*/':\n            b,a=st.pop(),st.pop()\n            st.append(a+b if t=='+' else a-b if t=='-' else a*b if t=='*' else int(a/b))\n        else: st.append(int(t))\n    return st[-1]\n```"
                return code, ptok, 55, 0.002
        return "```python\ndef solution(*a):\n    return None\n```", ptok, 15, 0.001

    t0 = time.perf_counter()
    payload = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "stream": False,
        "options": {"temperature": 0.0, "num_predict": 320, "seed": 42},
    }).encode("utf-8")
    req = urllib.request.Request(f"{host.rstrip('/')}/api/chat", data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=180) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    dt = time.perf_counter() - t0
    txt = data.get("message", {}).get("content", "")
    ptok = int(data.get("prompt_eval_count") or max(1, len(prompt) // 4))
    ctok = int(data.get("eval_count") or max(1, len(txt) // 4))
    return txt, ptok, ctok, dt


def build_prompt(task: dict[str, Any], prev_code: str = "", prev_err: str = "", handoff: bool = False) -> str:
    base = (
        f"Write a clean Python function `{task['fn']}`.\n"
        f"Specification: {task['spec']}\n"
        "Output ONLY valid Python code inside ```python ... ``` (no explanations, no imports from os/sys)."
    )
    if handoff and prev_err:
        return (
            base
            + f"\n[ORTHOGONAL HANDOFF] Another model family stalled with error `{prev_err}`. "
            + "Solve carefully from scratch, paying special attention to edge cases."
        )
    if prev_code:
        return (
            base
            + f"\nYour previous attempt failed with `{prev_err}`:\n```python\n{prev_code}\n```\nFix the bug and output ONLY valid Python code inside ```python ... ```."
        )
    return base


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="http://127.0.0.1:11434")
    ap.add_argument("--producer", default="qwen2.5:1.5b")
    ap.add_argument("--handoff", default="olmo3-direct:latest")
    ap.add_argument("--max-rounds", type=int, default=5)
    ap.add_argument("--out-dir", default="benchmarks/out_feedback_catch")
    ap.add_argument("--mock", action="store_true")
    args = ap.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    t_start = time.perf_counter()

    print(f"=== AntWire FeedbackCatch 3-Arm Benchmark (producer={args.producer}, handoff={args.handoff}, N={len(TASKS)}, max_rounds={args.max_rounds}, mock={args.mock}) ===", flush=True)

    # Run producer up to max_rounds ONCE per task to collect exact trace (shared baseline for Arm A & Arm B & Arm C!)
    # This guarantees strict paired apples-to-apples comparison on identical deterministic rollouts.
    arm_a = {"solved_vec": [], "tokens": 0, "llm_time_s": 0.0, "calls": 0, "duplicate_retries": 0}
    arm_b = {"solved_vec": [], "tokens": 0, "llm_time_s": 0.0, "calls": 0, "hold_triggered": 0, "guard_time_ms": 0.0}
    arm_c = {"solved_vec": [], "tokens": 0, "llm_time_s": 0.0, "calls": 0, "handoffs": 0, "handoff_recovered": 0}
    per_task = []

    for task in TASKS:
        guard = FeedbackCatchGuard(max_duplicate_repeats=2, max_attempts_per_family=3)
        prev_code, prev_err = "", ""
        a_solved = 0
        b_stopped = False
        b_solved = 0
        b_hold_reason = ""
        b_err_at_hold = ""
        b_tok = 0
        b_time = 0.0
        b_calls = 0
        a_tok = 0
        a_time = 0.0
        a_calls = 0
        dup_retries = 0
        seen_a: set[str] = set()

        for rd in range(1, args.max_rounds + 1):
            prompt = build_prompt(task, prev_code=prev_code, prev_err=prev_err)
            raw, pt, ct, dt = call_ollama(args.host, args.producer, prompt, mock=args.mock)
            code = extract_code(raw)
            ok, err = run_tests_isolated(code, task["tests"])
            tot = pt + ct
            a_tok += tot
            a_time += dt
            a_calls += 1

            if not b_stopped:
                b_tok += tot
                b_time += dt
                b_calls += 1

            if ok:
                a_solved = 1
                if not b_stopped:
                    b_solved = 1
                break

            # Track duplicates for Arm A diagnostics
            tg0 = time.perf_counter()
            dec = guard.record_failure(task["id"], "producer_fam", code, error_signature=err)
            arm_b["guard_time_ms"] += (time.perf_counter() - tg0) * 1000.0
            if dec.proposal_sha256 in seen_a:
                dup_retries += 1
            seen_a.add(dec.proposal_sha256)

            if not b_stopped and dec.status == "HOLD_STAGNATION":
                b_stopped = True
                b_hold_reason = dec.reason
                b_err_at_hold = err
                arm_b["hold_triggered"] += 1

            prev_code, prev_err = code, err

        arm_a["solved_vec"].append(a_solved)
        arm_a["tokens"] += a_tok
        arm_a["llm_time_s"] += a_time
        arm_a["calls"] += a_calls
        arm_a["duplicate_retries"] += dup_retries

        arm_b["solved_vec"].append(b_solved)
        arm_b["tokens"] += b_tok
        arm_b["llm_time_s"] += b_time
        arm_b["calls"] += b_calls

        # Arm C: starts from Arm B; if HOLD_STAGNATION triggered, perform orthogonal family handoff (1 attempt)
        c_solved = b_solved
        c_tok = b_tok
        c_time = b_time
        c_calls = b_calls
        handoff_used = False
        if b_stopped and not b_solved:
            handoff_used = True
            arm_c["handoffs"] += 1
            hp = build_prompt(task, prev_err=b_err_at_hold, handoff=True)
            h_raw, h_pt, h_ct, h_dt = call_ollama(args.host, args.handoff, hp, mock=args.mock)
            h_code = extract_code(h_raw)
            h_ok, h_err = run_tests_isolated(h_code, task["tests"])
            c_tok += h_pt + h_ct
            c_time += h_dt
            c_calls += 1
            if h_ok:
                c_solved = 1
                arm_c["handoff_recovered"] += 1

        arm_c["solved_vec"].append(c_solved)
        arm_c["tokens"] += c_tok
        arm_c["llm_time_s"] += c_time
        arm_c["calls"] += c_calls

        per_task.append({
            "task_id": task["id"], "fn": task["fn"],
            "arm_a_solved": a_solved, "arm_a_calls": a_calls, "arm_a_tokens": a_tok, "arm_a_dups": dup_retries,
            "arm_b_solved": b_solved, "arm_b_calls": b_calls, "arm_b_tokens": b_tok, "arm_b_hold": b_stopped, "hold_reason": b_hold_reason,
            "arm_c_solved": c_solved, "arm_c_calls": c_calls, "arm_c_tokens": c_tok, "handoff_used": handoff_used,
        })
        print(
            f"  [{task['id']} {task['fn']:18s}] A={a_solved} ({a_calls}c,{a_tok}t,dups={dup_retries}) | "
            f"B={b_solved} ({b_calls}c,{b_tok}t,hold={b_stopped}) | C={c_solved} ({c_calls}c,{c_tok}t,ho={handoff_used})",
            flush=True,
        )

    n = len(TASKS)
    a_sum, b_sum, c_sum = sum(arm_a["solved_vec"]), sum(arm_b["solved_vec"]), sum(arm_c["solved_vec"])
    report = {
        "benchmark": "AntWire_v011_FeedbackCatch_Stagnation_And_OrthogonalHandoff",
        "mock_mode": args.mock,
        "producer_model": args.producer,
        "handoff_model": args.handoff,
        "n_tasks": n,
        "max_rounds": args.max_rounds,
        "elapsed_s": round(time.perf_counter() - t_start, 2),
        "arms": {
            "ArmA_NaiveRetry": {
                "solved": a_sum, "n": n, "rate": round(a_sum / n, 4), "ci95": wilson_ci95(a_sum, n),
                "total_tokens": arm_a["tokens"], "llm_time_s": round(arm_a["llm_time_s"], 2),
                "llm_calls": arm_a["calls"], "duplicate_retries": arm_a["duplicate_retries"],
            },
            "ArmB_FeedbackCatch_EarlyHOLD": {
                "solved": b_sum, "n": n, "rate": round(b_sum / n, 4), "ci95": wilson_ci95(b_sum, n),
                "total_tokens": arm_b["tokens"], "llm_time_s": round(arm_b["llm_time_s"], 2),
                "llm_calls": arm_b["calls"], "hold_triggered": arm_b["hold_triggered"],
                "guard_overhead_ms_total": round(arm_b["guard_time_ms"], 3),
                "token_savings_vs_ArmA_pct": round(100.0 * (1.0 - arm_b["tokens"] / max(1, arm_a["tokens"])), 2),
                "time_savings_vs_ArmA_pct": round(100.0 * (1.0 - arm_b["llm_time_s"] / max(1e-6, arm_a["llm_time_s"])), 2),
            },
            "ArmC_FeedbackCatch_OrthogonalHandoff": {
                "solved": c_sum, "n": n, "rate": round(c_sum / n, 4), "ci95": wilson_ci95(c_sum, n),
                "total_tokens": arm_c["tokens"], "llm_time_s": round(arm_c["llm_time_s"], 2),
                "llm_calls": arm_c["calls"], "handoffs": arm_c["handoffs"], "handoff_recovered": arm_c["handoff_recovered"],
                "token_savings_vs_ArmA_pct": round(100.0 * (1.0 - arm_c["tokens"] / max(1, arm_a["tokens"])), 2),
            },
        },
        "mcnemar": {
            "ArmC_vs_ArmA": exact_mcnemar(arm_c["solved_vec"], arm_a["solved_vec"]),
            "ArmB_vs_ArmA": exact_mcnemar(arm_b["solved_vec"], arm_a["solved_vec"]),
        },
        "per_task": per_task,
    }
    rep_path = out_dir / ("feedback_catch_mock_report.json" if args.mock else "feedback_catch_ollama_report.json")
    rep_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\n=== FEEDBACK-CATCH BENCHMARK COMPLETE -> {rep_path} ===", flush=True)
    print(json.dumps(report["arms"], indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
