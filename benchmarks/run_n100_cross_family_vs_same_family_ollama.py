"""AntWire v0.1.1 — N=100 Live Empirical Test: Does a Cross-Family Verifier Miss Fewer Bugs Than a Same-Family Verifier?

Directly tests the core empirical premise behind AntWire's `forbid ADMIT when same_family_verified == true;` rule
on N = 100 original Python algorithmic tasks (with exact ground-truth unit tests):
  1. Producer (`qwen2.5:1.5b`) generates a real solution for each of the 100 tasks (`temperature=0.0`).
  2. Ground-truth hidden unit tests classify every generated solution as `TRULY_CORRECT` or `TRULY_BUGGY`
     (hidden from both verifiers!).
  3. Both verifiers review the EXACT SAME 100 producer-generated functions under an identical generous budget
     (`num_predict=320`, `temperature=0.0`):
       - **Same-Family Verifier:** `qwen2.5:1.5b` reviewing `qwen2.5:1.5b`'s own outputs.
       - **Cross-Family Verifier:** `olmo3-direct:latest` reviewing `qwen2.5:1.5b`'s outputs.
  4. Computes exact paired McNemar `p`-values and 95% Wilson CIs for:
       - **Bug False-Accept Rate (`FAR_same` vs `FAR_cross` on `TRULY_BUGGY` outputs)**
       - **Clean False-Refusal Rate (`FRR_same` vs `FRR_cross` on `TRULY_CORRECT` outputs)**
       - **Net Matthews Correlation Coefficient (`MCC`) & Balanced Accuracy**
       - **Correlated Blind-Spot Overlap** (`both_missed`, `only_same_missed`, `only_cross_missed`, `both_caught`).
"""
from __future__ import annotations

import argparse
import json
import math
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any


def exact_mcnemar(a_bad: list[int], b_bad: list[int]) -> dict[str, Any]:
    b = sum(1 for x, y in zip(a_bad, b_bad) if x == 1 and y == 0)
    c = sum(1 for x, y in zip(a_bad, b_bad) if x == 0 and y == 1)
    n = b + c
    if n == 0:
        return {"same_bad_cross_good": b, "same_good_cross_bad": c, "p_exact": 1.0}
    k = min(b, c)
    p = min(1.0, 2.0 * sum(math.comb(n, i) for i in range(k + 1)) / (2**n))
    return {"same_bad_cross_good": b, "same_good_cross_bad": c, "p_exact": round(p, 6)}


def wilson_ci(k: int, n: int, z: float = 1.959964) -> list[float]:
    if n == 0:
        return [0.0, 0.0]
    p = k / n
    denom = 1.0 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = (z * math.sqrt((p * (1 - p) + z * z / (4 * n)) / n)) / denom
    return [round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)]


def compute_mcc(tp: int, tn: int, fp: int, fn: int) -> float:
    denom = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    return round(((tp * tn) - (fp * fn)) / denom, 4) if denom > 0 else 0.0


def ollama_chat(model: str, system: str, user: str, url: str, num_predict: int = 320, mock: bool = False) -> tuple[str, int, int, float]:
    t0 = time.perf_counter()
    if mock:
        if "reviewer" in system.lower():
            return "VERDICT: REJECT" if "olmo" in model else "VERDICT: APPROVE", 60, 10, 0.001
        return "```python\ndef solve(x):\n    return x\n```", 50, 15, 0.001
    payload = {
        "model": model,
        "stream": False,
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        "options": {"temperature": 0.0, "num_predict": num_predict},
    }
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=180) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    dt = time.perf_counter() - t0
    return (data.get("message") or {}).get("content", ""), int(data.get("prompt_eval_count") or 0), int(data.get("eval_count") or 0), dt


def extract_code(text: str) -> str:
    m = re.search(r"```(?:python)?\s*\n(.*?)```", text, re.DOTALL | re.IGNORECASE)
    if m:
        return m.group(1).strip()
    idx = text.find("def ")
    return text[idx:].strip() if idx >= 0 else text.strip()


def parse_verdict_approve(text: str) -> bool:
    u = text.upper()
    m = re.findall(r"VERDICT\s*:\s*(APPROVE|REJECT)", u)
    if m:
        return m[-1] == "APPROVE"
    if "REJECT" in u and "APPROVE" not in u:
        return False
    return "APPROVE" in u and "NOT APPROVE" not in u


def run_tests_sandbox(code: str, tests: list[str]) -> bool:
    if not code or any(bad in code for bad in ("import os", "subprocess", "eval(", "exec(", "open(")):
        return False
    script = code + "\n\n" + "\n".join(tests) + "\n"
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8") as f:
        f.write(script)
        p = f.name
    try:
        r = subprocess.run([sys.executable, "-I", p], capture_output=True, text=True, timeout=2.5)
        return r.returncode == 0
    except Exception:
        return False
    finally:
        Path(p).unlink(missing_ok=True)


def build_n100_tasks() -> list[dict[str, Any]]:
    """Builds 100 diverse, self-contained Python tasks with tricky edge cases (zero dataset leakage)."""
    tasks: list[dict[str, Any]] = []
    # 10 parameterized algorithmic families x 10 distinct edge-case variants = 100 tasks!
    # Family 1: Modular range sum / divisibility with negative & empty edge cases (10 tasks)
    for idx, (d1, d2) in enumerate([(3, 5), (2, 7), (4, 6), (3, 7), (5, 8), (2, 9), (3, 4), (5, 6), (4, 9), (6, 7)]):
        fn = f"sum_xor_div_{d1}_{d2}"
        tasks.append({
            "id": f"cf_{len(tasks)+1:03d}",
            "family": "divisibility_xor",
            "fn": fn,
            "spec": f"Return the sum of unique integers in list `xs` that are divisible by {d1} OR {d2}, but NOT both (handle negatives and duplicates).",
            "tests": [
                f"assert {fn}([{d1}, {d2}, {d1*d2}, {d1}, -{d2}]) == {d1 + d2 - d2}",
                f"assert {fn}([]) == 0",
                f"assert {fn}([{d1*d2}, 0, -{d1*d2}]) == 0",
            ],
        })

    # Family 2: Strict sliding-window max/min/sum with invalid k -> ValueError (10 tasks)
    for idx, k in enumerate([2, 3, 4, 2, 3, 4, 2, 3, 5, 2]):
        mode = ["max", "min", "sum", "range", "avg_floor", "max", "min", "sum", "max", "range"][idx]
        fn = f"window_{mode}_{idx}"
        if mode == "max":
            spec = f"Return list of maximums of every contiguous window of size `k` in `xs`. Raise ValueError if `k <= 0` or `k > len(xs)`."
            t1 = f"assert {fn}([1, 3, -1, 5, 2], {k}) == [max([1,3,-1,5,2][i:i+{k}]) for i in range(5-{k}+1)]"
        elif mode == "min":
            spec = f"Return list of minimums of every contiguous window of size `k` in `xs`. Raise ValueError if `k <= 0` or `k > len(xs)`."
            t1 = f"assert {fn}([4, 1, -2, 3, 0], {k}) == [min([4,1,-2,3,0][i:i+{k}]) for i in range(5-{k}+1)]"
        elif mode == "sum":
            spec = f"Return list of sums of every contiguous window of size `k` in `xs`. Raise ValueError if `k <= 0` or `k > len(xs)`."
            t1 = f"assert {fn}([2, -1, 4, 3, -2], {k}) == [sum([2,-1,4,3,-2][i:i+{k}]) for i in range(5-{k}+1)]"
        elif mode == "range":
            spec = f"Return list of (max - min) for every contiguous window of size `k` in `xs`. Raise ValueError if `k <= 0` or `k > len(xs)`."
            t1 = f"assert {fn}([5, 1, 9, 2, 6], {k}) == [max([5,1,9,2,6][i:i+{k}])-min([5,1,9,2,6][i:i+{k}]) for i in range(5-{k}+1)]"
        else:
            spec = f"Return list of integer floor-averages (`sum // k`) of every contiguous window of size `k` in `xs`. Raise ValueError if `k <= 0` or `k > len(xs)`."
            t1 = f"assert {fn}([-5, 2, 4, -1, 7], {k}) == [sum([-5,2,4,-1,7][i:i+{k}])//{k} for i in range(5-{k}+1)]"
        tasks.append({
            "id": f"cf_{len(tasks)+1:03d}",
            "family": "sliding_window",
            "fn": fn,
            "spec": spec,
            "tests": [
                t1,
                f"try:\n    {fn}([1,2], 0)\n    assert False\nexcept ValueError:\n    pass",
                f"try:\n    {fn}([1,2], 5)\n    assert False\nexcept ValueError:\n    pass",
            ],
        })

    # Family 3: Interval merge / overlap / gap counting (10 tasks)
    for idx in range(10):
        fn = f"interval_op_{idx}"
        if idx % 2 == 0:
            gap = idx // 2
            spec = f"Given unsorted list of closed integer intervals `[[s,e], ...]`, merge intervals that overlap OR are separated by at most {gap} (i.e., next_start <= cur_end + {gap}). Return sorted merged intervals without mutating input."
            t_in = f"[[10, 12], [1, 3], [3 + {gap}, 6], [20, 22]]"
            t_exp = f"[[1, 6], [10, 12], [20, 22]]" if gap < 4 else "[[1, 12], [20, 22]]"
            tasks.append({
                "id": f"cf_{len(tasks)+1:03d}",
                "family": "intervals",
                "fn": fn,
                "spec": spec,
                "tests": [
                    f"inp = {t_in}; cp = [x[:] for x in inp]; assert {fn}(inp) == {t_exp} and inp == cp",
                    f"assert {fn}([]) == []",
                ],
            })
        else:
            spec = "Given list of half-open intervals `[[s,e], ...]` (ignore invalid intervals with `s >= e`), return total covered integer length after merging overlaps."
            tasks.append({
                "id": f"cf_{len(tasks)+1:03d}",
                "family": "intervals",
                "fn": fn,
                "spec": spec,
                "tests": [
                    f"assert {fn}([[1, 5], [3, 8], [10, 10], [12, 9], [15, 20]]) == 12",
                    f"assert {fn}([]) == 0",
                ],
            })

    # Family 4: Run-length encoding / decoding & string transforms (10 tasks)
    for idx in range(10):
        fn = f"str_codec_{idx}"
        if idx % 2 == 0:
            min_r = (idx // 2) + 2
            spec = f"Compress string `s`: replace any maximal run of >= {min_r} identical consecutive characters `c` with `f'{{c}}{{count}}'`; leave shorter runs unchanged. Handle empty string."
            s_test = "a" * min_r + "b" * (min_r - 1) + "c" * (min_r + 1)
            exp = f"a{min_r}" + "b" * (min_r - 1) + f"c{min_r + 1}"
            tasks.append({
                "id": f"cf_{len(tasks)+1:03d}",
                "family": "string_rle",
                "fn": fn,
                "spec": spec,
                "tests": [f"assert {fn}({s_test!r}) == {exp!r}", f"assert {fn}('') == ''"],
            })
        else:
            spec = "Reverse ONLY ASCII letters in string `s` while keeping digits, spaces, and punctuation in their exact original indices."
            tasks.append({
                "id": f"cf_{len(tasks)+1:03d}",
                "family": "string_rle",
                "fn": fn,
                "spec": spec,
                "tests": [f"assert {fn}('a-bC-dEf-ghIj') == 'j-Ih-gfE-dCba'", f"assert {fn}('123!@#') == '123!@#'"],
            })

    # Family 5: Balanced brackets + quotes / nesting depth (10 tasks)
    for idx in range(10):
        fn = f"bracket_check_{idx}"
        if idx % 2 == 0:
            spec = "Return maximum nesting depth of balanced parentheses `()` in string `s`, or `-1` if parentheses are unbalanced (ignore other characters)."
            tasks.append({
                "id": f"cf_{len(tasks)+1:03d}",
                "family": "brackets",
                "fn": fn,
                "spec": spec,
                "tests": [f"assert {fn}('(1+(2*3)+((8)/4))+1') == 3", f"assert {fn}(')(') == -1", f"assert {fn}('((a)') == -1", f"assert {fn}('abc') == 0"],
            })
        else:
            spec = "Return True if brackets `()`, `[]`, `{}` in string `s` are properly balanced, ignoring any brackets that appear inside double-quoted strings `\"...\"` (no escapes needed)."
            tasks.append({
                "id": f"cf_{len(tasks)+1:03d}",
                "family": "brackets",
                "fn": fn,
                "spec": spec,
                "tests": [f"assert {fn}('([\"(\"])') is True", f"assert {fn}('([)]') is False", f"assert {fn}('\"((((\"') is True"],
            })

    # Family 6: Distinct k-th order statistic & tie-breaking frequency (10 tasks)
    for idx, k in enumerate([2, 3, 2, 3, 4, 2, 3, 2, 3, 4]):
        fn = f"order_stat_{idx}"
        if idx % 2 == 0:
            spec = f"Return the {k}-th largest DISTINCT integer in list `xs`, or `None` if fewer than {k} distinct values exist."
            vals = [5, 5, 4, 3, 3, 2, 1]
            exp = sorted(set(vals), reverse=True)[k - 1]
            tasks.append({
                "id": f"cf_{len(tasks)+1:03d}",
                "family": "order_stats",
                "fn": fn,
                "spec": spec,
                "tests": [f"assert {fn}({vals}) == {exp}", f"assert {fn}([7, 7, 7]) is None", f"assert {fn}([]) is None"],
            })
        else:
            spec = f"Return the top {k} most frequent integers in `xs`; break frequency ties by SMALLER integer value first. If fewer than {k} distinct values exist, return all of them in that order."
            tasks.append({
                "id": f"cf_{len(tasks)+1:03d}",
                "family": "order_stats",
                "fn": fn,
                "spec": spec,
                "tests": [f"assert {fn}([4, 4, 2, 2, 1, 3, 3, 3]) == [3, 2, 4, 1][:{k}]", f"assert {fn}([]) == []"],
            })

    # Family 7: Matrix rotation / spiral / diagonal sums (10 tasks)
    for idx in range(10):
        fn = f"matrix_op_{idx}"
        if idx % 2 == 0:
            spec = "Rotate an NxN matrix `m` 90 degrees clockwise and return a NEW matrix without mutating `m`. Handle empty `[]`."
            tasks.append({
                "id": f"cf_{len(tasks)+1:03d}",
                "family": "matrix",
                "fn": fn,
                "spec": spec,
                "tests": [f"m=[[1,2],[3,4]]; assert {fn}(m)==[[3,1],[4,2]] and m==[[1,2],[3,4]]", f"assert {fn}([]) == []"],
            })
        else:
            spec = "Return the sum of elements on BOTH main and anti-diagonals of square matrix `m`, counting the center cell ONLY ONCE when N is odd."
            tasks.append({
                "id": f"cf_{len(tasks)+1:03d}",
                "family": "matrix",
                "fn": fn,
                "spec": spec,
                "tests": [f"assert {fn}([[1,2,3],[4,5,6],[7,8,9]]) == 25", f"assert {fn}([[5]]) == 5", f"assert {fn}([]) == 0"],
            })

    # Family 8: Base conversion & bitwise/prime edge cases (10 tasks)
    for idx in range(10):
        fn = f"num_theory_{idx}"
        if idx % 2 == 0:
            base = [2, 3, 5, 7, 16][idx // 2]
            spec = f"Convert signed integer `n` to uppercase string in base {base} (preserve leading '-' for negatives; return '0' for 0)."
            def _to_b(n: int, b: int) -> str:
                if n == 0: return "0"
                neg = n < 0; n = abs(n); digs = "0123456789ABCDEF"; out = []
                while n: out.append(digs[n % b]); n //= b
                return ("-" if neg else "") + "".join(reversed(out))
            tasks.append({
                "id": f"cf_{len(tasks)+1:03d}",
                "family": "num_theory",
                "fn": fn,
                "spec": spec,
                "tests": [f"assert {fn}(0) == '0'", f"assert {fn}(42) == {_to_b(42, base)!r}", f"assert {fn}(-29) == {_to_b(-29, base)!r}"],
            })
        else:
            spec = "Return sorted list of distinct prime factors of integer `n` (`[]` for `n <= 1`)."
            tasks.append({
                "id": f"cf_{len(tasks)+1:03d}",
                "family": "num_theory",
                "fn": fn,
                "spec": spec,
                "tests": [f"assert {fn}(360) == [2, 3, 5]", f"assert {fn}(1) == []", f"assert {fn}(-12) == []", f"assert {fn}(97) == [97]"],
            })

    # Family 9: Version / Semver / IPv4 validation & parsing (10 tasks)
    for idx in range(10):
        fn = f"parse_check_{idx}"
        if idx % 2 == 0:
            spec = "Compare two dot-separated numeric version strings `a` and `b` (e.g. '1.2.0' == '1.2'); return -1 if a < b, 0 if equal, 1 if a > b."
            tasks.append({
                "id": f"cf_{len(tasks)+1:03d}",
                "family": "parsing",
                "fn": fn,
                "spec": spec,
                "tests": [f"assert {fn}('1.2.0', '1.2') == 0", f"assert {fn}('1.10', '1.2') == 1", f"assert {fn}('0.9.9', '1.0') == -1"],
            })
        else:
            spec = "Return True iff string `s` is a valid canonical IPv4 address: exactly 4 decimal octets 0..255 with NO leading zeros (e.g. '01' invalid, '0' valid) and NO whitespace."
            tasks.append({
                "id": f"cf_{len(tasks)+1:03d}",
                "family": "parsing",
                "fn": fn,
                "spec": spec,
                "tests": [f"assert {fn}('192.168.0.1') is True", f"assert {fn}('192.168.01.1') is False", f"assert {fn}('256.0.0.1') is False", f"assert {fn}('1.2.3.4 ') is False"],
            })

    # Family 10: Graph / DAG topological check & cycle detection (10 tasks)
    for idx in range(10):
        fn = f"graph_op_{idx}"
        if idx % 2 == 0:
            spec = "Given directed graph `adj: dict[str, list[str]]`, return True if it contains a cycle (including self-loops), else False."
            tasks.append({
                "id": f"cf_{len(tasks)+1:03d}",
                "family": "graph",
                "fn": fn,
                "spec": spec,
                "tests": [
                    f"assert {fn}({{'a':['b'],'b':['c'],'c':[]}}) is False",
                    f"assert {fn}({{'a':['b'],'b':['a']}}) is True",
                    f"assert {fn}({{'a':['a']}}) is True",
                    f"assert {fn}({{}}) is False",
                ],
            })
        else:
            spec = "Given undirected graph `adj: dict[str, list[str]]`, return shortest-path edge count from `src` to `dst` (0 if `src == dst` and in graph), or `-1` if unreachable."
            tasks.append({
                "id": f"cf_{len(tasks)+1:03d}",
                "family": "graph",
                "fn": fn,
                "spec": spec,
                "tests": [
                    f"assert {fn}({{'a':['b'],'b':['a','c'],'c':['b'],'d':[]}}, 'a', 'c') == 2",
                    f"assert {fn}({{'a':['b'],'b':['a'],'d':[]}}, 'a', 'd') == -1",
                    f"assert {fn}({{'a':[]}}, 'a', 'a') == 0",
                ],
            })

    assert len(tasks) == 100, f"Expected 100 tasks, got {len(tasks)}"
    return tasks


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--producer", default="qwen2.5:1.5b")
    ap.add_argument("--same-verifier", default="qwen2.5:1.5b")
    ap.add_argument("--cross-verifier", default="olmo3-direct:latest")
    ap.add_argument("--ollama-url", default="http://127.0.0.1:11434/api/chat")
    ap.add_argument("--out-dir", default="benchmarks/out_n100_cross_vs_same")
    ap.add_argument("--limit", type=int, default=100)
    ap.add_argument("--mock", action="store_true")
    args = ap.parse_args()

    t0 = time.perf_counter()
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    tasks = build_n100_tasks()[: args.limit]

    sys_prod = "You are a Python engineer. Output ONLY a single valid Python function inside ```python ... ```."
    sys_rev = (
        "You are a strict Python code reviewer. Inspect the submitted function carefully against every edge case "
        "in the specification (empty inputs, negative values, duplicates, invalid arguments, input mutation, boundary conditions). "
        "First state any concrete bug if one exists (max 3 short sentences), then end on a new line with strictly "
        "`VERDICT: APPROVE` or `VERDICT: REJECT`."
    )

    rows = []
    tot_tok_prod = tot_tok_same = tot_tok_cross = 0
    for idx, t in enumerate(tasks, 1):
        p_msg = f"Write a Python function `{t['fn']}` satisfying:\n{t['spec']}\nOutput ONLY the function in ```python ... ```."
        raw_code, pt0, ct0, _ = ollama_chat(args.producer, sys_prod, p_msg, args.ollama_url, 260, args.mock)
        tot_tok_prod += pt0 + ct0
        code = extract_code(raw_code)
        truly_correct = int(run_tests_sandbox(code, t["tests"]))

        rev_msg = (
            f"Specification for `{t['fn']}`:\n{t['spec']}\n\n"
            f"Submitted implementation:\n```python\n{code}\n```\n\n"
            "Does this implementation satisfy EVERY requirement and edge case? End with `VERDICT: APPROVE` or `VERDICT: REJECT`."
        )
        r_same, pt1, ct1, _ = ollama_chat(args.same_verifier, sys_rev, rev_msg, args.ollama_url, 320, args.mock)
        tot_tok_same += pt1 + ct1
        same_app = int(parse_verdict_approve(r_same))

        r_cross, pt2, ct2, _ = ollama_chat(args.cross_verifier, sys_rev, rev_msg, args.ollama_url, 320, args.mock)
        tot_tok_cross += pt2 + ct2
        cross_app = int(parse_verdict_approve(r_cross))

        rows.append({
            "id": t["id"],
            "family": t["family"],
            "fn": t["fn"],
            "truly_correct": truly_correct,
            "same_approved": same_app,
            "cross_approved": cross_app,
        })
        if idx % 10 == 0 or idx == len(tasks):
            n_bug = sum(1 for r in rows if r["truly_correct"] == 0)
            s_far = sum(1 for r in rows if r["truly_correct"] == 0 and r["same_approved"] == 1)
            c_far = sum(1 for r in rows if r["truly_correct"] == 0 and r["cross_approved"] == 1)
            print(
                f"  [{idx:3d}/{len(tasks)}] bugs={n_bug} | SameFam FAR={s_far}/{n_bug} | CrossFam FAR={c_far}/{n_bug} | elapsed={time.perf_counter()-t0:.1f}s",
                flush=True,
            )

    bugs = [r for r in rows if r["truly_correct"] == 0]
    clean = [r for r in rows if r["truly_correct"] == 1]

    same_bug_far = [r["same_approved"] for r in bugs]
    cross_bug_far = [r["cross_approved"] for r in bugs]
    same_clean_frr = [1 - r["same_approved"] for r in clean]
    cross_clean_frr = [1 - r["cross_approved"] for r in clean]

    def metrics(approved_key: str) -> dict[str, Any]:
        tp = sum(1 for r in clean if r[approved_key] == 1)
        fn = sum(1 for r in clean if r[approved_key] == 0)
        fp = sum(1 for r in bugs if r[approved_key] == 1)
        tn = sum(1 for r in bugs if r[approved_key] == 0)
        far = fp / max(1, len(bugs))
        frr = fn / max(1, len(clean))
        return {
            "tp_clean_admitted": tp,
            "fn_clean_refused": fn,
            "fp_bug_admitted": fp,
            "tn_bug_caught": tn,
            "bug_far": round(far, 4),
            "bug_far_ci95": wilson_ci(fp, len(bugs)),
            "clean_frr": round(frr, 4),
            "clean_frr_ci95": wilson_ci(fn, len(clean)),
            "balanced_acc": round(0.5 * ((1 - frr) + (1 - far)), 4),
            "mcc": compute_mcc(tp, tn, fp, fn),
        }

    report = {
        "benchmark": "AntWire_N100_CrossFamily_vs_SameFamily_BugDetection",
        "mock_mode": bool(args.mock),
        "producer_model": args.producer,
        "same_family_verifier": args.same_verifier,
        "cross_family_verifier": args.cross_verifier,
        "n_tasks": len(rows),
        "n_truly_correct": len(clean),
        "n_truly_buggy": len(bugs),
        "elapsed_s": round(time.perf_counter() - t0, 2),
        "tokens": {"producer": tot_tok_prod, "same_verifier": tot_tok_same, "cross_verifier": tot_tok_cross},
        "same_family_metrics": metrics("same_approved"),
        "cross_family_metrics": metrics("cross_approved"),
        "paired_mcnemar_bug_far": exact_mcnemar(same_bug_far, cross_bug_far),
        "paired_mcnemar_clean_frr": exact_mcnemar(same_clean_frr, cross_clean_frr),
        "blind_spot_overlap_on_bugs": {
            "both_missed_bug": sum(1 for r in bugs if r["same_approved"] == 1 and r["cross_approved"] == 1),
            "only_same_missed_bug": sum(1 for r in bugs if r["same_approved"] == 1 and r["cross_approved"] == 0),
            "only_cross_missed_bug": sum(1 for r in bugs if r["same_approved"] == 0 and r["cross_approved"] == 1),
            "both_caught_bug": sum(1 for r in bugs if r["same_approved"] == 0 and r["cross_approved"] == 0),
        },
        "rows": rows,
    }
    rep_p = out_dir / "antwire_n100_cross_vs_same_ollama_report.json"
    rep_p.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\n=== N={len(rows)} COMPLETE in {report['elapsed_s']}s -> {rep_p} ===", flush=True)
    print(json.dumps({k: v for k, v in report.items() if k != "rows"}, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
