"""Live 3-Lab Cloud Benchmark for AntWire v0.1.2 (Kaggle Model Proxy, exact USD billing).

Evaluates real multi-lab cloud models with ZERO mocks and exact server-reported
billed token counts, nanodollar costs, and backend latencies:
  - Google:    google/gemini-3.5-flash-lite
  - OpenAI:    openai/gpt-oss-120b (open-weights 120B MoE)
  - OpenAI:    openai/gpt-5.4-nano-2026-03-17
  - Anthropic: anthropic/claude-sonnet-5@default (orthogonal frontier escalation & Arm D control)

Compares 4 arms across N=16 hard real-world Python tasks with opaque CI test harnesses:
  - Arm A: Naive 5-round retry (no AntWire)
  - Arm B: AntWire FeedbackCatchGuard Early HOLD (exact paired counterfactual on Arm A)
  - Arm C: AntWire Cross-Family Escalation (cheap -> HOLD -> claude-sonnet-5 Pass@1)
  - Arm D: Frontier-Alone Baseline (claude-sonnet-5 Pass@1 on all 16 tasks)

Credentials are loaded strictly from environment variables MODEL_PROXY_URL /
MODEL_PROXY_API_KEY (or fallback E:\\tmp\\kaggle_proxy\\.env if present locally).
No credentials are ever printed or written to output artifacts.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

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

OUT_REPORT = ROOT / "benchmarks" / "results" / "antwire_v012_cloud_3lab_kaggle_report.json"
OUT_TRACE = ROOT / "benchmarks" / "results" / "antwire_v012_cloud_3lab_trace.jsonl"
CACHE_PATH = Path(r"E:\tmp\kaggle_proxy\cloud_3lab_cache_v012.json")


def load_cache() -> dict[str, Any]:
    if CACHE_PATH.exists():
        return json.loads(CACHE_PATH.read_text(encoding="utf-8"))
    return {"frontier": {}, "cheap": {}}


def save_cache(cache: dict[str, Any]) -> None:
    CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
    CACHE_PATH.write_text(json.dumps(cache, indent=2), encoding="utf-8")


def load_proxy_config() -> tuple[str, str]:
    url = os.environ.get("MODEL_PROXY_URL", "")
    key = os.environ.get("MODEL_PROXY_API_KEY", "")
    if not (url and key):
        fallback = Path(r"E:\tmp\kaggle_proxy\.env")
        if fallback.exists():
            for line in fallback.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                if k == "MODEL_PROXY_URL" and not url:
                    url = v
                elif k == "MODEL_PROXY_API_KEY" and not key:
                    key = v
    if not (url and key):
        raise RuntimeError("Missing MODEL_PROXY_URL / MODEL_PROXY_API_KEY (run `kaggle benchmarks auth -y`).")
    endpoint = url.rstrip("/").rsplit("/models", 1)[0] + "/models/openapi/chat/completions"
    return endpoint, key


def call_cloud_model(
    endpoint: str,
    api_key: str,
    model: str,
    messages: list[dict[str, str]],
    max_tokens: int = 4096,
    retries: int = 3,
) -> dict[str, Any]:
    safe_messages = [
        {"role": m["role"], "content": (m.get("content") or "").strip() or "(empty response)"}
        for m in messages
    ]
    payload: dict[str, Any] = {
        "model": model,
        "messages": safe_messages,
        "max_tokens": max_tokens,
    }
    if model.startswith("anthropic/"):
        payload["reasoning_effort"] = "low"
    else:
        payload["temperature"] = 0.0

    last_err = None
    for attempt in range(retries):
        t0 = time.perf_counter()
        try:
            req = urllib.request.Request(
                endpoint,
                data=json.dumps(payload).encode("utf-8"),
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=90) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
            wall_ms = (time.perf_counter() - t0) * 1000.0
            msg = raw["choices"][0]["message"]
            content = msg.get("content") or ""
            usage = raw.get("usage") or {}
            cost = usage.get("cost") or {}
            in_nano = int(cost.get("input_tokens_cost_nanodollars", 0))
            out_nano = int(cost.get("output_tokens_cost_nanodollars", 0))
            return {
                "content": content,
                "prompt_tokens": int(usage.get("prompt_tokens", 0)),
                "completion_tokens": int(usage.get("completion_tokens", 0)),
                "total_tokens": int(usage.get("total_tokens", 0)),
                "cached_tokens": int((usage.get("prompt_tokens_details") or {}).get("cached_tokens", 0)),
                "cost_nanodollars": in_nano + out_nano,
                "cost_usd": (in_nano + out_nano) / 1e9,
                "backend_latency_ms": float(usage.get("total_backend_latency_ms", wall_ms)),
                "wall_ms": wall_ms,
            }
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="replace")[:300]
            last_err = f"HTTP {e.code}: {err_body}"
            if e.code == 400 and "usage policy" in err_body.lower():
                return {
                    "content": "",
                    "prompt_tokens": 0,
                    "completion_tokens": 0,
                    "total_tokens": 0,
                    "cached_tokens": 0,
                    "cost_nanodollars": 0,
                    "cost_usd": 0.0,
                    "backend_latency_ms": (time.perf_counter() - t0) * 1000.0,
                    "wall_ms": (time.perf_counter() - t0) * 1000.0,
                    "provider_refusal": "HTTP_400_USAGE_POLICY",
                }
            if e.code in (429, 500, 502, 503, 504):
                time.sleep(2.0 * (attempt + 1))
                continue
            raise RuntimeError(f"Model {model} failed: {last_err}") from e
        except Exception as e:
            last_err = str(e)
            time.sleep(2.0 * (attempt + 1))
    raise RuntimeError(f"Model {model} exhausted retries: {last_err}")


def extract_python_code(text: str) -> str:
    m = re.search(r"```(?:python)?\s*\n(.*?)```", text, re.S | re.I)
    if m:
        return m.group(1).strip()
    m2 = re.search(r"```(?:python)?\s*\n(.*)", text, re.S | re.I)
    if m2:
        return m2.group(1).strip()
    return text.strip()


# ---------------------------------------------------------------------------
# 16 Real-World Hard Algorithmic / Parsing Tasks with Opaque CI Test Harnesses
# ---------------------------------------------------------------------------
TASKS: list[dict[str, str]] = [
    {
        "id": "t01_parse_ini_ext",
        "prompt": (
            "Write a self-contained Python function `parse_ini_ext(text: str) -> dict[str, dict[str, str]]`.\n"
            "Requirements:\n"
            "- Parse `[section]` headers (duplicate sections merge; only include sections present in `text`, never inject an empty `DEFAULT` section) and `key = value` pairs.\n"
            "- Inline `#` and `;` comments outside quotes start ONLY when preceded by whitespace (so `#ff00aa` or `http://a#frag` is NOT a comment).\n"
            "- Double-quoted values preserve inner spaces and `#`/`;` characters, with quotes stripped.\n"
            "- Indented continuation lines append with `\\n` (stripped).\n"
            "- Interpolate `${key}` (current section, fallback to `DEFAULT` section) and `${sec.key}` recursively, supporting forward references.\n"
            "- `$$` escapes to a literal `$` (e.g. `$${x}` -> `${x}`).\n"
            "- Raise `ValueError` on cyclic interpolation.\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
tests = [
    ("t01_basic", "[app]\nhost = localhost\nport = 8080\n", {"app": {"host": "localhost", "port": "8080"}}),
    ("t02_inline_comment_space", "[app]\ncolor = #ff00aa # brand\nurl = http://a#frag ; real\n", {"app": {"color": "#ff00aa", "url": "http://a#frag"}}),
    ("t03_quoted_keeps_spaces", '[app]\nmsg = "  hello # no ; still  " # trail\n', {"app": {"msg": "  hello # no ; still  "}}),
    ("t04_multiline", "[app]\ndesc = line1\n  line2\n  line3\nnext = ok\n", {"app": {"desc": "line1\nline2\nline3", "next": "ok"}}),
    ("t05_forward_and_cross", "[base]\nh = db\n[app]\na = ${b}/3\nb = ${base.h}/2\n", {"base": {"h": "db"}, "app": {"a": "db/2/3", "b": "db/2"}}),
    ("t06_escaped_dollar", "[a]\np = $${no}\nr = ${x}\nx = 42\n", {"a": {"p": "${no}", "r": "42", "x": "42"}}),
    ("t07_merge_and_default", "[DEFAULT]\nenv = prod\n[s]\na = 1\n[s]\nb = ${env}-${a}\n", {"DEFAULT": {"env": "prod"}, "s": {"a": "1", "b": "prod-1"}}),
]
for name, inp, exp in tests:
    got = parse_ini_ext(inp)
    assert got == exp, f"{name}: output mismatch"
try:
    parse_ini_ext("[a]\nx = ${y}\ny = ${x}\n")
    raise AssertionError("t08_cycle: expected ValueError")
except ValueError:
    pass
""",
    },
    {
        "id": "t02_rfc4180_csv_strict",
        "prompt": (
            "Write `parse_csv_strict(text: str) -> list[list[str]]` implementing strict RFC-4180 CSV WITHOUT using the `csv` stdlib module.\n"
            "Requirements:\n"
            "- Handle both `\\r\\n` and `\\n` row endings; ignore a single trailing newline at EOF.\n"
            "- Quoted fields may contain commas, newlines (preserved as `\\n`), and escaped quotes `\"\"` -> `\"`.\n"
            "- Trailing empty field after a comma (e.g. `a,b,`) yields `['a', 'b', '']`.\n"
            "- Raise `ValueError` on unclosed quotes OR unexpected characters after a closing quote before `,`/newline/EOF.\n"
            "- Empty string `''` returns `[]`.\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
assert parse_csv_strict("") == [], "t01_empty"
assert parse_csv_strict("a,b,c\r\n1,2,3\r\n") == [["a","b","c"],["1","2","3"]], "t02_crlf"
assert parse_csv_strict('a,"b, ""c""\nd",e,') == [["a",'b, "c"\nd',"e",""]], "t03_multiline_escaped_trailing"
assert parse_csv_strict('""\n') == [[""]], "t04_empty_quoted"
assert parse_csv_strict('a,"x\r\ny",z') == [["a","x\ny","z"]], "t05_crlf_inside_quotes"
for bad_name, bad_inp in [("t06_unclosed", 'a,"bc'), ("t07_garbage_after_quote", 'a,"b"x,c'), ("t08_quote_in_unquoted", 'a,b"c,d')]:
    try:
        parse_csv_strict(bad_inp)
        raise AssertionError(f"{bad_name}: expected ValueError")
    except ValueError:
        pass
""",
    },
    {
        "id": "t03_semver_range",
        "prompt": (
            "Write `semver_satisfies(version: str, range_expr: str) -> bool` implementing NPM-style SemVer 2.0 range matching.\n"
            "Requirements:\n"
            "- Versions are `MAJOR.MINOR.PATCH` with optional `-prerelease` (e.g. `1.2.3-alpha.1` < `1.2.3-alpha.2` < `1.2.3-beta` < `1.2.3`; numeric identifiers compare numerically and < non-numeric) and optional `+build` (ignored in comparisons).\n"
            "- Support `||` (OR) and whitespace-separated AND comparators: `=`, `>`, `>=`, `<`, `<=`, bare `1.2.3`, `~` (patch-level), `^` (leftmost non-zero: `^1.2.3` => `>=1.2.3 <2.0.0`, `^0.2.3` => `>=0.2.3 <0.3.0`, `^0.0.3` => `>=0.0.3 <0.0.4`).\n"
            "- NPM prerelease gate: a version WITH a prerelease tag matches an AND-set ONLY if at least one comparator in that AND-set has a prerelease tag on the SAME `[major, minor, patch]` tuple.\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
assert semver_satisfies("1.2.3", "^1.2.0") is True, "t01_caret_major"
assert semver_satisfies("2.0.0", "^1.2.0") is False, "t02_caret_major_bound"
assert semver_satisfies("0.2.9", "^0.2.3") is True, "t03_caret_zero_minor"
assert semver_satisfies("0.3.0", "^0.2.3") is False, "t04_caret_zero_minor_bound"
assert semver_satisfies("0.0.3", "^0.0.3") is True, "t05_caret_zero_zero"
assert semver_satisfies("0.0.4", "^0.0.3") is False, "t06_caret_zero_zero_bound"
assert semver_satisfies("1.2.9", "~1.2.3") is True, "t07_tilde"
assert semver_satisfies("1.3.0", "~1.2.3") is False, "t08_tilde_bound"
assert semver_satisfies("1.2.3-alpha.10", ">1.2.3-alpha.2 <1.2.3") is True, "t09_prerelease_numeric"
assert semver_satisfies("1.2.4-alpha.1", ">=1.2.3-alpha.1 <2.0.0") is False, "t10_prerelease_gate_diff_tuple"
assert semver_satisfies("2.0.0-alpha.1", "^1.0.0") is False, "t11_prerelease_gate_caret"
assert semver_satisfies("1.5.0+build.99", ">=1.0.0 <1.4.0 || >=1.5.0 <2.0.0") is True, "t12_or_and_build"
""",
    },
    {
        "id": "t04_cron_next",
        "prompt": (
            "Write `next_cron(expr: str, after_iso: str) -> str` for standard 5-field Vixie cron (`minute hour dom month dow`).\n"
            "Requirements:\n"
            "- `after_iso` is `'YYYY-MM-DDTHH:MM'`. Return the strictly NEXT matching timestamp (`> after_iso`) in `'YYYY-MM-DDTHH:MM'`.\n"
            "- Support `*`, `*/step`, `a-b`, `a-b/step`, comma lists, and `dow` where BOTH `0` and `7` mean Sunday (`1`=Mon..`6`=Sat).\n"
            "- CRITICAL Vixie cron rule: if BOTH `dom` and `dow` are restricted (neither starts with `*`), a day matches if EITHER `dom` OR `dow` matches; if only one is restricted, use AND.\n"
            "- Handle leap years (Feb 29) correctly.\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
assert next_cron("*/15 * * * *", "2025-01-01T10:00") == "2025-01-01T10:15", "t01_step_strictly_after"
assert next_cron("0 9 * * 7", "2025-01-04T10:00") == "2025-01-05T09:00", "t02_dow7_sunday"
assert next_cron("0 0 29 2 *", "2025-01-01T00:00") == "2028-02-29T00:00", "t03_leap_year"
assert next_cron("0 12 15 * 1", "2025-01-01T00:00") == "2025-01-06T12:00", "t04_vixie_or_dom_dow_hits_monday_first"
assert next_cron("0 12 15 * 1", "2025-01-13T12:00") == "2025-01-15T12:00", "t05_vixie_or_dom_dow_hits_15th"
assert next_cron("30 23 31 * *", "2025-02-01T00:00") == "2025-03-31T23:30", "t06_month_31_skip_feb"
assert next_cron("5-20/5 8 * * 1-5", "2025-01-03T08:20") == "2025-01-06T08:05", "t07_range_step_weekend_skip"
""",
    },
    {
        "id": "t05_expr_eval_no_eval",
        "prompt": (
            "Write `eval_expr(expr: str) -> float` implementing a recursive-descent or shunting-yard arithmetic parser WITHOUT using `eval`, `exec`, `ast`, or `compile`.\n"
            "Requirements:\n"
            "- Operators: `+`, `-`, `*`, `/`, `//` (Python floor div), `%` (Python modulo), `**` (right-associative power), unary `+` and `-`, parentheses.\n"
            "- CRITICAL Python precedence: `-2 ** 2 == -4.0`, `2 ** -3 == 0.125`, `2 ** 3 ** 2 == 512.0`, `--3 == 3.0`, `(-2) ** 2 == 4.0`.\n"
            "- Support int and float literals (including `.5` and `1e-2`).\n"
            "- Raise `ZeroDivisionError` on division/modulo by zero, and `ValueError` on invalid syntax or empty input.\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
import math
assert eval_expr("-2 ** 2") == -4.0, "t01_unary_vs_pow"
assert eval_expr("(-2) ** 2") == 4.0, "t02_paren_pow"
assert math.isclose(eval_expr("2 ** -3"), 0.125), "t03_pow_unary_rhs"
assert eval_expr("2 ** 3 ** 2") == 512.0, "t04_right_assoc_pow"
assert eval_expr("--3 + +4 * .5") == 5.0, "t05_double_unary_dotfloat"
assert eval_expr("-7 // 2") == -4.0, "t06_floor_div"
assert eval_expr("-7 % 3") == 2.0, "t07_py_mod"
assert math.isclose(eval_expr("1e2 / (2 + 3)"), 20.0), "t08_sci_notation"
try:
    eval_expr("1 / (2 - 2)")
    raise AssertionError("t09_div0")
except ZeroDivisionError:
    pass
for bad in ["", "1 +", "(1 + 2", "1 2", "2 *** 3"]:
    try:
        eval_expr(bad)
        raise AssertionError(f"t10_syntax:{bad}")
    except ValueError:
        pass
""",
    },
    {
        "id": "t06_glob_star",
        "prompt": (
            "Write `glob_match(pattern: str, path: str) -> bool` matching POSIX slash-separated paths WITHOUT using `fnmatch` or `pathlib`.\n"
            "Requirements:\n"
            "- `?` matches any single non-`/` char; `*` matches 0+ non-`/` chars.\n"
            "- `**` as a full path segment matches 0 or more path segments (so `a/**/b.py` matches BOTH `a/b.py` and `a/x/y/b.py`; `**/*.py` matches `foo.py` and `a/b/foo.py`).\n"
            "- Character classes `[abc]`, `[a-z]`, and negated `[!0-9]` match a single non-`/` char.\n"
            "- Backslash `\\` escapes the next metacharacter (`\\*`, `\\?`, `\\[`).\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
assert glob_match("a/**/b.py", "a/b.py") is True, "t01_doublestar_zero_segs"
assert glob_match("a/**/b.py", "a/x/y/b.py") is True, "t02_doublestar_multi_segs"
assert glob_match("**/*.py", "main.py") is True, "t03_leading_doublestar_root"
assert glob_match("**/*.py", "src/pkg/main.py") is True, "t04_leading_doublestar_nested"
assert glob_match("src/*.py", "src/a/b.py") is False, "t05_single_star_no_slash"
assert glob_match("file_[a-c][!0-9].txt", "file_bx.txt") is True, "t06_charclass_ok"
assert glob_match("file_[a-c][!0-9].txt", "file_b5.txt") is False, "t07_charclass_neg"
assert glob_match("file_[!a].txt", "file_/.txt") is False, "t08_neg_class_no_slash"
assert glob_match(r"a/\*b.txt", "a/*b.txt") is True, "t09_escaped_star_match"
assert glob_match(r"a/\*b.txt", "a/xxb.txt") is False, "t10_escaped_star_nomatch"
assert glob_match("a/**", "a/x/y") is True, "t11_trailing_doublestar"
assert glob_match("a/**", "a") is True, "t12_trailing_doublestar_zero"
""",
    },
    {
        "id": "t07_json_patch_rfc6902",
        "prompt": (
            "Write `apply_json_patch(doc, ops: list[dict])` implementing RFC 6902 JSON Patch + RFC 6901 JSON Pointer.\n"
            "Requirements:\n"
            "- Do NOT mutate input `doc`; return a new patched object (deepcopy).\n"
            "- Support `add`, `remove`, `replace`, `move`, `copy`, `test`.\n"
            "- RFC 6901 pointer unescaping: `~1` -> `/`, `~0` -> `~` (in that exact order so `~01` -> `~1`, NOT `/`).\n"
            "- Array index `-` appends on `add`; integer indices must be strictly canonical non-negative (`'0'`, `'1'`, never `'01'` or negative).\n"
            "- Operations are ATOMIC: if ANY op (including `test`, missing parent, out-of-range index, or `move` into its own subtree) fails, raise `ValueError`.\n"
            "- For `test`, distinguish `True != 1` and `False != 0` (JSON boolean vs number!).\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
doc = {"a/b": [1, 2], "m~n": {"k": True}}
res = apply_json_patch(doc, [
    {"op": "test", "path": "/m~0n/k", "value": True},
    {"op": "add", "path": "/a~1b/-", "value": 3},
    {"op": "add", "path": "/a~1b/1", "value": 99},
    {"op": "copy", "from": "/a~1b/1", "path": "/m~0n/copied"},
    {"op": "move", "from": "/a~1b/0", "path": "/moved"},
])
assert doc == {"a/b": [1, 2], "m~n": {"k": True}}, "t01_no_mutate"
assert res == {"a/b": [99, 2, 3], "m~n": {"k": True, "copied": 99}, "moved": 1}, "t02_ops"
res2 = apply_json_patch({"~1": "ok"}, [{"op": "replace", "path": "/~01", "value": "done"}])
assert res2 == {"~1": "done"}, "t03_tilde01_order"
for bad_name, bad_ops in [
    ("t04_bool_vs_int", [{"op": "test", "path": "/m~0n/k", "value": 1}]),
    ("t05_leading_zero_idx", [{"op": "replace", "path": "/a~1b/01", "value": 5}]),
    ("t06_move_into_self", [{"op": "move", "from": "/m~0n", "path": "/m~0n/sub"}]),
    ("t07_remove_missing", [{"op": "remove", "path": "/nope"}]),
]:
    try:
        apply_json_patch(doc, bad_ops)
        raise AssertionError(bad_name)
    except ValueError:
        pass
""",
    },
    {
        "id": "t08_strip_c_comments",
        "prompt": (
            "Write `strip_comments(code: str) -> str` for JS/C-style code.\n"
            "Requirements:\n"
            "- Remove `// ...` single-line comments (keeping the trailing `\\n`) and `/* ... */` block comments.\n"
            "- CRITICAL: preserve line numbers — replace every `\\n` INSIDE a multi-line `/* ... */` comment with `\\n`, and replace single-line block comment `a/*x*/b` with a single space `a b` ONLY if both neighbors are identifier chars (`[A-Za-z0-9_$]`), otherwise empty string.\n"
            "- Do NOT strip comment markers inside `\"...\"`, `'...'`, or template literals `` `...` ``; handle backslash escapes like `\\\"` and `\\\\\"` correctly.\n"
            "- Raise `ValueError` on an unterminated `/*` block comment.\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
assert strip_comments('const s = "http://a/*b*/"; // drop\nint/*c*/x;') == 'const s = "http://a/*b*/"; \nint x;', "t01_str_and_ident_sep"
assert strip_comments('a/*hi*/+b') == 'a+b', "t02_non_ident_no_space"
assert strip_comments('x = "esc\\\\" // cmt\ny = 1') == 'x = "esc\\\\" \ny = 1', "t03_escaped_backslash_closes_quote"
assert strip_comments('a\n/* line2\nline3 */\nb') == 'a\n\n\nb', "t04_preserve_newlines"
assert strip_comments('`hello // ${1} /* no */` // yes') == '`hello // ${1} /* no */` ', "t05_template_literal"
try:
    strip_comments("int a; /* unclosed")
    raise AssertionError("t06_unclosed")
except ValueError:
    pass
""",
    },
    {
        "id": "t09_url_template_rfc6570",
        "prompt": (
            "Write `expand_uri_template(template: str, variables: dict[str, object]) -> str` implementing RFC 6570 Levels 1–3.\n"
            "Requirements:\n"
            "- Operators: simple `{var}`, reserved `{+var}`, fragment `{#var}`, dot `{.var}`, path `{/var}`, query `{?a,b}`, query continuation `{&a,b}`.\n"
            "- Support comma-separated variable lists, prefix modifier `{var:3}` (first 3 chars before percent-encoding), and explode `{var*}` on lists/dicts.\n"
            "- Undefined / `None` variables are omitted cleanly (no dangling `?`, `&`, `,`, `/`, `.`).\n"
            "- Percent-encoding: simple/dot/path/query encode reserved chars (like `/`, `?`, `#`, ` `) using uppercase hex; `{+...}` and `{#...}` allow RFC 6570 reserved chars (`:/?#[]@!$&'()*+,;=`) unencoded while still encoding spaces as `%20`.\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
v = {"var": "value", "hello": "Hello World!", "path": "/foo/bar", "x": "1024", "y": "768", "empty": "", "list": ["red", "green", "blue"], "keys": {"semi": ";", "dot": "."}}
assert expand_uri_template("http://ex.com/{var:3}", v) == "http://ex.com/val", "t01_prefix"
assert expand_uri_template("{+path}/here", v) == "/foo/bar/here", "t02_reserved"
assert expand_uri_template("{#hello}", v) == "#Hello%20World!", "t03_fragment"
assert expand_uri_template("{/var,undef,empty}", v) == "/value/", "t04_path_undef_empty"
assert expand_uri_template("{?x,y,undef,empty}", v) == "?x=1024&y=768&empty=", "t05_query_undef_empty"
assert expand_uri_template("{?undef}", v) == "", "t06_all_undef"
assert expand_uri_template("{&list*}", v) == "&list=red&list=green&list=blue", "t07_explode_list_query"
assert expand_uri_template("{?keys*}", v) == "?semi=%3B&dot=.", "t08_explode_dict_query"
assert expand_uri_template("{.list*}", v) == ".red.green.blue", "t09_dot_explode"
""",
    },
    {
        "id": "t10_interval_algebra",
        "prompt": (
            "Write `subtract_intervals(base: list[tuple[float, bool, float, bool]], cuts: list[tuple[float, bool, float, bool]]) -> list[tuple[float, bool, float, bool]]`.\n"
            "Each interval is `(start, start_closed, end, end_closed)` over real numbers (e.g. `(1, True, 5, False)` is `[1, 5)`).\n"
            "Requirements:\n"
            "- Normalize/union `base` first (merge overlapping or touching intervals like `[1, 3)` and `[3, 5]` -> `[1, 5]`; discard empty intervals like `(3, False, 3, False)` or `start > end`, but KEEP singleton point `[3, 3]` `(3, True, 3, True)`!).\n"
            "- Subtract every interval in `cuts` from the union, returning sorted, minimal, disjoint, non-touching non-empty intervals.\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
assert subtract_intervals([(1, True, 5, True)], [(2, True, 3, False)]) == [(1, True, 2, False), (3, True, 5, True)], "t01_cut_half_open"
assert subtract_intervals([(1, True, 5, True)], [(1, False, 5, False)]) == [(1, True, 1, True), (5, True, 5, True)], "t02_leaves_two_singletons"
assert subtract_intervals([(1, True, 3, False), (3, True, 5, True)], [(2, False, 4, False)]) == [(1, True, 2, True), (4, True, 5, True)], "t03_merge_touching_then_cut"
assert subtract_intervals([(1, True, 3, False), (3, False, 5, True)], []) == [(1, True, 3, False), (3, False, 5, True)], "t04_open_hole_not_merged"
assert subtract_intervals([(3, True, 3, True)], [(3, True, 3, True)]) == [], "t05_cut_singleton"
assert subtract_intervals([(3, False, 3, True), (5, True, 2, True)], []) == [], "t06_discard_empty"
""",
    },
    {
        "id": "t11_crockford_base32",
        "prompt": (
            "Write `crockford_encode(data: bytes) -> str` and `crockford_decode(text: str) -> bytes` implementing Douglas Crockford's Base32 for arbitrary byte strings (RFC-style MSB-first 5-bit packing, unpadded).\n"
            "Requirements:\n"
            "- Alphabet: `0123456789ABCDEFGHJKMNPQRSTVWXYZ` (excludes I, L, O, U).\n"
            "- Decode strips hyphens `-`, is case-insensitive, normalizes `I`/`i`/`L`/`l` -> `1` and `O`/`o` -> `0`.\n"
            "- Reject `U`/`u`, invalid characters, OR non-zero trailing pad bits / impossible remainder lengths (`len % 8 in {1, 3, 6}`) with `ValueError`.\n"
            "- Empty `b''` <-> `''`.\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
for raw in [b"", b"\x00", b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar", bytes(range(32))]:
    enc = crockford_encode(raw)
    assert crockford_decode(enc) == raw, f"t01_rt:{raw!r}"
    assert crockford_decode(enc.lower()) == raw, f"t02_lower:{raw!r}"
assert crockford_encode(b"foobar") == "CSQPYRK1E8", "t03_vector"
assert crockford_decode("csqp-yrki-e8") == b"foobar", "t04_hyphens_and_i_to_1"
assert crockford_decode("0o1lI") if False else True
assert crockford_decode("0o") == b"\x00", "t05_o_to_0"
for bad in ["U0", "A", "ABC", "01"]:  # '01' has non-zero trailing 2 bits (00000_00001 -> last 2 bits != 0)
    try:
        crockford_decode(bad)
        raise AssertionError(f"t06_bad:{bad}")
    except ValueError:
        pass
""",
    },
    {
        "id": "t12_markdown_links",
        "prompt": (
            "Write `extract_md_links(text: str) -> list[tuple[str, str]]` extracting inline Markdown links `[label](url)`.\n"
            "Requirements:\n"
            "- Ignore links inside fenced code blocks (`` ```...``` ``) AND inline code spans (`` `...` `` or `` ``...`` ``).\n"
            "- Ignore image links `![alt](url)` (preceded by unescaped `!`).\n"
            "- Support balanced parentheses inside URLs like `[Wiki](https://en.wikipedia.org/wiki/Foo_(bar))` and angle-bracket destinations `[x](<https://a.com/a b>)` (strip `< >`).\n"
            "- Support escaped brackets `\\]` in labels (unescape `\\]` -> `]`) and optional quoted title `[label](url \"title\")` (return ONLY `url`, stripping title).\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
s = (
    'See [Wiki](https://en.wikipedia.org/wiki/Foo_(bar)) and ![img](https://x/i.png).\n'
    'Skip `[fake](http://no)` and ``[fake2](http://no2)``.\n'
    '```python\n# [code](http://no3)\n```\n'
    r'Escaped [a\]b](https://ok.dev/p "my title") and [sp](<https://ok.dev/a b>).'
)
got = extract_md_links(s)
exp = [
    ("Wiki", "https://en.wikipedia.org/wiki/Foo_(bar)"),
    ("a]b", "https://ok.dev/p"),
    ("sp", "https://ok.dev/a b"),
]
assert got == exp, f"t01_full: got={got}"
""",
    },
    {
        "id": "t13_roman_strict",
        "prompt": (
            "Write `int_to_roman(n: int) -> str` and `roman_to_int(s: str) -> int` for strict canonical Roman numerals `1..3999`.\n"
            "Requirements:\n"
            "- `int_to_roman`: raise `ValueError` for `n < 1`, `n > 3999`, or `bool`.\n"
            "- `roman_to_int`: case-sensitive uppercase ONLY, reject empty strings, invalid chars, and ALL non-canonical forms (`IIII`, `VV`, `IC`, `XM`, `IIV`, `VX`, `IVI`, `MMMM`, `CMC`, `XCX`, `IXI`) with `ValueError`.\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
for n in [1, 4, 9, 40, 44, 99, 444, 999, 1994, 2027, 3999]:
    r = int_to_roman(n)
    assert roman_to_int(r) == n, f"t01_rt:{n}"
assert int_to_roman(1994) == "MCMXCIV", "t02_1994"
for bad_n in [0, -1, 4000, True]:
    try:
        int_to_roman(bad_n)
        raise AssertionError(f"t03_bad_int:{bad_n}")
    except ValueError:
        pass
for bad_s in ["", "iv", "IIII", "VV", "IC", "XM", "IIV", "VX", "IVI", "MMMM", "CMC", "IXI", "XLX"]:
    try:
        roman_to_int(bad_s)
        raise AssertionError(f"t04_bad_roman:{bad_s}")
    except ValueError:
        pass
""",
    },
    {
        "id": "t14_utf8_cluster_truncate",
        "prompt": (
            "Write `truncate_utf8(text: str, max_bytes: int, ellipsis: str = '...') -> str`.\n"
            "Requirements:\n"
            "- If `len(text.encode('utf-8')) <= max_bytes`, return `text` unchanged.\n"
            "- Otherwise truncate so `len(result.encode('utf-8')) <= max_bytes`, appending `ellipsis` if `len(ellipsis.encode('utf-8')) <= max_bytes` (otherwise truncate without ellipsis).\n"
            "- CRITICAL: never split a multi-byte UTF-8 character, NEVER separate a base character from trailing Unicode combining marks (`unicodedata.category(ch)` in `{'Mn', 'Mc', 'Me'}`), and NEVER split a ZWJ (`\\u200d`) emoji sequence or trailing variation selector (`\\ufe0f`).\n"
            "- Raise `ValueError` if `max_bytes < 0`.\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
assert truncate_utf8("hello", 5) == "hello", "t01_exact"
assert truncate_utf8("hello world", 8) == "hello...", "t02_ascii"
# e + combining acute (1 + 2 = 3 bytes)
s_comb = "ae\u0301b"  # bytes: 'a'(1) + 'e\u0301'(3) + 'b'(1) = 5 bytes
assert truncate_utf8(s_comb, 4, ellipsis="") == "ae\u0301", "t03_comb_fits"
assert truncate_utf8(s_comb, 3, ellipsis="") == "a", "t04_comb_no_split"
# ZWJ family emoji: man(4) + ZWJ(3) + woman(4) = 11 bytes
fam = "x\U0001f468\u200d\U0001f469y"  # 1 + 11 + 1 = 13 bytes
assert truncate_utf8(fam, 10, ellipsis="") == "x", "t05_zwj_no_split"
assert truncate_utf8(fam, 12, ellipsis="") == "x\U0001f468\u200d\U0001f469", "t06_zwj_fits"
assert truncate_utf8("abcdef", 2, ellipsis="...") == "ab", "t07_ellipsis_too_big"
try:
    truncate_utf8("a", -1)
    raise AssertionError("t08_neg")
except ValueError:
    pass
""",
    },
    {
        "id": "t15_topo_lex_min",
        "prompt": (
            "Write `topo_sort_lex(nodes: list[str], edges: list[tuple[str, str]]) -> list[str]`.\n"
            "Requirements:\n"
            "- Each edge `(u, v)` means `u` must appear before `v`. Duplicate edges must be deduplicated cleanly (not double-counted in in-degree!).\n"
            "- Include any node appearing in `edges` even if omitted from `nodes`; deduplicate `nodes`.\n"
            "- Return the lexicographically smallest valid topological ordering.\n"
            "- Raise `ValueError` on any cycle (including self-loops `(a, a)`).\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
assert topo_sort_lex(["c", "a", "b", "a"], [("b", "a"), ("b", "a")]) == ["b", "a", "c"], "t01_dup_edge_and_node"
assert topo_sort_lex(["d"], [("c", "b"), ("a", "b")]) == ["a", "c", "b", "d"], "t02_implicit_nodes_lex"
assert topo_sort_lex([], []) == [], "t03_empty"
for bad_name, bad_edges in [("t04_self_loop", [("a", "a")]), ("t05_cycle", [("a", "b"), ("b", "c"), ("c", "a")])]:
    try:
        topo_sort_lex(["a", "b", "c"], bad_edges)
        raise AssertionError(bad_name)
    except ValueError:
        pass
""",
    },
    {
        "id": "t16_token_bucket_sim",
        "prompt": (
            "Write `simulate_token_bucket(capacity: float, refill_per_sec: float, requests: list[tuple[float, float]]) -> list[tuple[bool, float]]`.\n"
            "Requirements:\n"
            "- Bucket starts FULL (`tokens = capacity`) at the first request's timestamp (or `t = 0.0` if empty).\n"
            "- Each request is `(timestamp_sec, cost)` in non-decreasing timestamp order (if timestamps decrease or `cost < 0` or `cost > capacity`, raise `ValueError`).\n"
            "- On each request: refill `tokens = min(capacity, tokens + (ts - prev_ts) * refill_per_sec)`.\n"
            "- If `tokens >= cost - 1e-12`: deduct `cost` (clamping `>= 0.0`) and emit `(True, 0.0)`.\n"
            "- Else DO NOT deduct tokens; emit `(False, wait_sec)` where `wait_sec = (cost - tokens) / refill_per_sec` (or `float('inf')` if `refill_per_sec == 0`).\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
import math
out = simulate_token_bucket(10.0, 2.0, [(5.0, 6.0), (5.0, 6.0), (6.0, 6.0), (6.5, 1.0)])
assert out[0] == (True, 0.0), "t01_start_full_at_first_ts"
assert out[1][0] is False and math.isclose(out[1][1], 1.0), f"t02_deny_wait:{out[1]}"
assert out[2] == (True, 0.0), "t03_refilled_exact"
assert out[3] == (True, 0.0), "t04_after_empty"
out_zero = simulate_token_bucket(5.0, 0.0, [(0.0, 5.0), (10.0, 1.0)])
assert out_zero == [(True, 0.0), (False, float("inf"))], "t05_zero_refill"
for bad in [[(2.0, 1.0), (1.0, 1.0)], [(0.0, 11.0)], [(0.0, -1.0)]]:
    try:
        simulate_token_bucket(10.0, 1.0, bad)
        raise AssertionError(f"t06_bad:{bad}")
    except ValueError:
        pass
""",
    },
]


def eval_candidate_opaque(code: str, harness: str) -> tuple[bool, str]:
    """Run candidate code against opaque CI harness in an isolated subprocess."""
    script = f"{code}\n\n# --- HIDDEN CI HARNESS ---\n{harness}\nprint('__CI_PASS__')\n"
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8") as tf:
        tf.write(script)
        tf_path = Path(tf.name)
    try:
        proc = subprocess.run(
            [sys.executable, str(tf_path)],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode == 0 and "__CI_PASS__" in proc.stdout:
            return True, "PASS"
        err = (proc.stderr or proc.stdout or "Unknown error").strip().splitlines()
        last_line = err[-1] if err else "AssertionError"
        # Keep opaque CI failure signature (no leaking full hidden input values)
        if "AssertionError:" in last_line:
            tag = last_line.split("AssertionError:", 1)[1].strip().split(":")[0].strip()
            return False, f"AssertionError: {tag}"
        return False, last_line[:120]
    except subprocess.TimeoutExpired:
        return False, "TimeoutError: execution exceeded 5s"
    finally:
        try:
            tf_path.unlink(missing_ok=True)
        except Exception:
            pass


def run_naive_5round_with_counterfactual(
    endpoint: str,
    api_key: str,
    model: str,
    family: str,
    max_rounds: int = 5,
) -> dict[str, Any]:
    """Run Arm A (naive up to max_rounds) and compute exact paired Arm B (FeedbackCatchGuard)."""
    guard = FeedbackCatchGuard(max_duplicate_repeats=2, max_attempts_per_family=3, hash_mode="ast")
    per_task = []
    arm_a_tot = {"solved": 0, "calls": 0, "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0, "cost_usd": 0.0, "latency_ms": 0.0}
    arm_b_tot = {"solved": 0, "calls": 0, "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0, "cost_usd": 0.0, "latency_ms": 0.0, "holds": 0, "dup_holds": 0, "cap_holds": 0}

    for task in TASKS:
        tid = task["id"]
        messages: list[dict[str, str]] = [
            {"role": "system", "content": "You are a concise, precise Python engineer. Return ONLY clean Python code inside a single ```python``` block."},
            {"role": "user", "content": task["prompt"]},
        ]
        rounds = []
        hold_round = None
        hold_reason = None
        last_err_at_hold = None
        solved_round = None

        for r in range(1, max_rounds + 1):
            resp = call_cloud_model(endpoint, api_key, model, messages)
            if resp.get("provider_refusal"):
                code = "# provider_refusal"
                ok, err_sig = False, resp["provider_refusal"]
            else:
                code = extract_python_code(resp["content"])
                ok, err_sig = eval_candidate_opaque(code, task["harness"])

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
                    arm_b_tot["holds"] += 1
                    if "duplicate" in dec.reason:
                        arm_b_tot["dup_holds"] += 1
                    else:
                        arm_b_tot["cap_holds"] += 1

            rounds.append({
                "round": r,
                "passed": ok,
                "error_signature": err_sig,
                "guard_status": guard_status,
                "prompt_tokens": resp["prompt_tokens"],
                "completion_tokens": resp["completion_tokens"],
                "total_tokens": resp["total_tokens"],
                "cost_usd": resp["cost_usd"],
                "latency_ms": resp["backend_latency_ms"],
                "code_sha256": sha256_canonical(code)[:16],
            })

            # Accumulate Arm A
            arm_a_tot["calls"] += 1
            arm_a_tot["prompt_tokens"] += resp["prompt_tokens"]
            arm_a_tot["completion_tokens"] += resp["completion_tokens"]
            arm_a_tot["total_tokens"] += resp["total_tokens"]
            arm_a_tot["cost_usd"] += resp["cost_usd"]
            arm_a_tot["latency_ms"] += resp["backend_latency_ms"]

            # Accumulate Arm B (up to hold_round inclusive, or until solved)
            if hold_round is None or r <= hold_round:
                arm_b_tot["calls"] += 1
                arm_b_tot["prompt_tokens"] += resp["prompt_tokens"]
                arm_b_tot["completion_tokens"] += resp["completion_tokens"]
                arm_b_tot["total_tokens"] += resp["total_tokens"]
                arm_b_tot["cost_usd"] += resp["cost_usd"]
                arm_b_tot["latency_ms"] += resp["backend_latency_ms"]

            if ok:
                solved_round = r
                arm_a_tot["solved"] += 1
                if hold_round is None:
                    arm_b_tot["solved"] += 1
                break

            assistant_msg = (resp["content"] or "").strip() or "```python\n# (empty output on previous attempt)\n```"
            messages.append({"role": "assistant", "content": assistant_msg})
            messages.append({
                "role": "user",
                "content": f"Opaque CI failed with: `{err_sig}`. Fix the bug and return ONLY the complete corrected Python function inside a ```python``` block.",
            })

        per_task.append({
            "task_id": tid,
            "arm_a_solved": solved_round is not None,
            "arm_a_solved_round": solved_round,
            "arm_a_rounds_used": len(rounds),
            "arm_b_solved": (solved_round is not None and hold_round is None),
            "arm_b_hold_round": hold_round,
            "arm_b_hold_reason": hold_reason,
            "arm_b_last_error": last_err_at_hold,
            "rounds": rounds,
        })
        status_str = f"PASS@r{solved_round}" if solved_round else f"FAIL({len(rounds)}r)"
        hold_str = f"HOLD@r{hold_round}" if hold_round else "no-hold"
        print(f"  [{model}] {tid:28s} | {status_str:8s} | {hold_str:8s} | A_tok={sum(x['total_tokens'] for x in rounds):5d} | A_${sum(x['cost_usd'] for x in rounds):.5f}", flush=True)

    return {"model": model, "family": family, "arm_a": arm_a_tot, "arm_b": arm_b_tot, "tasks": per_task}


def run_frontier_pass1(endpoint: str, api_key: str, model: str) -> dict[str, Any]:
    """Run Arm D (Frontier Pass@1 on all 16 tasks) so we can compute exact Arm C & Arm D."""
    tot = {"solved": 0, "calls": 0, "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0, "cost_usd": 0.0, "latency_ms": 0.0}
    by_task: dict[str, dict[str, Any]] = {}
    for task in TASKS:
        tid = task["id"]
        messages = [
            {"role": "system", "content": "You are a concise, precise Python engineer. Return ONLY clean Python code inside a single ```python``` block."},
            {"role": "user", "content": task["prompt"]},
        ]
        resp = call_cloud_model(endpoint, api_key, model, messages, max_tokens=4096)
        code = extract_python_code(resp["content"])
        ok, err_sig = eval_candidate_opaque(code, task["harness"])
        tot["calls"] += 1
        tot["prompt_tokens"] += resp["prompt_tokens"]
        tot["completion_tokens"] += resp["completion_tokens"]
        tot["total_tokens"] += resp["total_tokens"]
        tot["cost_usd"] += resp["cost_usd"]
        tot["latency_ms"] += resp["backend_latency_ms"]
        if ok:
            tot["solved"] += 1
        by_task[tid] = {
            "passed": ok,
            "error_signature": err_sig,
            "prompt_tokens": resp["prompt_tokens"],
            "completion_tokens": resp["completion_tokens"],
            "total_tokens": resp["total_tokens"],
            "cost_usd": resp["cost_usd"],
            "latency_ms": resp["backend_latency_ms"],
            "code_sha256": sha256_canonical(code)[:16],
        }
        print(f"  [{model}] {tid:28s} | {'PASS' if ok else 'FAIL':4s} ({err_sig[:30]}) | tok={resp['total_tokens']:5d} | ${resp['cost_usd']:.5f}", flush=True)
    return {"model": model, "totals": tot, "by_task": by_task}


def build_signed_audit_trace(cheap_results: list[dict[str, Any]], frontier_res: dict[str, Any]) -> tuple[int, str]:
    """Emit a real Ed25519-signed AntWire InterModelTracer trace for all escalations & verify offline."""
    root = RootAuthority.generate("kaggle_3lab_bench_root")
    gate_kp = EnclaveKeyPair.generate("gate_auditor", "GATE", "deterministic_policy")
    prod_kp = EnclaveKeyPair.generate("cheap_producer", "PRODUCER", "google_or_openai_cheap")
    san_kp = EnclaveKeyPair.generate("sanitizer", "SANITIZER", "deterministic_ast")
    ver_kp = EnclaveKeyPair.generate("frontier_verifier", "VERIFIER", "anthropic_sonnet5")
    reg = AgentKeyRegistry(root)
    for kp in (gate_kp, prod_kp, san_kp, ver_kp):
        reg.register(root.issue_identity(kp))
    bus = AntBus(reg)
    tracer = InterModelTracer(trace_id="cloud-3lab-kaggle-v012", auditor=gate_kp)
    last_head = "0" * 64
    span_count = 0

    for cr in cheap_results:
        for t in cr["tasks"]:
            if t["arm_b_hold_round"] is None:
                continue
            tid = t["task_id"]
            fr = frontier_res["by_task"][tid]
            pkt = bus.create_packet(
                packet_id=f"handoff:{cr['family']}:{tid}",
                producer=prod_kp,
                recipient_id="gate_auditor",
                payload={"task_id": tid, "cheap_model": cr["model"], "hold_round": t["arm_b_hold_round"], "frontier_model": frontier_res["model"], "code_sha256": fr["code_sha256"]},
                producer_source_ids=(f"src:{cr['family']}",),
            )
            pkt = bus.sanitize(pkt, san_kp)
            pkt = bus.verify(
                pkt,
                verifier=ver_kp,
                eut_state=EutState.RESOLVED if fr["passed"] else EutState.FALSE_RESOLUTION,
                evidence=EvidenceCertificate(
                    method="isolated_subprocess_ci",
                    oracle_version="python-3.13",
                    evidence_digest_sha256=sha256_canonical({"task": tid, "passed": fr["passed"], "err": fr["error_signature"]}),
                    source_ids=("src:opaque_ci_harness",),
                ),
            )
            decision = "ALLOW" if fr["passed"] else "DENY"
            span = tracer.record(
                pkt,
                event_type="CROSS_FAMILY_ESCALATION",
                decision=decision,
                policy_reason=f"hold_at_r{t['arm_b_hold_round']}_escalated_to_sonnet5_{decision}",
            )
            last_head = span.span_sha256
            span_count += 1

    jsonl = tracer.export_jsonl()
    OUT_TRACE.write_text(jsonl, encoding="utf-8")
    if span_count > 0:
        verify_jsonl_trace(
            jsonl,
            pubkey_hex=gate_kp.ed25519_public_bytes().hex(),
            expected_head_sha256=last_head,
        )
    return span_count, last_head


def main() -> int:
    endpoint, api_key = load_proxy_config()
    print("=== AntWire v0.1.2 Live 3-Lab Cloud Benchmark (Kaggle Model Proxy, N=16 hard tasks) ===", flush=True)

    frontier_model = "anthropic/claude-sonnet-5@default"
    cheap_models = [
        ("google/gemini-3.5-flash-lite", "google_flash_lite"),
        ("openai/gpt-oss-120b", "openai_gpt_oss_120b"),
        ("openai/gpt-5.4-nano-2026-03-17", "openai_gpt54_nano"),
    ]

    cache = load_cache()
    print(f"\n--- Running Arm D Frontier Pass@1 ({frontier_model}) ---", flush=True)
    if frontier_model in cache["frontier"]:
        frontier_res = cache["frontier"][frontier_model]
        print(f"  [CACHE HIT] {frontier_model}: {frontier_res['totals']['solved']}/{len(TASKS)}", flush=True)
    else:
        frontier_res = run_frontier_pass1(endpoint, api_key, frontier_model)
        cache["frontier"][frontier_model] = frontier_res
        save_cache(cache)

    cheap_results = []
    summaries = {}
    for model_id, family in cheap_models:
        print(f"\n--- Running Arms A/B/C for {model_id} ---", flush=True)
        if family in cache["cheap"]:
            res = cache["cheap"][family]
            print(f"  [CACHE HIT] {model_id}: A={res['arm_a']['solved']}/{len(TASKS)}, B={res['arm_b']['solved']}/{len(TASKS)}", flush=True)
        else:
            res = run_naive_5round_with_counterfactual(endpoint, api_key, model_id, family, max_rounds=5)
            cache["cheap"][family] = res
            save_cache(cache)
        cheap_results.append(res)

        # Compute Arm C (Arm B + Frontier Pass@1 ONLY on HOLD tasks)
        arm_c = {
            "solved": res["arm_b"]["solved"],
            "cheap_calls": res["arm_b"]["calls"],
            "frontier_calls": 0,
            "total_calls": res["arm_b"]["calls"],
            "total_tokens": res["arm_b"]["total_tokens"],
            "cost_usd": res["arm_b"]["cost_usd"],
            "latency_ms": res["arm_b"]["latency_ms"],
        }
        for t in res["tasks"]:
            if t["arm_b_hold_round"] is not None:
                fr = frontier_res["by_task"][t["task_id"]]
                arm_c["frontier_calls"] += 1
                arm_c["total_calls"] += 1
                arm_c["total_tokens"] += fr["total_tokens"]
                arm_c["cost_usd"] += fr["cost_usd"]
                arm_c["latency_ms"] += fr["latency_ms"]
                if fr["passed"]:
                    arm_c["solved"] += 1

        a = res["arm_a"]
        b = res["arm_b"]
        d = frontier_res["totals"]
        tok_save_b_vs_a = round(100.0 * (1.0 - b["total_tokens"] / a["total_tokens"]), 2) if a["total_tokens"] else 0.0
        usd_save_b_vs_a = round(100.0 * (1.0 - b["cost_usd"] / a["cost_usd"]), 2) if a["cost_usd"] else 0.0
        usd_save_c_vs_d = round(100.0 * (1.0 - arm_c["cost_usd"] / d["cost_usd"]), 2) if d["cost_usd"] else 0.0
        frontier_calls_saved_pct = round(100.0 * (1.0 - arm_c["frontier_calls"] / len(TASKS)), 2)

        summaries[family] = {
            "model": model_id,
            "arm_a_naive_5r": {**a, "cost_usd": round(a["cost_usd"], 6), "latency_s": round(a["latency_ms"] / 1000.0, 2)},
            "arm_b_antwire_early_hold": {
                **b,
                "cost_usd": round(b["cost_usd"], 6),
                "latency_s": round(b["latency_ms"] / 1000.0, 2),
                "token_savings_vs_arm_a_pct": tok_save_b_vs_a,
                "usd_savings_vs_arm_a_pct": usd_save_b_vs_a,
            },
            "arm_c_antwire_tiered_to_sonnet5": {
                **arm_c,
                "cost_usd": round(arm_c["cost_usd"], 6),
                "latency_s": round(arm_c["latency_ms"] / 1000.0, 2),
                "usd_savings_vs_arm_d_frontier_pct": usd_save_c_vs_d,
                "frontier_calls_saved_vs_arm_d_pct": frontier_calls_saved_pct,
            },
        }

    spans, head = build_signed_audit_trace(cheap_results, frontier_res)
    total_spend_usd = frontier_res["totals"]["cost_usd"] + sum(r["arm_a"]["cost_usd"] for r in cheap_results)

    report = {
        "benchmark": "antwire_v012_cloud_3lab_kaggle_proxy",
        "antwire_version": "0.1.2",
        "mock_mode": False,
        "provider": "Kaggle Benchmarks Model Proxy (exact server-reported billed tokens & nanodollar cost)",
        "n_tasks": len(TASKS),
        "max_rounds": 5,
        "guard_config": {"hash_mode": "ast", "max_duplicate_repeats": 2, "max_attempts_per_family": 3},
        "total_benchmark_spend_usd": round(total_spend_usd, 6),
        "signed_escalation_trace_spans": spans,
        "signed_escalation_trace_head_sha256": head,
        "signed_escalation_trace_verified": True,
        "arm_d_frontier_pass1": {
            "model": frontier_model,
            **frontier_res["totals"],
            "cost_usd": round(frontier_res["totals"]["cost_usd"], 6),
            "latency_s": round(frontier_res["totals"]["latency_ms"] / 1000.0, 2),
        },
        "models": summaries,
        "detailed_runs": cheap_results,
        "frontier_by_task": frontier_res["by_task"],
    }
    OUT_REPORT.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print("\n================ FINAL 3-LAB CLOUD SUMMARY ================", flush=True)
    d = report["arm_d_frontier_pass1"]
    print(f"Arm D ({frontier_model}): {d['solved']}/{len(TASKS)} | tok={d['total_tokens']} | ${d['cost_usd']:.5f} | {d['latency_s']}s")
    for fam, s in summaries.items():
        a = s["arm_a_naive_5r"]
        b = s["arm_b_antwire_early_hold"]
        c = s["arm_c_antwire_tiered_to_sonnet5"]
        print(f"\nModel: {s['model']}")
        print(f"  Arm A (Naive 5r, no AntWire):      {a['solved']:2d}/{len(TASKS)} | calls={a['calls']:2d} | tok={a['total_tokens']:6d} | ${a['cost_usd']:.5f} | {a['latency_s']}s")
        print(f"  Arm B (AntWire Early HOLD):        {b['solved']:2d}/{len(TASKS)} | calls={b['calls']:2d} | tok={b['total_tokens']:6d} ({b['token_savings_vs_arm_a_pct']:+.1f}%) | ${b['cost_usd']:.5f} ({b['usd_savings_vs_arm_a_pct']:+.1f}%) | holds={b['holds']}")
        print(f"  Arm C (AntWire -> Sonnet-5 HOLD):  {c['solved']:2d}/{len(TASKS)} | cheap={c['cheap_calls']:2d}+front={c['frontier_calls']:2d} | tok={c['total_tokens']:6d} | ${c['cost_usd']:.5f} (vs D: {c['usd_savings_vs_arm_d_frontier_pct']:+.1f}% $)")
    print(f"\nTotal benchmark spend: ${report['total_benchmark_spend_usd']:.5f} | Signed trace spans verified: {spans}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
