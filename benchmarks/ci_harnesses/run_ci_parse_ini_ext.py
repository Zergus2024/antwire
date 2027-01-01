"""Reproducible opaque CI test harness (Task B2: parse_ini_ext, 10 edge-case tests).

Used in `benchmarks/PLUGIN_INTEGRATION_BENCHMARK_v0.1.md` Study B (live hard coding retry loop).
Run an agent candidate against this script without letting the agent read the hidden fixtures:

    python benchmarks/ci_harnesses/run_ci_parse_ini_ext.py <candidate.py>
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

TESTS = [
    (
        "t01_basic",
        "[app]\nhost = localhost\nport = 8080\n",
        {"app": {"host": "localhost", "port": "8080"}},
    ),
    (
        "t02_inline_comment_requires_space",
        "[app]\ncolor = #ff00aa # brand hex\nurl = http://a#frag ; real comment\n",
        {"app": {"color": "#ff00aa", "url": "http://a#frag"}},
    ),
    (
        "t03_quoted_value_keeps_comment_and_spaces",
        '[app]\nmsg = "  hello # not comment ; still here  " # trailing\n',
        {"app": {"msg": "  hello # not comment ; still here  "}},
    ),
    (
        "t04_multiline_continuation",
        "[app]\ndesc = line1\n  line2\n  line3\nnext = ok\n",
        {"app": {"desc": "line1\nline2\nline3", "next": "ok"}},
    ),
    (
        "t05_interpolation_same_section",
        "[paths]\nroot = /opt/app\nbin = ${root}/bin\n",
        {"paths": {"root": "/opt/app", "bin": "/opt/app/bin"}},
    ),
    (
        "t06_interpolation_cross_section",
        "[base]\nhost = db.local\n[app]\ndsn = pg://${base.host}:5432\n",
        {"base": {"host": "db.local"}, "app": {"dsn": "pg://db.local:5432"}},
    ),
    (
        "t07_interpolation_chained_forward_ref",
        "[a]\nc = ${b}/3\nb = ${x}/2\nx = 1\n",
        {"a": {"c": "1/2/3", "b": "1/2", "x": "1"}},
    ),
    (
        "t08_escaped_dollar_literal",
        "[a]\nprice = $${not_var}\nreal = ${x}\nx = 42\n",
        {"a": {"price": "${not_var}", "real": "42", "x": "42"}},
    ),
    (
        "t09_cycle_raises_value_error",
        "[a]\nx = ${y}\ny = ${x}\n",
        "RAISE:ValueError",
    ),
    (
        "t10_duplicate_section_merges_and_default_fallback",
        "[DEFAULT]\nenv = prod\n[svc]\na = 1\n[svc]\nb = ${env}-${a}\n",
        {"DEFAULT": {"env": "prod"}, "svc": {"a": "1", "b": "prod-1"}},
    ),
]


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: python run_ci_parse_ini_ext.py <candidate.py>", file=sys.stderr)
        return 2
    cand = Path(sys.argv[1])
    if not cand.exists():
        print(f"ERROR: file not found: {cand}")
        return 2
    spec = importlib.util.spec_from_file_location("cand_hard", cand)
    mod = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
    except Exception as exc:
        print(f"FAIL import: {type(exc).__name__}: {exc}")
        return 1
    if not hasattr(mod, "parse_ini_ext"):
        print("FAIL interface: missing parse_ini_ext(text: str) -> dict[str, dict[str, str]]")
        return 1

    fn = mod.parse_ini_ext
    passed = 0
    for name, inp, expected in TESTS:
        if expected == "RAISE:ValueError":
            try:
                got = fn(inp)
                print(
                    f"FAIL {name}: AssertionError: expected ValueError on cyclic interpolation, "
                    f"got {type(got).__name__}"
                )
                print(f"SUMMARY: {passed}/{len(TESTS)} passed")
                return 1
            except ValueError:
                passed += 1
                continue
            except Exception as exc:
                print(f"FAIL {name}: {type(exc).__name__}: expected ValueError")
                print(f"SUMMARY: {passed}/{len(TESTS)} passed")
                return 1
        try:
            got = fn(inp)
        except Exception as exc:
            print(f"FAIL {name}: {type(exc).__name__}: {exc}")
            print(f"SUMMARY: {passed}/{len(TESTS)} passed")
            return 1
        if got != expected:
            print(
                f"FAIL {name}: AssertionError: output mismatch on hidden fixture "
                f"(passed {passed}/{len(TESTS)})"
            )
            print(f"SUMMARY: {passed}/{len(TESTS)} passed")
            return 1
        passed += 1
    print(f"PASS ALL {passed}/{len(TESTS)} tests!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
