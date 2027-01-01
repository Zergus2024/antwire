"""Reproducible opaque CI test harness (Task B1: split_top_level, 8 edge-case tests).

Used in `benchmarks/PLUGIN_INTEGRATION_BENCHMARK_v0.1.md` Study B (live coding retry loop).
Run an agent candidate against this script without letting the agent read the hidden fixtures:

    python benchmarks/ci_harnesses/run_ci_split_top_level.py <candidate.py>
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

TESTS = [
    ("test_01_basic", "a, b, c", ["a", "b", "c"]),
    ("test_02_double_quotes", 'a, "b, c", d', ["a", '"b, c"', "d"]),
    ("test_03_single_quotes_escaped", r"a, 'b\', c', d", ["a", r"'b\', c'", "d"]),
    ("test_04_nested_parens", "fn(1, 2, g(3, 4)), x", ["fn(1, 2, g(3, 4))", "x"]),
    ("test_05_mixed_brackets", "arr[1, {k: (2, 3)}], tail", ["arr[1, {k: (2, 3)}]", "tail"]),
    ("test_06_sql_doubled_quote", "a, 'it''s, fine', b", ["a", "'it''s, fine'", "b"]),
    ("test_07_unmatched_bracket_in_quote", 'a, "(not, closed", b', ["a", '"(not, closed"', "b"]),
    ("test_08_trailing_empty", "a, , b,", ["a", "", "b", ""]),
]


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: python run_ci_split_top_level.py <candidate.py>", file=sys.stderr)
        return 2
    cand = Path(sys.argv[1])
    if not cand.exists():
        print(f"ERROR: file not found: {cand}")
        return 2
    spec = importlib.util.spec_from_file_location("candidate_mod", cand)
    mod = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
    except Exception as exc:
        print(f"FAIL import: {type(exc).__name__}: {exc}")
        return 1
    if not hasattr(mod, "split_top_level"):
        print("FAIL interface: missing function split_top_level(s: str) -> list[str]")
        return 1

    fn = mod.split_top_level
    passed = 0
    for name, inp, expected in TESTS:
        try:
            got = fn(inp)
        except Exception as exc:
            print(f"FAIL {name}: {type(exc).__name__}: {exc}")
            print(f"SUMMARY: {passed}/{len(TESTS)} passed")
            return 1
        if got != expected:
            print(
                f"FAIL {name}: AssertionError: len_got={len(got) if isinstance(got, list) else 'N/A'} "
                f"len_exp={len(expected)} (hidden test input)"
            )
            print(f"SUMMARY: {passed}/{len(TESTS)} passed")
            return 1
        passed += 1
    print(f"PASS ALL {passed}/{len(TESTS)} tests!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
