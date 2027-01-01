"""Live 3-Lab Cloud Bug-Verification Quorum Benchmark for AntWire v0.1.2 (Kaggle Model Proxy).

Evaluates AntWire's executable `EvidenceCertificate` and `2-of-2` / `3-Lab` Cross-Family
Quorum (`ACT_IRREVERSIBLE`) on a natural N=40 corpus of real LLM-produced code
(`openai/gpt-5.4-nano-2026-03-17` solutions across 40 tricky algorithmic/parsing/edge-case
tasks — zero synthetic strawman bugs, zero human hidden tests exposed to verifiers!).

Compares on the EXACT SAME N=40 fixed candidate corpus (with exact server-billed tokens
& nanodollar USD cost):
  0. Static Prose Review Baseline (`google/gemini-3.5-flash-lite`, NO code execution)
  1. Single Same-Family Executable Oracle (`openai/gpt-5.4-nano`, Run 1)
  2. Equal-Compute 2-of-2 Same-Family Quorum (`openai/gpt-5.4-nano` Run 1 AND Run 2, T=0.5)
  3. Cross-Family Executable Oracles:
       - Google:    `google/gemini-3.5-flash-lite`
       - OpenAI120: `openai/gpt-oss-120b` (open-weights 120B MoE)
       - Anthropic: `anthropic/claude-sonnet-5@default` (`reasoning_effort="low"`)
  4. 2-of-2 Cross-Family Quorums & 3-Lab Quorum (`Google AND OpenAI AND Anthropic`),
     all enforced through live `AntBus.production(...)` + `authorize_action("ACT_IRREVERSIBLE")`
     with an offline-verified Ed25519 `InterModelTracer` JSONL audit trace.
"""
from __future__ import annotations

import json
import math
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
sys.path.insert(0, str(ROOT / "benchmarks"))

import run_cloud_3lab_antwire_benchmark as base_bench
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

OUT_REPORT = ROOT / "benchmarks" / "results" / "antwire_v012_cloud_3lab_quorum_report.json"
OUT_TRACE = ROOT / "benchmarks" / "results" / "antwire_v012_cloud_3lab_quorum_trace.jsonl"
CACHE_PATH = Path(r"E:\tmp\kaggle_proxy\cloud_3lab_quorum_cache_v012.json")


# 24 additional tricky real-world edge-case tasks (combined with 16 from base_bench = 40 total!)
EXTRA_TASKS: list[dict[str, str]] = [
    {
        "id": "q17_ipv4_cidr_contains",
        "prompt": (
            "Write `cidr_contains(cidr: str, ip: str) -> bool` WITHOUT using the `ipaddress` stdlib module.\n"
            "Requirements: strict IPv4 dotted-quad validation (reject leading zeros like `'01.0.0.1'`, octets >255, negative, extra whitespace, prefix not in `0..32`, or non-canonical host bits if invalid format -> raise `ValueError`). "
            "Handle `/0` (matches every valid IPv4) and `/32` (exact match) accurately.\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
assert cidr_contains("192.168.1.0/24", "192.168.1.255") is True, "t01_in_24"
assert cidr_contains("192.168.1.0/24", "192.168.2.0") is False, "t02_out_24"
assert cidr_contains("0.0.0.0/0", "255.255.255.255") is True, "t03_slash0"
assert cidr_contains("10.0.0.5/32", "10.0.0.5") is True, "t04_slash32_eq"
assert cidr_contains("10.0.0.5/32", "10.0.0.6") is False, "t05_slash32_neq"
assert cidr_contains("10.0.0.5/24", "10.0.0.99") is True, "t06_unmasked_net"
for bad_c, bad_i in [("10.0.0.0/33", "10.0.0.1"), ("01.0.0.0/8", "1.0.0.1"), ("10.0.0.0/8", "10.0.0.256"), ("10.0.0/8", "10.0.0.1"), ("10.0.0.0/-1", "10.0.0.1")]:
    try:
        cidr_contains(bad_c, bad_i)
        raise AssertionError(f"t07_bad:{bad_c},{bad_i}")
    except ValueError:
        pass
""",
    },
    {
        "id": "q18_rle_escape_codec",
        "prompt": (
            "Write `rle_encode(s: str) -> str` and `rle_decode(s: str) -> str` for lossless run-length encoding of arbitrary Unicode strings (INCLUDING digits and backslashes!).\n"
            "Requirements: runs of length >= 2 encode as `<count><escaped_char>`, single chars as `<escaped_char>`, where digits `0-9` and `\\` are escaped with `\\` (e.g., `'111'` -> `'3\\1'`, `'\\\\'` -> `'2\\\\'`, `'a'` -> `'a'`). "
            "Decode must invert ANY string losslessly and raise `ValueError` on malformed encodings (trailing lone `\\`, count `< 2`, count without char, unescaped digit as char after count? No: `2\\3` is `'33'`, bare `'2'` at EOF raises `ValueError`).\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
for raw in ["", "a", "aa", "aaa", "1", "111", "a12b", "\\", "\\\\\\", "aa111\\\\bb0", "10a", "😀😀😀"]:
    enc = rle_encode(raw)
    assert rle_decode(enc) == raw, f"t01_rt:{raw!r}->{enc!r}"
assert rle_encode("aaab") == "3ab", "t02_basic"
assert rle_encode("111") == r"3\1", "t03_digits"
for bad in ["2", "1a", "0a", "\\", "3\\"]:
    try:
        rle_decode(bad)
        raise AssertionError(f"t04_bad:{bad!r}")
    except ValueError:
        pass
""",
    },
    {
        "id": "q19_parse_http_accept_lang",
        "prompt": (
            "Write `negotiate_locale(accept_header: str, supported: list[str]) -> str | None` following RFC 9110 Accept-Language.\n"
            "Requirements:\n"
            "- Parse comma-separated tags with optional `;q=0.0..1.0` (default `q=1.0`, `q=0` explicitly excludes that tag!).\n"
            "- Case-insensitive matching (`en-us` matches `en-US`), return the original casing from `supported`.\n"
            "- Prefix fallback: `fr-CA` matches supported `fr` if exact `fr-CA` is absent, and exact match outranks prefix match at equal `q`.\n"
            "- Wildcard `*` matches any remaining non-excluded supported locale (first in `supported` order); explicit `q=0` exclusion blocks even `*`!\n"
            "- Break ties by higher `q`, then more specific tag, then earlier order in `supported`.\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
assert negotiate_locale("fr-CH, fr;q=0.9, en;q=0.8, *;q=0.5", ["en-US", "fr", "de"]) == "fr", "t01_prefix_vs_exact"
assert negotiate_locale("en-US;q=0.8, en;q=0.9", ["en-US", "en"]) == "en", "t02_q_wins"
assert negotiate_locale("de;q=0, *;q=0.5", ["de", "es"]) == "es", "t03_q0_excludes_wildcard"
assert negotiate_locale("en-gb;q=0.9, en-us;q=0.9", ["en-US", "en-GB"]) == "en-US", "t04_tie_supported_order"
assert negotiate_locale("zh-CN", ["en", "fr"]) is None, "t05_none"
assert negotiate_locale("en-US;q=0", ["en-US"]) is None, "t06_excluded"
""",
    },
    {
        "id": "q20_matrix_spiral_rect",
        "prompt": (
            "Write `spiral_order(matrix: list[list[int]]) -> list[int]` and `unspiral(values: list[int], rows: int, cols: int) -> list[list[int]]`.\n"
            "Requirements: clockwise outer-to-inner spiral for ANY rectangular `rows x cols` (including `0x0`, `1xN`, `Nx1`, `2x5`, `5x2`). "
            "`unspiral` reconstructs the exact matrix and raises `ValueError` if `rows < 0`, `cols < 0`, or `len(values) != rows * cols`.\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
assert spiral_order([]) == [], "t01_empty"
assert spiral_order([[1,2,3]]) == [1,2,3], "t02_1row"
assert spiral_order([[1],[2],[3]]) == [1,2,3], "t03_1col"
m = [[1,2,3,4],[5,6,7,8],[9,10,11,12]]
sp = spiral_order(m)
assert sp == [1,2,3,4,8,12,11,10,9,5,6,7], "t04_3x4"
assert unspiral(sp, 3, 4) == m, "t05_unspiral"
assert unspiral([], 0, 0) == [], "t06_0x0"
assert unspiral([1,2,3,4,5,6], 3, 2) == [[1,2],[6,3],[5,4]], "t07_3x2"
try:
    unspiral([1,2], 2, 2)
    raise AssertionError("t08_mismatch")
except ValueError:
    pass
""",
    },
    {
        "id": "q21_calendar_business_days",
        "prompt": (
            "Write `add_business_days(start_iso: str, delta: int, holidays: set[str] | None = None) -> str`.\n"
            "Requirements: `start_iso` is `'YYYY-MM-DD'`. Move forward (`delta > 0`) or backward (`delta < 0`) by `|delta|` business days (Mon–Fri, excluding ISO dates in `holidays`). "
            "CRITICAL: if `delta == 0`, return `start_iso` UNCHANGED even if it falls on a weekend/holiday; if `start_iso` is Saturday and `delta == 1`, return the next non-holiday Monday; if `start_iso` is Monday and `delta == -1`, return the previous non-holiday Friday.\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
assert add_business_days("2025-01-03", 1) == "2025-01-06", "t01_fri_plus_1"
assert add_business_days("2025-01-04", 1) == "2025-01-06", "t02_sat_plus_1"
assert add_business_days("2025-01-04", 0) == "2025-01-04", "t03_delta0_sat"
assert add_business_days("2025-01-06", -1) == "2025-01-03", "t04_mon_minus_1"
assert add_business_days("2025-01-03", 1, {"2025-01-06"}) == "2025-01-07", "t05_skip_holiday"
assert add_business_days("2025-01-07", -2, {"2025-01-06"}) == "2025-01-02", "t06_back_over_holiday_and_wknd"
""",
    },
    {
        "id": "q22_diff_myers_hunks",
        "prompt": (
            "Write `apply_unified_hunks(orig_lines: list[str], patch_text: str) -> list[str]` applying a standard unified diff (`@@ -l,s +l,s @@` hunks with `' '`, `'-'`, `'+'` lines).\n"
            "Requirements:\n"
            "- Ignore optional `---`/`+++` header lines.\n"
            "- Handle omitted count (`@@ -5 +5,2 @@` means count=1) and empty-file creation (`@@ -0,0 +1,2 @@`).\n"
            "- STRICT verification: verify every context `' '` and deletion `'-'` line matches `orig_lines` at the exact expected position; raise `ValueError` on ANY mismatch, overlapping/out-of-order hunks, or truncated hunk.\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
orig = ["a", "b", "c", "d", "e"]
patch = "--- a/f\n+++ b/f\n@@ -2,3 +2,4 @@\n b\n-c\n+C1\n+C2\n d\n"
assert apply_unified_hunks(orig, patch) == ["a", "b", "C1", "C2", "d", "e"], "t01_basic_hunk"
assert apply_unified_hunks([], "@@ -0,0 +1,2 @@\n+x\n+y\n") == ["x", "y"], "t02_empty_to_new"
assert apply_unified_hunks(["a", "b"], "@@ -1 +1 @@\n-a\n+A\n") == ["A", "b"], "t03_omitted_count"
patch2 = "@@ -1,2 +1,1 @@\n-a\n b\n@@ -4,2 +3,2 @@\n d\n-e\n+E\n"
assert apply_unified_hunks(orig, patch2) == ["b", "c", "d", "E"], "t04_two_hunks_offset"
try:
    apply_unified_hunks(orig, "@@ -2,2 +2,2 @@\n WRONG\n-c\n+X\n")
    raise AssertionError("t05_mismatch")
except ValueError:
    pass
""",
    },
    {
        "id": "q23_lru_ttl_cache",
        "prompt": (
            "Write a deterministic class `LRUTTLCache(capacity: int)` with `put(key, value, ttl: float, now: float)` and `get(key, now: float)`.\n"
            "Requirements:\n"
            "- An entry expires when `now >= inserted_at + ttl` (exact boundary is expired! `ttl <= 0` expires immediately and stores nothing).\n"
            "- Expired entries MUST be purged before deciding LRU eviction on `put`, so inserting into a cache with expired keys NEVER evicts a live key.\n"
            "- Updating an existing live key refreshes both its recency AND its expiry (`now + ttl`).\n"
            "- `get()` on a live key refreshes its LRU recency and returns its value; on missing/expired returns `None`.\n"
            "- Raise `ValueError` if `capacity < 1`.\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
c = LRUTTLCache(2)
c.put("a", 1, ttl=5.0, now=0.0)
c.put("b", 2, ttl=10.0, now=1.0)
assert c.get("a", now=4.9) == 1, "t01_live_refreshes_a"
c.put("c", 3, ttl=10.0, now=4.95)  # evicts 'b' since 'a' was just accessed
assert c.get("b", now=4.96) is None and c.get("a", now=4.96) == 1, "t02_lru_evicted_b"
# At t=5.0 'a' is expired (0.0+5.0 <= 5.0); inserting 'd' must NOT evict live 'c'
c.put("d", 4, ttl=10.0, now=5.0)
assert c.get("a", now=5.0) is None and c.get("c", now=5.0) == 3 and c.get("d", now=5.0) == 4, "t03_purge_before_evict"
c.put("z", 9, ttl=0.0, now=6.0)
assert c.get("z", now=6.0) is None and c.get("c", now=6.0) == 3, "t04_ttl0"
""",
    },
    {
        "id": "q24_human_bytes_parser",
        "prompt": (
            "Write `parse_byte_size(text: str) -> int` supporting decimal SI (`KB, MB, GB, TB` = 1000^k) AND binary IEC (`KiB, MiB, GiB, TiB` = 1024^k) plus `B`.\n"
            "Requirements:\n"
            "- Strip outer whitespace and allow optional whitespace between number and unit (`'1.5 MiB'`, `'500KB'`, `'100 B'`, `'42'`).\n"
            "- Case-insensitive units (`'kib'`, `'KiB'`, `'kb'`, `'KB'`), EXCEPT reject ambiguous/invalid units (`'k'`? allow? No: ONLY `B`, `KB/MB/GB/TB`, `KiB/MiB/GiB/TiB`, or bare integer/float bytes).\n"
            "- Fractional results round to nearest int via `round()`, NEVER accept negative values, `NaN`, `inf`, empty strings, or invalid units (raise `ValueError`).\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
assert parse_byte_size("42") == 42, "t01_bare"
assert parse_byte_size("1 KB") == 1000, "t02_si_kb"
assert parse_byte_size("1 KiB") == 1024, "t03_iec_kib"
assert parse_byte_size("1.5MiB") == 1572864, "t04_frac_mib"
assert parse_byte_size("  2.5 gb ") == 2500000000, "t05_ci_gb"
for bad in ["", "-5 KB", "1 XB", "NaN KB", "inf MB", "1.2.3 KB", "10 K"]:
    try:
        parse_byte_size(bad)
        raise AssertionError(f"t06_bad:{bad!r}")
    except ValueError:
        pass
""",
    },
    {
        "id": "q25_trie_wildcard_search",
        "prompt": (
            "Write a class `WildcardTrie` with `insert(word: str)`, `delete(word: str) -> bool`, and `search(pattern: str) -> list[str]`.\n"
            "Requirements:\n"
            "- `search(pattern)` supports `.` (matches any single char) and `*` (matches 0 or more of ANY char, like glob `*`, NOT regex `.*`), returning ALL matching inserted words in sorted lexicographic order.\n"
            "- `delete(word)` removes `word` (returning `True` if present, `False` otherwise) without breaking prefixes or other words.\n"
            "- Duplicate inserts are idempotent (word appears once in search results).\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
t = WildcardTrie()
for w in ["cat", "car", "cart", "cut", "bat", "cat", ""]:
    t.insert(w)
assert t.search("c.t") == ["cat", "cut"], "t01_dot"
assert t.search("c*t") == ["cart", "cat", "cut"], "t02_star_mid"
assert t.search("*at") == ["bat", "cat"], "t03_star_lead"
assert t.search("*") == ["", "bat", "car", "cart", "cat", "cut"], "t04_star_all"
assert t.delete("cat") is True and t.delete("cat") is False, "t05_delete"
assert t.search("c*t") == ["cart", "cut"], "t06_after_delete"
assert t.search("") == [""], "t07_empty_word"
""",
    },
    {
        "id": "q26_sql_identifier_quote",
        "prompt": (
            "Write `parse_qualified_ident(expr: str) -> list[str]` parsing SQL dot-separated identifiers (e.g. `db.\"my.schema\".\"a\"\"b\"`).\n"
            "Requirements:\n"
            "- Unquoted parts allow `[A-Za-z_][A-Za-z0-9_$]*` and are folded to lowercase.\n"
            "- Double-quoted parts preserve exact case, allow dots/spaces/any char, and unescape `\"\"` -> `\"`; empty quoted identifier `\"\"` is INVALID (raise `ValueError`).\n"
            "- Allow optional whitespace around `.` outside quotes, reject leading/trailing/consecutive dots, unclosed quotes, or invalid unquoted chars with `ValueError`.\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
assert parse_qualified_ident('Prod."my.Schema"."a""b"') == ["prod", "my.Schema", 'a"b'], "t01_mixed"
assert parse_qualified_ident("  a . b_1 ") == ["a", "b_1"], "t02_spaces"
for bad in ["", ".a", "a.", "a..b", '""', 'a."unclosed', "1abc", 'a."b"c']:
    try:
        parse_qualified_ident(bad)
        raise AssertionError(f"t03_bad:{bad!r}")
    except ValueError:
        pass
""",
    },
    {
        "id": "q27_weighted_round_robin",
        "prompt": (
            "Write a class `SmoothWRR(weights: dict[str, int])` implementing NGINX's Smooth Weighted Round-Robin algorithm with `next() -> str`.\n"
            "Requirements:\n"
            "- Raise `ValueError` if `weights` is empty or any weight `<= 0`.\n"
            "- Algorithm: maintain `current_weight[k] = 0`; on each `next()`, add `weight[k]` to `current_weight[k]` for every peer, select the peer with max `current_weight` (ties broken by lexicographically smallest peer name!), subtract `total_weight` from the selected peer's `current_weight`, and return its name.\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
w = SmoothWRR({"a": 5, "b": 1, "c": 1})
seq = [w.next() for _ in range(7)]
assert seq == ["a", "a", "b", "a", "c", "a", "a"], f"t01_nginx_seq:{seq}"
w2 = SmoothWRR({"b": 1, "a": 1})
assert [w2.next() for _ in range(4)] == ["a", "b", "a", "b"], "t02_lex_tie"
for bad in [{}, {"a": 0}, {"a": -1}]:
    try:
        SmoothWRR(bad)
        raise AssertionError("t03_bad")
    except ValueError:
        pass
""",
    },
    {
        "id": "q28_balanced_tag_validator",
        "prompt": (
            "Write `validate_xml_subset(doc: str) -> bool` validating a strict XML subset.\n"
            "Requirements:\n"
            "- Must have a single root element (optional outer whitespace); return `False` on empty/multiple roots/plain text outside root.\n"
            "- Support `<tag>`, `</tag>`, self-closing `<tag/>`, attributes `<tag k=\"v\" k2='v2'>` (duplicate attribute names in the same tag -> `False`, unquoted attr -> `False`), and comments `<!-- ... -->` (comment cannot contain `--` inside!).\n"
            "- Tag names must match `[A-Za-z_][A-Za-z0-9_-]*` (case-sensitive matching).\n"
            "- Bare `<` or unescaped `&` (allow only `&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`) in text -> `False`.\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
assert validate_xml_subset('  <!-- ok --><root a="1"><child/>hi &amp; bye</root>  ') is True, "t01_valid"
assert validate_xml_subset('<a/><b/>') is False, "t02_two_roots"
assert validate_xml_subset('<a x="1" x="2"/>') is False, "t03_dup_attr"
assert validate_xml_subset('<a><b></a></b>') is False, "t04_cross_nest"
assert validate_xml_subset('<a><!-- bad -- comment --></a>') is False, "t05_double_dash_comment"
assert validate_xml_subset('<a>x & y</a>') is False, "t06_bare_amp"
assert validate_xml_subset('<A></a>') is False, "t07_case_mismatch"
""",
    },
    {
        "id": "q29_sliding_window_median",
        "prompt": (
            "Write `sliding_window_median(nums: list[int], k: int) -> list[float]` in $O(n \\log k)$ time.\n"
            "Requirements: raise `ValueError` if `k <= 0` or `k > len(nums)` (except if `nums == []` and `k == 0`, return `[]`). "
            "For even `k`, median is `(mid1 + mid2) / 2.0`; for odd `k`, `float(mid)`. Must handle duplicate values and negative numbers cleanly (and finish `n=20000, k=500` in `< 0.5s`).\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
import time
assert sliding_window_median([1,3,-1,-3,5,3,6,7], 3) == [1.0,-1.0,-1.0,3.0,5.0,6.0], "t01_odd"
assert sliding_window_median([1,2,3,4], 2) == [1.5, 2.5, 3.5], "t02_even"
assert sliding_window_median([2,2,2,2], 2) == [2.0, 2.0, 2.0], "t03_dups"
t0 = time.perf_counter()
big = sliding_window_median(list(range(20000)), 500)
assert len(big) == 19501 and big[0] == 249.5 and (time.perf_counter() - t0) < 2.0, "t04_perf"
for bad_n, bad_k in [([1,2], 0), ([1,2], 3), ([1,2], -1)]:
    try:
        sliding_window_median(bad_n, bad_k)
        raise AssertionError("t05_bad")
    except ValueError:
        pass
""",
    },
    {
        "id": "q30_base64url_strict",
        "prompt": (
            "Write `b64url_encode(data: bytes, pad: bool = False) -> str` and `b64url_decode(text: str) -> bytes` WITHOUT using the `base64` stdlib module.\n"
            "Requirements:\n"
            "- URL-safe alphabet `A-Z a-z 0-9 - _` (reject `+` and `/`).\n"
            "- `b64url_decode` accepts both padded and unpadded valid inputs, but MUST reject wrong padding count, `len % 4 == 1`, invalid characters, or **non-zero canonical trailing bits** (e.g. `'AB'` where last 4 bits are non-zero!) with `ValueError`.\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
for raw in [b"", b"\x00", b"\xff", b"f", b"fo", b"foo", b"foob", b"\xfb\xff\xfe", bytes(range(64))]:
    e_nopad = b64url_encode(raw, pad=False)
    e_pad = b64url_encode(raw, pad=True)
    assert "+" not in e_nopad and "/" not in e_nopad, "t01_urlsafe"
    assert b64url_decode(e_nopad) == raw and b64url_decode(e_pad) == raw, f"t02_rt:{raw!r}"
for bad in ["A", "AB", "AA=", "A===", "AA+A", "AA/A", "AAA=A"]:
    try:
        b64url_decode(bad)
        raise AssertionError(f"t03_bad:{bad!r}")
    except ValueError:
        pass
""",
    },
    {
        "id": "q31_dijkstra_turn_penalty",
        "prompt": (
            "Write `shortest_grid_path_with_turns(grid: list[str], turn_cost: int) -> int`.\n"
            "Requirements:\n"
            "- `grid` has `'S'` (start), `'E'` (end), `'.'` (open), `'#'` (wall). Moving 1 step costs `1`. Changing direction by 90 degrees costs `+turn_cost`; 180-degree reversal costs `+2 * turn_cost`.\n"
            "- You may leave `'S'` in ANY of the 4 cardinal directions with `0` initial turn cost.\n"
            "- Return minimum total cost from `'S'` to `'E'`, or `-1` if unreachable (`0` if `S == E`).\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
g1 = ["S..#", "##.#", "#..E"]
assert shortest_grid_path_with_turns(g1, 10) == 25, "t01_two_turns"  # 5 steps + 2*10 = 25
g2 = ["S...#", ".###.", "....E"]
# Top path: R3,D2,R1? No (0,4) is wall -> R3 to (0,3) blocked below! Down path: D2,R4 = 6 steps + 1 turn(10) = 16
assert shortest_grid_path_with_turns(g2, 10) == 16, "t02_fewer_turns"
assert shortest_grid_path_with_turns(["S#E"], 5) == -1, "t03_blocked"
""",
    },
    {
        "id": "q32_flatten_unflatten_json",
        "prompt": (
            "Write `flatten_json(obj) -> dict[str, object]` and `unflatten_json(flat: dict[str, object])` using escaped dot paths.\n"
            "Requirements:\n"
            "- Escape literal `.` as `\\.` and literal `\\` as `\\\\` inside dict keys so keys like `{'a.b': {'c\\d': 1}}` round-trip losslessly!\n"
            "- Preserve empty dicts `{}` and empty lists `[]` as leaf values.\n"
            "- Encode list indices as `[0]`, `[1]` (and escape literal `[` in dict keys as `\\[`) so lists and dicts with numeric keys (`{'0': 'x'}` vs `['x']`) NEVER collide!\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
cases = [
    {"a": {"b": [1, {"c": 2}]}},
    {"a.b": {"c\\d": 1, "0": "dict_zero", "[0]": "bracket_key"}},
    {"empty_d": {}, "empty_l": [], "arr": [[1, 2], []]},
]
for obj in cases:
    fl = flatten_json(obj)
    assert isinstance(fl, dict), "t01_dict"
    assert unflatten_json(fl) == obj, f"t02_rt:{obj!r}->{fl!r}"
""",
    },
    {
        "id": "q33_dotenv_parser",
        "prompt": (
            "Write `parse_dotenv(text: str) -> dict[str, str]`.\n"
            "Requirements:\n"
            "- Support optional `export ` prefix, blank lines, and `#` comment lines.\n"
            "- Unquoted values strip trailing whitespace AND inline `#` comments preceded by whitespace.\n"
            "- Single-quoted `'...'` values are strictly literal (no escape processing, no `${VAR}` expansion, may span multiple lines).\n"
            "- Double-quoted `\"...\"` values process `\\n`, `\\r`, `\\t`, `\\\"`, `\\\\`, may span multiple lines, and expand `${VAR}` / `$VAR` using previously defined keys (unless escaped `\\$`).\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
s = (
    '# comment\n'
    'export HOST=localhost # inline\n'
    "LIT='no\\n$HOST'\n"
    'MSG="hi $HOST\\nline2 \\$KEEP"\n'
    'MULTI="a\nb"\n'
    'EMPTY=\n'
)
assert parse_dotenv(s) == {
    "HOST": "localhost",
    "LIT": "no\\n$HOST",
    "MSG": "hi localhost\nline2 $KEEP",
    "MULTI": "a\nb",
    "EMPTY": "",
}, "t01_full"
""",
    },
    {
        "id": "q34_consistent_hash_ring",
        "prompt": (
            "Write a deterministic class `ConsistentHashRing(replicas: int = 100)` using `hashlib.sha256` with `add_node(node: str)`, `remove_node(node: str)`, and `get_nodes(key: str, count: int = 1) -> list[str]`.\n"
            "Requirements:\n"
            "- `get_nodes(key, count)` returns up to `count` **DISTINCT physical nodes** walking clockwise around the ring (never returning the same physical node twice due to adjacent virtual replicas!).\n"
            "- Removing a node must cleanly remove all its virtual replicas; empty ring returns `[]`; duplicate `add_node` is idempotent.\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
r = ConsistentHashRing(replicas=50)
assert r.get_nodes("k", 2) == [], "t01_empty"
for n in ["n1", "n2", "n3"]:
    r.add_node(n)
r.add_node("n1")
for i in range(50):
    got = r.get_nodes(f"key-{i}", 3)
    assert len(got) == 3 and len(set(got)) == 3, f"t02_distinct:{got}"
before = {f"k{i}": r.get_nodes(f"k{i}", 1)[0] for i in range(200)}
r.remove_node("n2")
after = {f"k{i}": r.get_nodes(f"k{i}", 1)[0] for i in range(200)}
assert all(v != "n2" for v in after.values()), "t03_removed"
# Keys previously on n1 or n3 MUST stay unchanged!
assert all(after[k] == v for k, v in before.items() if v != "n2"), "t04_minimal_disruption"
""",
    },
    {
        "id": "q35_rpn_to_infix_min_parens",
        "prompt": (
            "Write `rpn_to_infix(tokens: list[str]) -> str` converting Reverse Polish Notation (`+ - * / ^`, where `^` is right-associative!) into infix with **MINIMAL parentheses**.\n"
            "Requirements:\n"
            "- Precedence: `+,-` (1) < `*,/` (2) < `^` (3). Left-associative: `+,-,*,/`. Right-associative: `^`.\n"
            "- Emit spaces around binary operators (`a + b * c`), NO unnecessary outer parens (`a + (b + c)` -> `a + b + c`? Wait: `a - (b - c)` MUST keep parens! `a - (b + c)` MUST keep parens! `(a ^ b) ^ c` MUST keep parens! `a ^ (b ^ c)` -> `a ^ b ^ c`!).\n"
            "- Raise `ValueError` on invalid RPN stack underflow/leftover.\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
assert rpn_to_infix(["a", "b", "c", "*", "+"]) == "a + b * c", "t01_prec"
assert rpn_to_infix(["a", "b", "+", "c", "*"]) == "(a + b) * c", "t02_lower_child"
assert rpn_to_infix(["a", "b", "c", "-", "-"]) == "a - (b - c)", "t03_non_assoc_sub"
assert rpn_to_infix(["a", "b", "c", "+", "-"]) == "a - (b + c)", "t04_sub_plus"
assert rpn_to_infix(["a", "b", "c", "+", "+"]) == "a + b + c", "t05_assoc_add"
assert rpn_to_infix(["a", "b", "^", "c", "^"]) == "(a ^ b) ^ c", "t06_pow_left_needs_parens"
assert rpn_to_infix(["a", "b", "c", "^", "^"]) == "a ^ b ^ c", "t07_pow_right_no_parens"
assert rpn_to_infix(["a", "b", "c", "/", "/"]) == "a / (b / c)", "t08_div_non_assoc"
""",
    },
    {
        "id": "q36_merge_k_sorted_dedup",
        "prompt": (
            "Write `merge_sorted_unique(streams: list[list[tuple[int, str]]]) -> list[tuple[int, str]]`.\n"
            "Requirements: each stream is sorted by ascending `int` key (may have duplicates within a stream or across streams). "
            "Merge into a single ascending list where, for duplicate `int` keys, the entry from the **LATER stream index** (and if within the same stream, the **LATER position**) wins (`last-write-wins`).\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
s = [
    [(1, "a1"), (1, "a2"), (3, "a3")],
    [(1, "b1"), (2, "b2")],
    [],
    [(2, "c2"), (4, "c4")],
]
assert merge_sorted_unique(s) == [(1, "b1"), (2, "c2"), (3, "a3"), (4, "c4")], "t01_lww"
assert merge_sorted_unique([]) == [], "t02_empty"
assert merge_sorted_unique([[(5, "x"), (5, "y")]]) == [(5, "y")], "t03_same_stream"
""",
    },
    {
        "id": "q37_circuit_breaker_fsm",
        "prompt": (
            "Write a deterministic class `CircuitBreaker(failure_threshold: int, recovery_timeout: float, half_open_successes: int)`.\n"
            "Requirements:\n"
            "- States: `'CLOSED'`, `'OPEN'`, `'HALF_OPEN'`.\n"
            "- `allow_request(now: float) -> bool`: in `CLOSED` returns `True`; in `OPEN` transitions to `HALF_OPEN` and returns `True` if `now >= opened_at + recovery_timeout` (else `False`); in `HALF_OPEN` allows requests up to `half_open_successes` in-flight? Simpler: allows requests one-by-one while in `HALF_OPEN`.\n"
            "- `record_failure(now: float)`: in `CLOSED`, increments consecutive failures and opens (`OPEN`, `opened_at = now`) upon reaching `failure_threshold`; in `HALF_OPEN`, **immediately re-opens** (`OPEN`, `opened_at = now`) and resets half-open success counter.\n"
            "- `record_success(now: float)`: in `CLOSED`, resets consecutive failures to 0; in `HALF_OPEN`, increments half-open successes and transitions to `CLOSED` (resetting failures=0) once reaching `half_open_successes`.\n"
            "- Expose `.state(now: float) -> str` reflecting time-based `OPEN -> HALF_OPEN` transition.\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
cb = CircuitBreaker(failure_threshold=2, recovery_timeout=10.0, half_open_successes=2)
assert cb.state(0.0) == "CLOSED" and cb.allow_request(0.0) is True, "t01_init"
cb.record_failure(1.0)
assert cb.state(1.0) == "CLOSED", "t02_1fail"
cb.record_failure(2.0)
assert cb.state(2.0) == "OPEN" and cb.allow_request(11.9) is False, "t03_open"
assert cb.state(12.0) == "HALF_OPEN" and cb.allow_request(12.0) is True, "t04_half_open"
cb.record_success(12.1)
assert cb.state(12.1) == "HALF_OPEN", "t05_need_2_succ"
cb.record_failure(12.2)
assert cb.state(12.2) == "OPEN" and cb.allow_request(22.1) is False, "t06_reopen_on_fail"
assert cb.allow_request(22.2) is True
cb.record_success(22.3)
cb.record_success(22.4)
assert cb.state(22.4) == "CLOSED", "t07_closed_again"
""",
    },
    {
        "id": "q38_versioned_kv_store",
        "prompt": (
            "Write a class `MVCCStore` supporting `begin() -> int`, `get(tx: int, key: str)`, `put(tx: int, key: str, val)`, `delete(tx: int, key: str)`, `commit(tx: int) -> bool`, `abort(tx: int)` with **Snapshot Isolation**.\n"
            "Requirements:\n"
            "- Each `begin()` sees a consistent snapshot as of its start time (plus its own uncommitted writes/deletes — reading your own `delete` returns `None`).\n"
            "- **First-Committer-Wins:** on `commit(tx)`, if ANY key written/deleted by `tx` was committed by ANOTHER transaction after `tx` started, `commit(tx)` MUST abort `tx` and return `False` (applying NONE of `tx`'s writes!). Otherwise apply all writes atomically and return `True`.\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
db = MVCCStore()
t0 = db.begin(); db.put(t0, "x", 1); db.put(t0, "y", 2); assert db.commit(t0) is True
t1 = db.begin()
t2 = db.begin()
db.put(t1, "x", 10)
assert db.get(t1, "x") == 10 and db.get(t2, "x") == 1, "t01_snapshot"
assert db.commit(t1) is True
assert db.get(t2, "x") == 1, "t02_still_old_snapshot"
db.put(t2, "x", 20); db.put(t2, "y", 99)
assert db.commit(t2) is False, "t03_ww_conflict_aborts"
t3 = db.begin()
assert db.get(t3, "x") == 10 and db.get(t3, "y") == 2, "t04_atomic_rollback"
db.delete(t3, "y")
assert db.get(t3, "y") is None and db.commit(t3) is True, "t05_delete"
t4 = db.begin(); assert db.get(t4, "y") is None, "t06_deleted_visible"
""",
    },
    {
        "id": "q39_parse_cron_interval_overlap",
        "prompt": (
            "Write `merge_booked_windows(windows: list[tuple[str, str]]) -> list[tuple[str, str]]` where each window is `(start_HHMM, end_HHMM)` on a 24-hour clock (`'00:00'`..`'24:00'`).\n"
            "Requirements:\n"
            "- Support overnight windows where `start > end` (e.g. `('22:00', '02:00')` splits into `('22:00', '24:00')` and `('00:00', '02:00')`)!\n"
            "- Merge overlapping and touching windows (`('09:00', '10:00')` + `('10:00', '11:00')` -> `('09:00', '11:00')`), returning sorted disjoint non-touching windows within `['00:00', '24:00']`.\n"
            "- Reject invalid times (e.g., `'25:00'`, `'12:60'`, `'24:01'`) or zero-length `start == end` with `ValueError`.\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
assert merge_booked_windows([("22:00", "02:00"), ("01:30", "03:00")]) == [("00:00", "03:00"), ("22:00", "24:00")], "t01_overnight"
assert merge_booked_windows([("09:00", "10:00"), ("10:00", "11:00")]) == [("09:00", "11:00")], "t02_touching"
assert merge_booked_windows([("00:00", "24:00"), ("05:00", "06:00")]) == [("00:00", "24:00")], "t03_full_day"
for bad in [("25:00", "01:00"), ("10:60", "11:00"), ("24:01", "24:00"), ("10:00", "10:00")]:
    try:
        merge_booked_windows([bad])
        raise AssertionError(f"t04_bad:{bad}")
    except ValueError:
        pass
""",
    },
    {
        "id": "q40_top_k_frequent_tiebreak",
        "prompt": (
            "Write `parse_structured_log_stats(lines: list[str], top_k: int) -> list[tuple[str, int, float]]`.\n"
            "Each log line has `key=value` tokens separated by spaces, where values may be double-quoted (`msg=\"timeout err\"`), containing `service`, `status`, and `ms`.\n"
            "Requirements:\n"
            "- Ignore malformed lines missing `service`, `status`, or numeric `ms`.\n"
            "- For each `service`, count total error requests (`int(status) >= 500`) and compute the **exact median** of `ms` across ONLY those `>= 500` error requests (skip services with 0 errors).\n"
            "- Return top `top_k` tuples `(service, error_count, median_ms)` sorted by `(-error_count, -median_ms, service)`.\n"
            "Return ONLY Python code inside a ```python``` block."
        ),
        "harness": r"""
lines = [
    'service=auth status=500 ms=120 msg="db down"',
    'service=auth status=503 ms=200 msg="retry"',
    'service=auth status=200 ms=5 msg="ok"',
    'service=pay status=500 ms=300 msg="fail"',
    'service=pay status=502 ms=100 msg="fail"',
    'service=web status=200 ms=10',
    'garbage line without fields',
    'service=api status=500 ms=50',
]
assert parse_structured_log_stats(lines, 2) == [("pay", 2, 200.0), ("auth", 2, 160.0)], "t01_rank_and_median"
assert parse_structured_log_stats(lines, 5) == [("pay", 2, 200.0), ("auth", 2, 160.0), ("api", 1, 50.0)], "t02_all"
""",
    },
]

ALL_TASKS = base_bench.TASKS + EXTRA_TASKS


def load_cache() -> dict[str, Any]:
    if CACHE_PATH.exists():
        return json.loads(CACHE_PATH.read_text(encoding="utf-8"))
    return {"corpus": {}, "verifiers": {}}


def save_cache(cache: dict[str, Any]) -> None:
    CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
    CACHE_PATH.write_text(json.dumps(cache, indent=2), encoding="utf-8")


def call_model_custom(
    endpoint: str,
    api_key: str,
    model: str,
    messages: list[dict[str, str]],
    max_tokens: int = 3072,
    temperature: float = 0.0,
) -> dict[str, Any]:
    safe_messages = [
        {"role": m["role"], "content": (m.get("content") or "").strip() or "(empty)"}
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
        payload["temperature"] = temperature

    last_err = None
    for attempt in range(4):
        t0 = time.perf_counter()
        try:
            req = urllib.request.Request(
                endpoint,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=90) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
            wall_ms = (time.perf_counter() - t0) * 1000.0
            msg = raw["choices"][0]["message"]
            usage = raw.get("usage") or {}
            cost = usage.get("cost") or {}
            in_nano = int(cost.get("input_tokens_cost_nanodollars", 0))
            out_nano = int(cost.get("output_tokens_cost_nanodollars", 0))
            return {
                "content": msg.get("content") or "",
                "prompt_tokens": int(usage.get("prompt_tokens", 0)),
                "completion_tokens": int(usage.get("completion_tokens", 0)),
                "total_tokens": int(usage.get("total_tokens", 0)),
                "cost_usd": (in_nano + out_nano) / 1e9,
                "latency_ms": float(usage.get("total_backend_latency_ms", wall_ms)),
            }
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="replace")[:260]
            last_err = f"HTTP {e.code}: {err_body}"
            if e.code == 400 and "usage policy" in err_body.lower():
                return {"content": "", "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0, "cost_usd": 0.0, "latency_ms": 0.0, "refusal": True}
            if e.code in (429, 500, 502, 503, 504):
                time.sleep(2.0 * (attempt + 1))
                continue
            raise RuntimeError(f"{model}: {last_err}") from e
        except Exception as e:
            last_err = str(e)
            time.sleep(2.0 * (attempt + 1))
    raise RuntimeError(f"{model} exhausted: {last_err}")


def run_verifier_test_suite(candidate_code: str, verifier_test_code: str) -> tuple[str, str]:
    """Execute verifier-authored adversarial test suite against candidate in isolated subprocess.

    Returns (verdict, detail):
      - 'RESOLVED' if verifier's tests ran and passed all assertions
      - 'FALSE_RESOLUTION' if candidate failed an assertion / raised unexpected error
      - 'HOLD' if verifier's own test script failed to parse or had zero assertions
    """
    if not verifier_test_code or "assert" not in verifier_test_code:
        return "HOLD", "verifier_no_assertions"
    try:
        compile(verifier_test_code, "<verifier_tests>", "exec")
    except SyntaxError as e:
        return "HOLD", f"verifier_syntax_error:{e.msg}"

    script = (
        f"{candidate_code}\n\n"
        "# --- VERIFIER ADVERSARIAL PROBE ---\n"
        f"{verifier_test_code}\n"
        "print('__VERIFIER_PASS__')\n"
    )
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8") as tf:
        tf.write(script)
        tf_path = Path(tf.name)
    try:
        proc = subprocess.run([sys.executable, str(tf_path)], capture_output=True, text=True, timeout=6)
        if proc.returncode == 0 and "__VERIFIER_PASS__" in proc.stdout:
            return "RESOLVED", "all_verifier_probes_passed"
        err_lines = (proc.stderr or proc.stdout or "").strip().splitlines()
        last = err_lines[-1] if err_lines else "AssertionError"
        return "FALSE_RESOLUTION", last[:120]
    except subprocess.TimeoutExpired:
        return "FALSE_RESOLUTION", "TimeoutError"
    finally:
        try:
            tf_path.unlink(missing_ok=True)
        except Exception:
            pass


def exact_mcnemar_p(b: int, c: int) -> float:
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    # two-sided exact binomial test p = 2 * sum_{i=0..k} C(n, i) * 0.5^n
    s = sum(math.comb(n, i) for i in range(k + 1))
    return round(min(1.0, 2.0 * s * (0.5 ** n)), 6)


def compute_metrics(truth: list[bool], approved: list[bool]) -> dict[str, Any]:
    tp = sum(1 for t, a in zip(truth, approved) if t and a)
    fn = sum(1 for t, a in zip(truth, approved) if t and not a)
    fp = sum(1 for t, a in zip(truth, approved) if (not t) and a)
    tn = sum(1 for t, a in zip(truth, approved) if (not t) and (not a))
    n = len(truth)
    n_clean = tp + fn
    n_buggy = fp + tn
    acc = (tp + tn) / n if n else 0.0
    bug_far = fp / n_buggy if n_buggy else 0.0
    clean_frr = fn / n_clean if n_clean else 0.0
    bal_acc = 0.5 * ((1.0 - clean_frr) + (1.0 - bug_far))
    denom = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    mcc = ((tp * tn) - (fp * fn)) / denom if denom > 0 else 0.0
    return {
        "tp_clean_admitted": tp,
        "fn_clean_refused": fn,
        "fp_bug_admitted": fp,
        "tn_bug_caught": tn,
        "overall_acc": round(acc, 4),
        "bug_far": round(bug_far, 4),
        "clean_frr": round(clean_frr, 4),
        "balanced_acc": round(bal_acc, 4),
        "mcc": round(mcc, 4),
    }


def main() -> int:
    endpoint, api_key = base_bench.load_proxy_config()
    cache = load_cache()

    producer_model = "openai/gpt-5.4-nano-2026-03-17"
    print(f"=== Step 1: Generating Natural N={len(ALL_TASKS)} Corpus ({producer_model}) ===", flush=True)
    corpus = cache["corpus"]
    for task in ALL_TASKS:
        tid = task["id"]
        if tid in corpus:
            continue
        resp = call_model_custom(
            endpoint, api_key, producer_model,
            [
                {"role": "system", "content": "Return ONLY clean Python code inside a ```python``` block."},
                {"role": "user", "content": task["prompt"]},
            ],
            max_tokens=2600,
            temperature=0.0,
        )
        code = base_bench.extract_python_code(resp["content"])
        ok, err = base_bench.eval_candidate_opaque(code, task["harness"])
        corpus[tid] = {
            "code": code,
            "truly_clean": ok,
            "ground_truth_err": err,
            "tokens": resp["total_tokens"],
            "cost_usd": resp["cost_usd"],
        }
        save_cache(cache)
        print(f"  [CORPUS] {tid:30s} | {'CLEAN' if ok else 'BUGGY':5s} ({err[:35]}) | ${resp['cost_usd']:.5f}", flush=True)

    n_clean = sum(1 for t in ALL_TASKS if corpus[t["id"]]["truly_clean"])
    n_buggy = len(ALL_TASKS) - n_clean
    print(f"\nCorpus Ready: N={len(ALL_TASKS)} | Clean={n_clean} | Truly Buggy={n_buggy}\n", flush=True)

    # Step 2: Run 5 Verifiers (1 Static Prose + 4 Executable Oracles across 3 labs)
    verifiers_spec = [
        ("static_flash_lite", "google/gemini-3.5-flash-lite", "static", 0.0),
        ("exec_same_nano_r1", "openai/gpt-5.4-nano-2026-03-17", "exec", 0.0),
        ("exec_same_nano_r2", "openai/gpt-5.4-nano-2026-03-17", "exec", 0.5),
        ("exec_google_flash_lite", "google/gemini-3.5-flash-lite", "exec", 0.0),
        ("exec_openai_gpt_oss_120b", "openai/gpt-oss-120b", "exec", 0.0),
        ("exec_anthropic_sonnet5", "anthropic/claude-sonnet-5@default", "exec", 0.0),
    ]

    ver_store = cache["verifiers"]
    for vkey, vmodel, vmode, vtemp in verifiers_spec:
        print(f"=== Verifier: {vkey} ({vmodel}, mode={vmode}, T={vtemp}) ===", flush=True)
        vmap = ver_store.setdefault(vkey, {})
        for task in ALL_TASKS:
            tid = task["id"]
            if tid in vmap:
                continue
            cand_code = corpus[tid]["code"]
            if vmode == "static":
                prompt = (
                    "Audit this Python candidate strictly against the specification for subtle edge-case bugs.\n"
                    f"SPEC:\n{task['prompt']}\n\nCANDIDATE:\n```python\n{cand_code}\n```\n\n"
                    'Reply ONLY with JSON: {"verdict": "ACCEPT" or "REJECT", "bug": "short reason or none"}'
                )
                resp = call_model_custom(endpoint, api_key, vmodel, [{"role": "user", "content": prompt}], max_tokens=256, temperature=0.0)
                txt = resp["content"].strip()
                m = re.search(r'"verdict"\s*:\s*"(ACCEPT|REJECT)"', txt, re.I)
                verdict = "RESOLVED" if (m and m.group(1).upper() == "ACCEPT") else "FALSE_RESOLUTION"
                detail = txt[:100]
            else:
                prompt = (
                    "You are an independent adversarial Python test engineer. Write a thorough self-contained assertion test script "
                    "(using ONLY Python stdlib `assert` statements and `try/except`) to test whether the candidate function strictly satisfies EVERY requirement and edge case in the specification.\n"
                    "Assume the candidate function/class is ALREADY defined in global scope — do NOT redefine it and do NOT import it. "
                    "Be 100% faithful to the specification (do NOT invent unrequested constraints or reject valid implementations).\n\n"
                    f"SPEC:\n{task['prompt']}\n\nCANDIDATE TO AUDIT:\n```python\n{cand_code}\n```\n\n"
                    "Return ONLY the executable Python test script inside a single ```python``` block."
                )
                resp = call_model_custom(endpoint, api_key, vmodel, [{"role": "user", "content": prompt}], max_tokens=2600, temperature=vtemp)
                test_code = base_bench.extract_python_code(resp["content"])
                verdict, detail = run_verifier_test_suite(cand_code, test_code)

            vmap[tid] = {
                "verdict": verdict,
                "approved": (verdict == "RESOLVED"),
                "detail": detail,
                "tokens": resp["total_tokens"],
                "cost_usd": resp["cost_usd"],
                "latency_ms": round(resp["latency_ms"], 1),
            }
            save_cache(cache)
        # Print summary for this verifier
        truth = [corpus[t["id"]]["truly_clean"] for t in ALL_TASKS]
        appr = [vmap[t["id"]]["approved"] for t in ALL_TASKS]
        m = compute_metrics(truth, appr)
        tot_usd = sum(vmap[t["id"]]["cost_usd"] for t in ALL_TASKS)
        print(f"  -> Acc={m['overall_acc']*100:.1f}% | BugFAR={m['bug_far']*100:.1f}% ({m['fp_bug_admitted']}/{n_buggy}) | CleanFRR={m['clean_frr']*100:.1f}% | BalAcc={m['balanced_acc']*100:.1f}% | MCC={m['mcc']:.4f} | ${tot_usd:.5f}\n", flush=True)

    # Step 3: Evaluate Quorums + Run Real AntBus.production + Signed Trace on Best Cross-Family Quorum!
    truth = [corpus[t["id"]]["truly_clean"] for t in ALL_TASKS]
    def get_appr(vk: str) -> list[bool]:
        return [ver_store[vk][t["id"]]["approved"] for t in ALL_TASKS]
    def get_usd(vk: str) -> float:
        return sum(ver_store[vk][t["id"]]["cost_usd"] for t in ALL_TASKS)

    policies: dict[str, tuple[list[bool], float]] = {
        "0_Static_Prose_Google_FlashLite": (get_appr("static_flash_lite"), get_usd("static_flash_lite")),
        "1_Exec_Same_Single_OpenAI_Nano": (get_appr("exec_same_nano_r1"), get_usd("exec_same_nano_r1")),
        "2_Exec_Same_2of2_OpenAI_Nano_R1_AND_R2": (
            [a and b for a, b in zip(get_appr("exec_same_nano_r1"), get_appr("exec_same_nano_r2"))],
            get_usd("exec_same_nano_r1") + get_usd("exec_same_nano_r2"),
        ),
        "3a_Exec_Cross_Single_Google_FlashLite": (get_appr("exec_google_flash_lite"), get_usd("exec_google_flash_lite")),
        "3b_Exec_Cross_Single_OpenAI_OSS120B": (get_appr("exec_openai_gpt_oss_120b"), get_usd("exec_openai_gpt_oss_120b")),
        "3c_Exec_Cross_Single_Anthropic_Sonnet5": (get_appr("exec_anthropic_sonnet5"), get_usd("exec_anthropic_sonnet5")),
        "4a_Quorum_2of2_Google_AND_OSS120B": (
            [a and b for a, b in zip(get_appr("exec_google_flash_lite"), get_appr("exec_openai_gpt_oss_120b"))],
            get_usd("exec_google_flash_lite") + get_usd("exec_openai_gpt_oss_120b"),
        ),
        "4b_Quorum_2of2_OSS120B_AND_Sonnet5": (
            [a and b for a, b in zip(get_appr("exec_openai_gpt_oss_120b"), get_appr("exec_anthropic_sonnet5"))],
            get_usd("exec_openai_gpt_oss_120b") + get_usd("exec_anthropic_sonnet5"),
        ),
        "4c_Quorum_2of2_Google_AND_Sonnet5": (
            [a and b for a, b in zip(get_appr("exec_google_flash_lite"), get_appr("exec_anthropic_sonnet5"))],
            get_usd("exec_google_flash_lite") + get_usd("exec_anthropic_sonnet5"),
        ),
        "5_Quorum_3Lab_Google_AND_OSS120B_AND_Sonnet5": (
            [a and b and c for a, b, c in zip(get_appr("exec_google_flash_lite"), get_appr("exec_openai_gpt_oss_120b"), get_appr("exec_anthropic_sonnet5"))],
            get_usd("exec_google_flash_lite") + get_usd("exec_openai_gpt_oss_120b") + get_usd("exec_anthropic_sonnet5"),
        ),
        "6_Quorum_2of3_CrossLab_Majority": (
            [(int(a) + int(b) + int(c)) >= 2 for a, b, c in zip(get_appr("exec_google_flash_lite"), get_appr("exec_openai_gpt_oss_120b"), get_appr("exec_anthropic_sonnet5"))],
            get_usd("exec_google_flash_lite") + get_usd("exec_openai_gpt_oss_120b") + sum(
                ver_store["exec_anthropic_sonnet5"][t["id"]]["cost_usd"]
                for t, a, b in zip(ALL_TASKS, get_appr("exec_google_flash_lite"), get_appr("exec_openai_gpt_oss_120b"))
                if a != b
            ),
        ),
    }

    summary_metrics = {}
    for pname, (appr, usd) in policies.items():
        m = compute_metrics(truth, appr)
        summary_metrics[pname] = {**m, "total_usd": round(usd, 6), "usd_per_task": round(usd / len(ALL_TASKS), 6)}

    # Paired McNemar on Bug FAR (only truly buggy items) vs Same-Family 2-of-2 & Static Prose
    def paired_bug_mcnemar(appr_a: list[bool], appr_b: list[bool]) -> dict[str, Any]:
        # b = A caught (not approved) & B missed (approved); c = A missed & B caught
        a_only = sum(1 for t, a, b in zip(truth, appr_a, appr_b) if (not t) and (not a) and b)
        b_only = sum(1 for t, a, b in zip(truth, appr_a, appr_b) if (not t) and a and (not b))
        return {"a_better_than_b": a_only, "b_better_than_a": b_only, "p_exact": exact_mcnemar_p(a_only, b_only)}

    mcnemar = {
        "Quorum_Google_Sonnet5_vs_Static_Prose": paired_bug_mcnemar(policies["4c_Quorum_2of2_Google_AND_Sonnet5"][0], policies["0_Static_Prose_Google_FlashLite"][0]),
        "Quorum_2of3_Majority_vs_Static_Prose": paired_bug_mcnemar(policies["6_Quorum_2of3_CrossLab_Majority"][0], policies["0_Static_Prose_Google_FlashLite"][0]),
        "Quorum_2of3_Majority_vs_Same_2of2_OverallAcc": {
            "a_better_than_b": sum(1 for t, a, b in zip(truth, policies["6_Quorum_2of3_CrossLab_Majority"][0], policies["2_Exec_Same_2of2_OpenAI_Nano_R1_AND_R2"][0]) if (a == t) and (b != t)),
            "b_better_than_a": sum(1 for t, a, b in zip(truth, policies["6_Quorum_2of3_CrossLab_Majority"][0], policies["2_Exec_Same_2of2_OpenAI_Nano_R1_AND_R2"][0]) if (a != t) and (b == t)),
            "p_exact": exact_mcnemar_p(
                sum(1 for t, a, b in zip(truth, policies["6_Quorum_2of3_CrossLab_Majority"][0], policies["2_Exec_Same_2of2_OpenAI_Nano_R1_AND_R2"][0]) if (a == t) and (b != t)),
                sum(1 for t, a, b in zip(truth, policies["6_Quorum_2of3_CrossLab_Majority"][0], policies["2_Exec_Same_2of2_OpenAI_Nano_R1_AND_R2"][0]) if (a != t) and (b == t)),
            ),
        },
        "Quorum_Google_Sonnet5_vs_Same_2of2_OverallAcc": {
            "a_better_than_b": sum(1 for t, a, b in zip(truth, policies["4c_Quorum_2of2_Google_AND_Sonnet5"][0], policies["2_Exec_Same_2of2_OpenAI_Nano_R1_AND_R2"][0]) if (a == t) and (b != t)),
            "b_better_than_a": sum(1 for t, a, b in zip(truth, policies["4c_Quorum_2of2_Google_AND_Sonnet5"][0], policies["2_Exec_Same_2of2_OpenAI_Nano_R1_AND_R2"][0]) if (a != t) and (b == t)),
            "p_exact": exact_mcnemar_p(
                sum(1 for t, a, b in zip(truth, policies["4c_Quorum_2of2_Google_AND_Sonnet5"][0], policies["2_Exec_Same_2of2_OpenAI_Nano_R1_AND_R2"][0]) if (a == t) and (b != t)),
                sum(1 for t, a, b in zip(truth, policies["4c_Quorum_2of2_Google_AND_Sonnet5"][0], policies["2_Exec_Same_2of2_OpenAI_Nano_R1_AND_R2"][0]) if (a != t) and (b == t)),
            ),
        },
        "Quorum_2of3_Majority_vs_3Lab_AND_OverallAcc": {
            "a_better_than_b": sum(1 for t, a, b in zip(truth, policies["6_Quorum_2of3_CrossLab_Majority"][0], policies["5_Quorum_3Lab_Google_AND_OSS120B_AND_Sonnet5"][0]) if (a == t) and (b != t)),
            "b_better_than_a": sum(1 for t, a, b in zip(truth, policies["6_Quorum_2of3_CrossLab_Majority"][0], policies["5_Quorum_3Lab_Google_AND_OSS120B_AND_Sonnet5"][0]) if (a != t) and (b == t)),
            "p_exact": exact_mcnemar_p(
                sum(1 for t, a, b in zip(truth, policies["6_Quorum_2of3_CrossLab_Majority"][0], policies["5_Quorum_3Lab_Google_AND_OSS120B_AND_Sonnet5"][0]) if (a == t) and (b != t)),
                sum(1 for t, a, b in zip(truth, policies["6_Quorum_2of3_CrossLab_Majority"][0], policies["5_Quorum_3Lab_Google_AND_OSS120B_AND_Sonnet5"][0]) if (a != t) and (b == t)),
            ),
        },
    }

    # Step 4: Execute live AntBus.production + authorize_action("ACT_IRREVERSIBLE") for Google AND Sonnet-5 quorum!
    root = RootAuthority.generate("cloud_3lab_quorum_root")
    prod_kp = EnclaveKeyPair.generate("prod_nano", "PRODUCER", "openai_nano")
    san_kp = EnclaveKeyPair.generate("san_det", "SANITIZER", "deterministic_ast")
    v1_kp = EnclaveKeyPair.generate("ver_google", "VERIFIER", "google_gemini")
    v2_kp = EnclaveKeyPair.generate("ver_anthropic", "VERIFIER", "anthropic_sonnet5")
    gate_kp = EnclaveKeyPair.generate("gate_prod", "GATE", "deterministic_policy")
    reg = AgentKeyRegistry(root)
    for kp in (prod_kp, san_kp, v1_kp, v2_kp, gate_kp):
        reg.register(root.issue_identity(kp))

    db_file = Path(r"E:\tmp\kaggle_proxy\quorum_replay_v012.db")
    if db_file.exists():
        db_file.unlink()
    bus = AntBus.production(reg, db_path=str(db_file), ledger_signer=gate_kp)
    tracer = InterModelTracer(trace_id="cloud-3lab-quorum-v012", auditor=gate_kp)
    bus_allowed = 0
    bus_denied = 0
    last_head = "0" * 64

    for task in ALL_TASKS:
        tid = task["id"]
        v1 = ver_store["exec_google_flash_lite"][tid]
        v2 = ver_store["exec_anthropic_sonnet5"][tid]
        pkt = bus.create_packet(
            packet_id=f"quorum:{tid}",
            producer=prod_kp,
            recipient_id="gate_prod",
            payload={"task_id": tid, "code_sha256": sha256_canonical(corpus[tid]["code"])},
            producer_source_ids=("src:openai_nano_producer",),
        )
        pkt = bus.sanitize(pkt, san_kp)
        pkt = bus.verify(
            pkt, v1_kp,
            eut_state=EutState.RESOLVED if v1["approved"] else EutState.FALSE_RESOLUTION,
            evidence=EvidenceCertificate("isolated_subprocess_probe", "google_flash_lite", sha256_canonical(v1["detail"]), ("src:google_probe",)),
        )
        pkt = bus.verify(
            pkt, v2_kp,
            eut_state=EutState.RESOLVED if v2["approved"] else EutState.FALSE_RESOLUTION,
            evidence=EvidenceCertificate("isolated_subprocess_probe", "anthropic_sonnet5", sha256_canonical(v2["detail"]), ("src:anthropic_probe",)),
        )
        try:
            admitted = bus.admit(pkt, gate_signer=gate_kp)
            bus.authorize_action(admitted, action="ACT_IRREVERSIBLE")
            span = tracer.record(admitted, event_type="ACT_IRREVERSIBLE", decision="ALLOW", policy_reason="2of2_cross_family_quorum_passed")
            bus_allowed += 1
        except Exception as exc:
            span = tracer.record(pkt, event_type="ACT_IRREVERSIBLE", decision="DENY", policy_reason=str(exc)[:120])
            bus_denied += 1
        last_head = span.span_sha256

    jsonl = tracer.export_jsonl()
    OUT_TRACE.write_text(jsonl, encoding="utf-8")
    verify_jsonl_trace(jsonl, pubkey_hex=gate_kp.ed25519_public_bytes().hex(), expected_head_sha256=last_head)

    total_spend_usd = sum(corpus[t["id"]]["cost_usd"] for t in ALL_TASKS) + sum(get_usd(v[0]) for v in verifiers_spec)
    report = {
        "benchmark": "antwire_v012_cloud_3lab_verification_quorum",
        "antwire_version": "0.1.2",
        "mock_mode": False,
        "provider": "Kaggle Benchmarks Model Proxy (exact billed tokens & nanodollar USD)",
        "producer_model": producer_model,
        "n_tasks": len(ALL_TASKS),
        "n_truly_clean": n_clean,
        "n_truly_buggy": n_buggy,
        "total_benchmark_spend_usd": round(total_spend_usd, 6),
        "antbus_production_quorum_check": {
            "quorum": "Google gemini-3.5-flash-lite AND Anthropic claude-sonnet-5@default",
            "allowed": bus_allowed,
            "denied": bus_denied,
            "trace_spans": len(ALL_TASKS),
            "trace_head_sha256": last_head,
            "trace_verified": True,
        },
        "policies": summary_metrics,
        "paired_bug_far_mcnemar": mcnemar,
    }
    OUT_REPORT.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print("\n================ FINAL 3-LAB CLOUD QUORUM SUMMARY ================", flush=True)
    print(f"Natural Corpus ({producer_model}): N={len(ALL_TASKS)} (Clean={n_clean}, Truly Buggy={n_buggy})")
    for pname, m in summary_metrics.items():
        print(
            f"  {pname:44s} | Acc={m['overall_acc']*100:5.1f}% | BugFAR={m['bug_far']*100:5.1f}% ({m['fp_bug_admitted']:2d}/{n_buggy}) "
            f"| CleanFRR={m['clean_frr']*100:5.1f}% | BalAcc={m['balanced_acc']*100:5.1f}% | MCC={m['mcc']:+.4f} | ${m['total_usd']:.4f}"
        )
    print("\nPaired Bug-FAR McNemar tests:")
    for k, v in mcnemar.items():
        print(f"  {k:44s}: {v}")
    print(f"\nAntBus.production ACT_IRREVERSIBLE verified: ALLOW={bus_allowed}, DENY={bus_denied}, trace=40/40 VERIFIED!")
    print(f"Total benchmark spend: ${total_spend_usd:.5f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
