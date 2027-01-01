"""Schema-constrained, string-typed, fail-closed TOON (Token-Oriented Object Notation) tabular boundary rendering adapter for AntWire.

Design invariant (strict 3-layer separation):
  1. Wire & Ed25519 signature truth: ALWAYS Canonical JSON in `antwire.types` — NEVER TOON.
  2. Single heterogeneous LLM verdict outputs: ALWAYS Compact JSON + constrained decoding.
  3. Uniform tabular batch LLM inputs (claims, evidence tables, verification matrices):
     TOON may be used as a **string-typed tabular boundary rendering** (`parse_toon_table_strict` returns
     `dict[str, str]`; not general typed round-trip serialization) with a **Gate-Owned `[N]` header**
     so any silent row omission or column corruption triggers deterministic `ToonOmissionError` -> `HOLD`.
"""
from __future__ import annotations

import csv
import io
import re
from typing import Any, Sequence

_HEADER_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\[(\d+)\]\{([^}]+)\}:\s*$")
_UNESCAPE_RE = re.compile(r"\\([\\nr])")
_UNESCAPE_MAP = {"\\": "\\", "n": "\n", "r": "\r"}


def _escape_cell(val: str) -> str:
    return val.replace("\\", "\\\\").replace("\r", "\\r").replace("\n", "\\n")


def _unescape_cell(val: str) -> str:
    return _UNESCAPE_RE.sub(lambda m: _UNESCAPE_MAP[m.group(1)], val)


class ToonFormatError(ValueError):
    """Raised on malformed TOON headers, escaping, or column-count mismatches."""


class ToonOmissionError(ToonFormatError):
    """Raised when actual row count diverges from declared or Gate-expected `[N]` (anti-omission check)."""


def _format_cell(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    return str(val)


def render_toon_table(table_name: str, fields: Sequence[str], rows: Sequence[dict[str, Any]]) -> str:
    """Renders uniform flat records into strict CSV-escaped TOON with Gate-owned `[N]` row count header."""
    if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", table_name):
        raise ToonFormatError(f"Invalid TOON table name: {table_name!r}")
    if not fields:
        raise ToonFormatError("TOON fields must be non-empty.")
    field_list = list(fields)
    if len(set(field_list)) != len(field_list):
        raise ToonFormatError(f"Duplicate TOON field names are forbidden: {field_list!r}")
    for f in field_list:
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", f):
            raise ToonFormatError(f"Invalid TOON field name: {f!r}")

    lines = [f"{table_name}[{len(rows)}]{{{','.join(field_list)}}}:"]
    for row in rows:
        buf = io.StringIO()
        writer = csv.writer(buf, delimiter=",", quotechar='"', quoting=csv.QUOTE_MINIMAL, lineterminator="")
        writer.writerow([_escape_cell(_format_cell(row.get(f))) for f in field_list])
        encoded_row = buf.getvalue()
        lines.append("  " + encoded_row)
    return "\n".join(lines)


def parse_toon_table_strict(
    text: str,
    expected_table: str | None = None,
    expected_fields: Sequence[str] | None = None,
    expected_count: int | None = None,
) -> list[dict[str, str]]:
    """Fail-closed TOON parser enforcing exact schema and Gate-owned `[N]` anti-omission count check."""
    non_empty = [ln for ln in text.splitlines() if ln.strip()]
    if not non_empty:
        raise ToonFormatError("Empty TOON input.")

    m = _HEADER_RE.match(non_empty[0].strip())
    if not m:
        raise ToonFormatError(f"Invalid TOON header: {non_empty[0]!r}")
    table_name, declared_n_str, fields_str = m.group(1), m.group(2), m.group(3)
    declared_n = int(declared_n_str)
    fields = [f.strip() for f in fields_str.split(",") if f.strip()]
    if len(set(fields)) != len(fields):
        raise ToonFormatError(f"Duplicate TOON field names in header: {fields!r}")

    if expected_table is not None and table_name != expected_table:
        raise ToonFormatError(f"Table mismatch: expected {expected_table!r}, got {table_name!r}")
    if expected_fields is not None and fields != list(expected_fields):
        raise ToonFormatError(f"Field mismatch: expected {list(expected_fields)!r}, got {fields!r}")
    if expected_count is not None and declared_n != expected_count:
        raise ToonOmissionError(f"Header [N] mismatch against Gate ledger: declared {declared_n}, expected {expected_count}")

    data_lines = non_empty[1:]
    if len(data_lines) != declared_n:
        raise ToonOmissionError(f"Row count omission/overflow: declared [{declared_n}], parsed {len(data_lines)} rows")
    if expected_count is not None and len(data_lines) != expected_count:
        raise ToonOmissionError(f"Gate count check failed: expected {expected_count} rows, parsed {len(data_lines)}")

    parsed: list[dict[str, str]] = []
    for idx, raw_ln in enumerate(data_lines):
        if not raw_ln.startswith("  "):
            raise ToonFormatError(f"Row {idx} missing 2-space TOON indentation.")
        row_text = raw_ln[2:]
        cells = next(csv.reader([row_text], delimiter=",", quotechar='"'))
        if len(cells) != len(fields):
            raise ToonFormatError(f"Row {idx} column mismatch: expected {len(fields)}, got {len(cells)}")
        parsed.append({k: _unescape_cell(v) for k, v in zip(fields, cells)})
    return parsed
