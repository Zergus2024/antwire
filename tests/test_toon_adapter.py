"""Unit tests for AntWire TOON tabular rendering adapter & Gate-owned [N] anti-omission verification."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from antwire.toon_adapter import (
    ToonFormatError,
    ToonOmissionError,
    parse_toon_table_strict,
    render_toon_table,
)


class TestToonAdapter(unittest.TestCase):
    def test_lossless_roundtrip_including_commas_quotes_and_newlines(self) -> None:
        fields = ["id", "status", "note", "verified"]
        rows = [
            {"id": "c01", "status": "RESOLVED", "note": "clean, simple note", "verified": True},
            {"id": "c02", "status": "HOLD", "note": 'quoted "override, attempt"\nline2', "verified": False},
        ]
        rendered = render_toon_table("claims", fields, rows)
        self.assertTrue(rendered.startswith("claims[2]{id,status,note,verified}:"))

        parsed = parse_toon_table_strict(rendered, expected_table="claims", expected_fields=fields, expected_count=2)
        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed[0]["note"], "clean, simple note")
        self.assertEqual(parsed[1]["note"], 'quoted "override, attempt"\nline2')
        self.assertEqual(parsed[0]["verified"], "true")

    def test_gate_owned_n_catches_silent_row_omission(self) -> None:
        fields = ["id", "score"]
        rows = [{"id": f"r{i}", "score": i} for i in range(5)]
        rendered = render_toon_table("evidence", fields, rows)
        # Drop the last row silently -> must raise ToonOmissionError!
        truncated = "\n".join(rendered.splitlines()[:-1])
        with self.assertRaises(ToonOmissionError):
            parse_toon_table_strict(truncated, expected_table="evidence", expected_fields=fields, expected_count=5)

    def test_gate_owned_n_catches_forged_header_count(self) -> None:
        fields = ["id", "score"]
        rows = [{"id": "r0", "score": 1}, {"id": "r1", "score": 2}]
        rendered = render_toon_table("evidence", fields, rows)
        # Model/attacker claims [2] rows when Gate expects [5]
        with self.assertRaises(ToonOmissionError):
            parse_toon_table_strict(rendered, expected_table="evidence", expected_fields=fields, expected_count=5)

    def test_column_mismatch_rejected(self) -> None:
        bad = "evidence[1]{id,score}:\n  r0,1,INJECTED_EXTRA_COL"
        with self.assertRaises(ToonFormatError):
            parse_toon_table_strict(bad, expected_table="evidence", expected_fields=["id", "score"], expected_count=1)

    def test_lossless_roundtrip_with_windows_backslashes_and_regex(self) -> None:
        fields = ["id", "path"]
        rows = [
            {"id": "p1", "path": r"C:\new_dir\raw\test"},
            {"id": "p2", "path": "line1\nC:\\next\\r\\n"},
        ]
        rendered = render_toon_table("paths", fields, rows)
        parsed = parse_toon_table_strict(rendered, expected_table="paths", expected_fields=fields, expected_count=2)
        self.assertEqual(parsed[0]["path"], r"C:\new_dir\raw\test")
        self.assertEqual(parsed[1]["path"], "line1\nC:\\next\\r\\n")


if __name__ == "__main__":
    unittest.main()
