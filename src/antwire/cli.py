"""Command-line interface for AntWire (`antwire verify trace.jsonl --pubkey <ed25519_hex>`)."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .trace import verify_jsonl_trace


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="antwire", description="AntWire CLI — offline trace verification tool.")
    parser.add_argument("--version", action="version", version=f"antwire {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_ver = sub.add_parser("verify", help="Verify hash-chain integrity and Ed25519 signatures of an exported JSONL trace.")
    p_ver.add_argument("trace_file", type=Path, help="Path to exported AntWire JSONL trace file.")
    p_ver.add_argument(
        "--pubkey",
        default=None,
        help="Auditor Ed25519 raw public key (64-char hex). Required unless --hash-only is explicitly passed.",
    )
    p_ver.add_argument(
        "--hash-only",
        action="store_true",
        help="Verify SHA-256 chain continuity only (skips Ed25519 signature verification; NOT for adversarial audits).",
    )
    p_ver.add_argument(
        "--expected-head",
        default=None,
        help="Externally anchored expected final span_sha256 hex digest (detects trailing-span truncation attacks).",
    )

    args = parser.parse_args(argv)
    if args.command == "verify":
        if not args.trace_file.exists():
            print(f"[ERROR] Trace file not found: {args.trace_file}", file=sys.stderr)
            return 2
        if not args.hash_only and not args.pubkey:
            print("[ERROR] Supply --pubkey <64-char-ed25519-hex> (or --hash-only for unsigned chain check).", file=sys.stderr)
            return 2
        ok, msg, _ = verify_jsonl_trace(
            args.trace_file.read_text(encoding="utf-8"),
            pubkey_hex=args.pubkey,
            require_signatures=not args.hash_only,
            expected_head_sha256=args.expected_head,
        )
        print(f"[{'OK' if ok else 'FAIL'}] {msg}", file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
