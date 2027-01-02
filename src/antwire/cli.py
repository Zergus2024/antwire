"""Command-line interface for AntWire (`antwire verify trace.jsonl --pubkey <ed25519_hex>`)."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .bus import SqliteReplayStore
from .crypto import AgentKeyRegistry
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
        help="Auditor Ed25519 raw public key (64-char hex). Required unless --identities or --hash-only is passed.",
    )
    p_ver.add_argument(
        "--identities",
        type=Path,
        default=None,
        help="Path to Root-CA signed identities.json (enforces signer role {GATE,AUDITOR} and revocation list).",
    )
    p_ver.add_argument(
        "--root-pubkey",
        default=None,
        help="Pinned Root CA Ed25519 public key hex (required when using --identities).",
    )
    p_ver.add_argument(
        "--min-snapshot-seq",
        type=int,
        default=0,
        help="Minimum accepted registry snapshot_seq (optional anti-rollback floor when using --identities).",
    )
    p_ver.add_argument(
        "--replay-db",
        type=Path,
        default=None,
        help="Optional SqliteReplayStore path for persistent registry anti-rollback enforcement when using --identities.",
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
        if not args.hash_only and not args.pubkey and not args.identities:
            print(
                "[ERROR] Supply --pubkey <64-char-hex>, or --identities <file> --root-pubkey <64-char-hex> "
                "(or --hash-only for unsigned chain check).",
                file=sys.stderr,
            )
            return 2
        reg = None
        store = None
        try:
            if args.identities:
                if not args.identities.exists():
                    print(f"[ERROR] Identities file not found: {args.identities}", file=sys.stderr)
                    return 2
                if not args.root_pubkey:
                    print("[ERROR] --root-pubkey <64-char-hex> is required with --identities to pin the trusted Root CA.", file=sys.stderr)
                    return 2
                store = SqliteReplayStore(args.replay_db) if args.replay_db else None
                try:
                    reg = AgentKeyRegistry.load_identities_json(
                        args.identities,
                        expected_root_pubkey_hex=args.root_pubkey,
                        min_snapshot_seq=args.min_snapshot_seq,
                        replay_store=store,
                    )
                except Exception as exc:
                    print(f"[FAIL] Registry verification failed: {exc}", file=sys.stderr)
                    return 1
            ok, msg, _ = verify_jsonl_trace(
                args.trace_file.read_text(encoding="utf-8"),
                registry=reg,
                pubkey_hex=args.pubkey,
                require_signatures=not args.hash_only,
                expected_head_sha256=args.expected_head,
            )
            print(f"[{'OK' if ok else 'FAIL'}] {msg}", file=sys.stdout if ok else sys.stderr)
            return 0 if ok else 1
        finally:
            if store is not None:
                store.close()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
