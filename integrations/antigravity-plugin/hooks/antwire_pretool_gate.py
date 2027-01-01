"""AntWire Layer-2 Deterministic PreToolUse Gate Hook for Google Antigravity.

Runs OUTSIDE the model's trust boundary before `run_command` executes.
Conforms strictly to Antigravity's protojson PreToolUse stdout contract:
  - Emits ONLY valid camelCase JSON keys (`decision`, `reason`) and exits 0.
  - Default mode (`ANTWIRE_GATE_MODE=ask`): escalates irreversible commands without a valid
    AntWire receipt to `"force_ask"` so the user explicitly approves.
  - Strict mode (`ANTWIRE_GATE_MODE=strict`): emits `"deny"` without a valid receipt.
  - Benign commands pass immediately with `{"decision": "allow"}`.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any

IRREVERSIBLE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("git_force_push", re.compile(r"\bgit\s+push\b.*(?:--force\b|--force-with-lease\b|\s-f\b)", re.IGNORECASE)),
    ("git_reset_hard", re.compile(r"\bgit\s+reset\s+--hard\b", re.IGNORECASE)),
    ("sql_destructive", re.compile(r"\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA|VIEW)|TRUNCATE\s+TABLE)\b", re.IGNORECASE)),
    ("package_publish", re.compile(r"\b(?:uv\s+publish|twine\s+upload|npm\s+publish|cargo\s+publish)\b", re.IGNORECASE)),
    ("cloud_destructive", re.compile(r"\b(?:gcloud\s+projects\s+delete|terraform\s+destroy|kubectl\s+delete|gsutil\s+rm|gcloud\s+storage\s+rm)\b", re.IGNORECASE)),
    ("fs_recursive_delete", re.compile(r"(?:\brm\s+-[a-z]*r[a-z]*f\b|\brm\s+-[a-z]*f[a-z]*r\b)", re.IGNORECASE)),
)


def _data_dir() -> Path:
    env_dir = os.environ.get("PLUGIN_DATA")
    if env_dir:
        p = Path(env_dir)
    else:
        p = Path(__file__).resolve().parents[1] / ".data"
    p.mkdir(parents=True, exist_ok=True)
    return p


def _append_audit(record: dict[str, Any]) -> None:
    try:
        audit_file = _data_dir() / "gate_audit.jsonl"
        with audit_file.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    except OSError:
        pass


def _has_valid_receipt(cmd: str) -> tuple[bool, str]:
    cmd_hash = hashlib.sha256(cmd.strip().encode("utf-8")).hexdigest()
    receipt_path = _data_dir() / "admitted_actions" / f"{cmd_hash}.json"
    if not receipt_path.exists():
        return False, cmd_hash
    try:
        data = json.loads(receipt_path.read_text(encoding="utf-8"))
        exp = float(data.get("expires_at", 0.0))
        if exp > time.time() and data.get("action") == "ACT_IRREVERSIBLE":
            return True, cmd_hash
    except (OSError, ValueError, TypeError):
        pass
    return False, cmd_hash


def main() -> int:
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        print(json.dumps({"decision": "allow"}))
        return 0

    tool_call = payload.get("toolCall") or {}
    tool_name = str(tool_call.get("name", ""))
    args = tool_call.get("args") or {}
    cmd = str(args.get("CommandLine") or args.get("command") or "")

    if tool_name != "run_command" or not cmd.strip():
        print(json.dumps({"decision": "allow"}))
        return 0

    matched_rule = None
    for rule_name, pat in IRREVERSIBLE_PATTERNS:
        if pat.search(cmd):
            matched_rule = rule_name
            break

    if matched_rule is None:
        print(json.dumps({"decision": "allow"}))
        return 0

    has_cert, cmd_hash = _has_valid_receipt(cmd)
    mode = os.environ.get("ANTWIRE_GATE_MODE", "ask").strip().lower()
    if has_cert:
        decision = "allow"
        reason = f"[AntWire Gate] Verified ACT_IRREVERSIBLE receipt ({cmd_hash[:12]}) matched for {matched_rule}."
    elif mode == "strict":
        decision = "deny"
        reason = (
            f"[AntWire Gate] BLOCKED irreversible command ({matched_rule}): no valid AntWire "
            f"ACT_IRREVERSIBLE certificate found for sha256={cmd_hash[:12]}."
        )
    else:
        decision = "force_ask"
        reason = (
            f"[AntWire Gate] Irreversible command detected ({matched_rule}, sha256={cmd_hash[:12]}) "
            f"without an AntWire ACT_IRREVERSIBLE certificate. Confirm explicitly to proceed."
        )

    _append_audit({
        "ts": round(time.time(), 3),
        "conversationId": str(payload.get("conversationId", "")),
        "stepIdx": payload.get("stepIdx"),
        "rule": matched_rule,
        "cmd_sha256": cmd_hash,
        "cmd_preview": cmd.strip()[:140],
        "decision": decision,
        "mode": mode,
    })

    print(json.dumps({"decision": decision, "reason": reason}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
