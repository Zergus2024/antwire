"""AntWire Deterministic PreToolUse Guardrail Hook for Google Antigravity.

Runs deterministically before `run_command` executes and conforms strictly to
Antigravity's protojson PreToolUse stdout contract (`decision`, `reason`, exit 0):
  - Default mode (`ANTWIRE_GATE_MODE=ask`): prompts via `"force_ask"` on irreversible
    commands so the user must confirm explicitly.
  - Strict mode (`ANTWIRE_GATE_MODE=strict`): emits `"deny"` on irreversible commands.
  - No unsigned file-receipt bypass is accepted (prevents self-approval).
  - Honest scope: a same-OS-user hook is a deterministic guardrail against accidental
    irreversible commands, NOT an adversarial OS isolation boundary against an agent
    holding arbitrary shell write access under the same OS user.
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

# Allows optional git global options (e.g. `git -C repo`, `git -c k=v`) before subcommand
_GIT_PREFIX = r"\bgit(?:\s+(?:-[Cc]\s+\S+|--git-dir(?:=\S+|\s+\S+)|--work-tree(?:=\S+|\s+\S+)|--no-pager))*\s+"

IRREVERSIBLE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "git_force_or_delete_push",
        re.compile(
            _GIT_PREFIX
            + r"push\b(?:"
            + r".*(?:--force\b|--force-with-lease\b|--force-if-includes\b|--delete\b|(?:^|\s)-[A-Za-z]*[fD]\b)"
            + r"|.*\s\+[^\s]+"
            + r"|.*\s:[^\s]+"
            + r")",
            re.IGNORECASE,
        ),
    ),
    ("git_reset_hard", re.compile(_GIT_PREFIX + r"reset\b.*--hard\b", re.IGNORECASE)),
    (
        "sql_destructive",
        re.compile(
            r"\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA|VIEW)|TRUNCATE\s+TABLE|DELETE\s+FROM)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "package_publish",
        re.compile(r"\b(?:uv\s+publish|twine\s+upload|npm\s+publish|cargo\s+publish)\b", re.IGNORECASE),
    ),
    (
        "cloud_destructive",
        re.compile(
            r"\b(?:gcloud\s+projects\s+delete|terraform\s+destroy|kubectl\s+delete|gsutil\s+rm|gcloud\s+storage\s+rm)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "fs_recursive_delete_posix",
        re.compile(
            r"\brm\b(?:"
            + r".*(?:^|\s)-[a-zA-Z]*r[a-zA-Z]*f\b"
            + r"|.*(?:^|\s)-[a-zA-Z]*f[a-zA-Z]*r\b"
            + r"|(?=.*(?:^|\s)(?:-[a-zA-Z]*r\b|--recursive\b))(?=.*(?:^|\s)(?:-[a-zA-Z]*f\b|--force\b)).*"
            + r")",
            re.IGNORECASE,
        ),
    ),
    (
        "fs_recursive_delete_powershell",
        re.compile(
            r"\b(?:Remove-Item|ri|del|rm|rmdir)\b(?=.*-Recurse\b)(?=.*-Force\b)",
            re.IGNORECASE,
        ),
    ),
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

    cmd_hash = hashlib.sha256(cmd.strip().encode("utf-8")).hexdigest()
    mode = os.environ.get("ANTWIRE_GATE_MODE", "ask").strip().lower()
    if mode == "strict":
        decision = "deny"
        reason = (
            f"[AntWire Gate] BLOCKED irreversible command ({matched_rule}, sha256={cmd_hash[:12]}) "
            f"in strict mode."
        )
    else:
        decision = "force_ask"
        reason = (
            f"[AntWire Gate] Irreversible command detected ({matched_rule}, sha256={cmd_hash[:12]}). "
            f"Explicit user confirmation required."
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
