"""AntWire Stdio MCP Server & Interactive MCP App for Google Antigravity.

Zero external MCP framework dependencies: speaks standard JSON-RPC 2.0 over stdio
(supporting both newline-delimited JSON-RPC and Content-Length framed messages)
and exposes real `antwire` v0.1.5 verification, Policy DSL, FeedbackCatchGuard,
and interactive Trace Inspector (`ui://antwire/trace-viewer.html`) capabilities.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

# Allow running with installed `antwire`, plugin-local `.venv`, or a source checkout
PLUGIN_ROOT = Path(__file__).resolve().parents[1]
for _sp in (
    PLUGIN_ROOT / ".venv" / "Lib" / "site-packages",
    *sorted((PLUGIN_ROOT / ".venv" / "lib").glob("python*/site-packages")),
    PLUGIN_ROOT.parents[1] / "src",
):
    if _sp.exists() and str(_sp) not in sys.path:
        sys.path.insert(0, str(_sp))

from antwire import (  # noqa: E402
    AgentKeyRegistry,
    AntBus,
    AntPacket,
    DEFAULT_POLICY_DSL,
    FeedbackCatchGuard,
    PolicyEngine,
    verify_jsonl_trace,
)

APP_URI = "ui://antwire/trace-viewer.html"
APP_MIME = "text/html;profile=mcp-app"
SERVER_INFO = {"name": "antwire-gateway", "version": "0.1.5"}
PROTOCOL_VERSION = "2025-03-26"


class AntWireMcpRuntime:
    def __init__(self, data_dir: Path) -> None:
        self.data_dir = data_dir
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.guards: dict[str, FeedbackCatchGuard] = {}
        self.last_trace_view: dict[str, Any] = {
            "mode": "dashboard",
            "verified": None,
            "message": "No trace loaded yet. Call antwire_verify_trace or paste trace.jsonl below.",
            "spans": [],
        }

    def _get_guard(self, hash_mode: str, max_dups: int, max_fam: int) -> FeedbackCatchGuard:
        key = f"{hash_mode}:{max_dups}:{max_fam}"
        if key not in self.guards:
            self.guards[key] = FeedbackCatchGuard(
                max_duplicate_repeats=max_dups,
                max_attempts_per_family=max_fam,
                hash_mode=hash_mode,
            )
        return self.guards[key]

    def _read_recent_gate_events(self, limit: int = 25) -> list[dict[str, Any]]:
        audit_file = self.data_dir / "gate_audit.jsonl"
        if not audit_file.exists():
            return []
        out: list[dict[str, Any]] = []
        for ln in audit_file.read_text(encoding="utf-8").splitlines()[-limit:]:
            ln = ln.strip()
            if not ln:
                continue
            try:
                out.append(json.loads(ln))
            except json.JSONDecodeError:
                pass
        return list(reversed(out))

    def _feedback_summary(self) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for cfg_key, g in self.guards.items():
            for tid, traj in list(g._tasks.items())[-25:]:
                rows.append({
                    "task_id": tid,
                    "config": cfg_key,
                    "attempts": len(traj.history),
                    "tried_families": list(traj.tried_families),
                    "max_dup_count": max(traj.seen_hashes.values()) if traj.seen_hashes else 0,
                })
        return rows

    def dashboard_payload(self, extra_trace: dict[str, Any] | None = None) -> dict[str, Any]:
        if extra_trace is not None:
            self.last_trace_view = extra_trace
        return {
            "antwire_version": "0.1.5",
            "data_dir": str(self.data_dir),
            "trace_view": self.last_trace_view,
            "gate_events": self._read_recent_gate_events(25),
            "feedback_tasks": self._feedback_summary(),
        }

    # --- Tool implementations ---

    def tool_feedback_check(self, args: dict[str, Any]) -> dict[str, Any]:
        task_id = str(args.get("task_id", "default_task"))
        family = str(args.get("producer_family", "unknown_family"))
        proposal = args.get("proposal", "")
        err_sig = str(args.get("error_signature", ""))
        hash_mode = str(args.get("hash_mode", "ast"))
        max_dups = int(args.get("max_duplicate_repeats", 2))
        max_fam = int(args.get("max_attempts_per_family", 3))

        guard = self._get_guard(hash_mode, max_dups, max_fam)
        dec = guard.record_failure(task_id=task_id, producer_family=family, proposal=proposal, error_signature=err_sig)
        result = {
            "task_id": dec.task_id,
            "attempt": dec.attempt,
            "status": dec.status,
            "eut_state": dec.eut_state.value,
            "reason": dec.reason,
            "proposal_sha256": dec.proposal_sha256,
            "duplicate_count": dec.duplicate_count,
            "switch_family_recommended": dec.switch_family_recommended,
            "tried_families": list(dec.tried_families),
            "hash_mode": hash_mode,
        }
        text = (
            f"[FeedbackCatchGuard] task={dec.task_id} attempt={dec.attempt} "
            f"status={dec.status} eut_state={dec.eut_state.value} "
            f"switch_family={dec.switch_family_recommended} reason={dec.reason}"
        )
        return {"content": [{"type": "text", "text": text}], "structuredContent": result}

    def tool_verify_trace(self, args: dict[str, Any]) -> dict[str, Any]:
        trace_path = args.get("trace_path")
        trace_jsonl = args.get("trace_jsonl")
        pubkey_hex = args.get("pubkey_hex")
        expected_head = args.get("expected_head_sha256")
        identities_path = args.get("identities_path")

        if trace_path:
            raw_jsonl = Path(str(trace_path)).read_text(encoding="utf-8")
            source_label = str(trace_path)
        elif trace_jsonl:
            raw_jsonl = str(trace_jsonl)
            source_label = "<inline>"
        else:
            raise ValueError("Provide either `trace_path` or `trace_jsonl`.")

        pinned_root_hex = os.environ.get("ANTWIRE_TRUSTED_ROOT_PUBKEY_HEX", "").strip().lower()
        reg = (
            AgentKeyRegistry.load_identities_json(
                Path(str(identities_path)),
                expected_root_pubkey_hex=pinned_root_hex or None,
                allow_unpinned_root=not bool(pinned_root_hex),
            )
            if identities_path
            else None
        )
        ok, msg, count = verify_jsonl_trace(
            raw_jsonl,
            registry=reg,
            pubkey_hex=str(pubkey_hex) if pubkey_hex else None,
            expected_head_sha256=str(expected_head) if expected_head else None,
        )
        spans: list[dict[str, Any]] = []
        for ln in raw_jsonl.splitlines():
            ln = ln.strip()
            if ln:
                try:
                    spans.append(json.loads(ln))
                except json.JSONDecodeError:
                    pass

        unpinned_registry_warning = bool(identities_path and not pinned_root_hex)
        trace_view = {
            "mode": "trace_audit",
            "source": source_label,
            "verified": ok,
            "root_pinned": bool(pinned_root_hex) if identities_path else None,
            "unpinned_root_warning": unpinned_registry_warning,
            "ed25519_checked": bool(pubkey_hex or reg),
            "head_anchored": bool(expected_head),
            "span_count": count,
            "message": msg,
            "head_sha256": spans[-1].get("span_sha256", "") if spans else "",
            "spans": spans[:200],
        }
        payload = self.dashboard_payload(extra_trace=trace_view)
        if ok and unpinned_registry_warning:
            status_tag = "VERIFIED_UNPINNED_ROOT_WARNING"
        else:
            status_tag = "VERIFIED" if ok else "FAILED"
        warn_suffix = (
            " [WARNING: caller-supplied identities.json was NOT pinned; set ANTWIRE_TRUSTED_ROOT_PUBKEY_HEX]"
            if unpinned_registry_warning
            else ""
        )
        text = (
            f"[AntWire Trace {status_tag}] source={source_label} spans={count} "
            f"ed25519_checked={trace_view['ed25519_checked']} head_anchored={trace_view['head_anchored']} :: {msg}{warn_suffix}"
        )
        return {"content": [{"type": "text", "text": text}], "structuredContent": payload}

    def tool_evaluate_policy(self, args: dict[str, Any]) -> dict[str, Any]:
        action = str(args.get("action", "ADMIT"))
        context = args.get("context") or {}
        dsl_text = str(args.get("dsl_text") or DEFAULT_POLICY_DSL)
        engine = PolicyEngine.from_dsl(dsl_text)
        dec = engine.evaluate(action, context)
        result = {
            "dry_run_only": True,
            "action": dec.action,
            "allowed": dec.allowed,
            "reason": dec.reason,
            "matched_permits": list(dec.matched_permits),
            "matched_forbids": list(dec.matched_forbids),
        }
        text = (
            f"[AntWire Policy Dry-Run (rule evaluation only, NOT cryptographic authorization)] "
            f"action={dec.action} allowed={dec.allowed} reason={dec.reason} "
            f"permits={len(dec.matched_permits)} forbids={len(dec.matched_forbids)}"
        )
        return {"content": [{"type": "text", "text": text}], "structuredContent": result}

    def tool_inspect_packet(self, args: dict[str, Any]) -> dict[str, Any]:
        packet_json = args.get("packet_json")
        packet_path = args.get("packet_path")
        identities_json = args.get("identities_json")
        identities_path = args.get("identities_path")
        action = str(args.get("action", "ADMIT"))

        if packet_path:
            raw_pkt = Path(str(packet_path)).read_text(encoding="utf-8")
        elif packet_json:
            raw_pkt = str(packet_json)
        else:
            raise ValueError("Provide either `packet_json` or `packet_path`.")

        pkt = AntPacket.from_json(raw_pkt)
        chain_ok = None
        chain_err = ""
        policy_res = None
        ctx = None
        pinned_root_hex = os.environ.get("ANTWIRE_TRUSTED_ROOT_PUBKEY_HEX", "").strip().lower()
        actual_root_hex = ""
        root_pinned_ok: bool | None = None

        if identities_path or identities_json:
            raw_ident = Path(str(identities_path)).read_text(encoding="utf-8") if identities_path else str(identities_json)
            ident_dict = json.loads(raw_ident)
            actual_root_hex = str(ident_dict.get("root_pubkey_hex", "")).strip().lower()
            if pinned_root_hex:
                root_pinned_ok = actual_root_hex == pinned_root_hex
            else:
                root_pinned_ok = False
            if pinned_root_hex and not root_pinned_ok:
                chain_ok = False
                chain_err = (
                    f"UntrustedRootError: identities root_pubkey_hex {actual_root_hex[:16]}... "
                    f"does not match server-pinned ANTWIRE_TRUSTED_ROOT_PUBKEY_HEX {pinned_root_hex[:16]}..."
                )
            else:
                reg = AgentKeyRegistry.load_identities_json(
                    raw_ident,
                    expected_root_pubkey_hex=pinned_root_hex or None,
                    allow_unpinned_root=not bool(pinned_root_hex),
                )
                bus = AntBus(reg)
                try:
                    bus.verify_attestation_chain(pkt)
                    chain_ok = True
                except Exception as exc:
                    chain_ok = False
                    chain_err = f"{type(exc).__name__}: {exc}"
                ctx = bus.build_policy_context(pkt)
                dec = bus.policy.evaluate(action, ctx)
                policy_res = {
                    "action": dec.action,
                    "allowed": dec.allowed,
                    "reason": dec.reason,
                    "matched_forbids": list(dec.matched_forbids),
                }

        trust_label = (
            "PINNED_ROOT_VERIFIED" if (pinned_root_hex and root_pinned_ok and chain_ok)
            else ("PINNED_ROOT_MISMATCH" if (pinned_root_hex and root_pinned_ok is False)
                  else "UNPINNED_CALLER_SUPPLIED_ROOT")
        )
        summary = {
            "packet_id": pkt.packet_id,
            "producer_id": pkt.producer_id,
            "producer_family": pkt.producer_family,
            "recipient_id": pkt.recipient_id,
            "stage": pkt.stage.value,
            "eut_state": pkt.eut_state.value,
            "attestation_count": len(pkt.attestations),
            "core_digest_sha256": pkt.core_digest_sha256(),
            "root_trust": trust_label,
            "root_pubkey_hex": actual_root_hex,
            "root_pinned": bool(pinned_root_hex and root_pinned_ok),
            "chain_verified": chain_ok,
            "chain_error": chain_err,
            "policy_context": ctx,
            "policy_decision": policy_res,
        }
        text = (
            f"[AntPacket] id={pkt.packet_id} stage={pkt.stage.value} eut={pkt.eut_state.value} "
            f"attestations={len(pkt.attestations)} root_trust={trust_label} chain_verified={chain_ok} "
            f"policy={policy_res['allowed'] if policy_res else 'N/A'}"
        )
        return {"content": [{"type": "text", "text": text}], "structuredContent": summary}

    def tool_open_trace_viewer(self, args: dict[str, Any]) -> dict[str, Any]:
        # Entrypoint calls arrive with `{}`; optionally load a trace_path if supplied.
        if args and (args.get("trace_path") or args.get("trace_jsonl")):
            return self.tool_verify_trace(args)
        payload = self.dashboard_payload()
        text = (
            f"[AntWire Inspector] gate_events={len(payload['gate_events'])} "
            f"feedback_tasks={len(payload['feedback_tasks'])} "
            f"trace_spans={len(payload['trace_view'].get('spans', []))}"
        )
        return {"content": [{"type": "text", "text": text}], "structuredContent": payload}


TOOLS_SPEC: list[dict[str, Any]] = [
    {
        "name": "antwire_open_trace_viewer",
        "title": "AntWire Inspector",
        "description": "Open the interactive AntWire Trace, Gate Hook & FeedbackCatch Inspector in the side pane or sidebar.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "trace_path": {"type": "string", "description": "Optional path to a signed trace.jsonl file to audit."},
                "pubkey_hex": {"type": "string", "description": "Optional 64-char Ed25519 public key hex of the auditor/gate."},
                "expected_head_sha256": {"type": "string", "description": "Optional anchored final span SHA-256 to prevent tail truncation."},
            },
        },
        "_meta": {
            "ui": {"resourceUri": APP_URI},
            "com.google.antigravity/ui": {
                "entrypoints": [
                    {"type": "aux_pane", "title": "AntWire Inspector"},
                    {"type": "global", "title": "AntWire Inspector"},
                ]
            },
        },
    },
    {
        "name": "antwire_verify_trace",
        "title": "Verify Signed AntWire Trace",
        "description": "Verify a signed AntWire JSONL audit trace (hash chain, Ed25519 signatures, and optional anchored head hash) and display it in the Trace Inspector.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "trace_path": {"type": "string", "description": "Path to a trace.jsonl file."},
                "trace_jsonl": {"type": "string", "description": "Inline trace.jsonl text."},
                "pubkey_hex": {"type": "string", "description": "64-hex Ed25519 public key for signature verification."},
                "expected_head_sha256": {"type": "string", "description": "Externally anchored final span SHA-256."},
                "identities_path": {"type": "string", "description": "Optional path to Root-CA signed public identities.json."},
            },
        },
        "_meta": {
            "ui": {"resourceUri": APP_URI},
            "com.google.antigravity/ui": {
                "entrypoints": [{"type": "aux_pane", "title": "AntWire Inspector"}]
            },
        },
    },
    {
        "name": "antwire_feedback_check",
        "title": "FeedbackCatch Stagnation Check",
        "description": "Record a failed attempt for a task and deterministically detect exact duplicates, A->B->A oscillation cycles, or single-family stagnation (EutState.HOLD).",
        "inputSchema": {
            "type": "object",
            "required": ["task_id", "producer_family", "proposal"],
            "properties": {
                "task_id": {"type": "string"},
                "producer_family": {"type": "string"},
                "proposal": {"type": "string"},
                "error_signature": {"type": "string"},
                "hash_mode": {"type": "string", "enum": ["ast", "normalized", "exact"], "default": "ast"},
                "max_duplicate_repeats": {"type": "integer", "default": 2},
                "max_attempts_per_family": {"type": "integer", "default": 3},
            },
        },
    },
    {
        "name": "antwire_evaluate_policy",
        "title": "Dry-Run AntWire Policy DSL",
        "description": "Dry-run rule simulation for an ADMIT or ACT_IRREVERSIBLE context against AntWire's total decidable Policy DSL (forbid overrides permit, fail-closed runtime type checking). Evaluates rules only — does NOT authorize a real packet.",
        "inputSchema": {
            "type": "object",
            "required": ["action", "context"],
            "properties": {
                "action": {"type": "string", "enum": ["READ", "SANITIZE", "VERIFY", "ADMIT", "ACT_IRREVERSIBLE"]},
                "context": {"type": "object"},
                "dsl_text": {"type": "string", "description": "Optional custom Policy DSL ruleset (defaults to DEFAULT_POLICY_DSL)."},
            },
        },
    },
    {
        "name": "antwire_inspect_packet",
        "title": "Inspect & Verify AntPacket",
        "description": "Parse an AntPacket JSON envelope and optionally verify its Ed25519 attestation chain, Root-CA role/family bindings, monotonic timestamps, and admission policy.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "packet_json": {"type": "string"},
                "packet_path": {"type": "string"},
                "identities_json": {"type": "string"},
                "identities_path": {"type": "string"},
                "action": {"type": "string", "default": "ADMIT"},
            },
        },
    },
]


def _read_message() -> tuple[dict[str, Any] | None, str]:
    """Reads one JSON-RPC message from stdin, auto-detecting Content-Length vs newline-delimited framing."""
    stream = sys.stdin.buffer
    while True:
        line = stream.readline()
        if not line:
            return None, "jsonl"
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith(b"{"):
            return json.loads(stripped.decode("utf-8")), "jsonl"
        # Content-Length framing
        headers: dict[str, str] = {}
        while stripped:
            if b":" in stripped:
                k, v = stripped.decode("ascii", errors="ignore").split(":", 1)
                headers[k.strip().lower()] = v.strip()
            line = stream.readline()
            if not line:
                return None, "lsp"
            stripped = line.strip()
        length = int(headers.get("content-length", "0"))
        if length <= 0:
            continue
        body = stream.read(length)
        if not body:
            return None, "lsp"
        return json.loads(body.decode("utf-8")), "lsp"


def _write_message(msg: dict[str, Any], framing: str) -> None:
    raw = json.dumps(msg, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    out = sys.stdout.buffer
    if framing == "lsp":
        out.write(f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii") + raw)
    else:
        out.write(raw + b"\n")
    out.flush()


def handle_request(runtime: AntWireMcpRuntime, req: dict[str, Any]) -> dict[str, Any] | None:
    method = req.get("method", "")
    req_id = req.get("id")
    params = req.get("params") or {}

    # Notifications have no id -> no response
    if req_id is None:
        return None

    def ok(result: Any) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    def err(code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

    try:
        if method == "initialize":
            client_ver = params.get("protocolVersion") or PROTOCOL_VERSION
            return ok({
                "protocolVersion": client_ver,
                "capabilities": {"tools": {}, "resources": {}},
                "serverInfo": SERVER_INFO,
            })
        if method == "ping":
            return ok({})
        if method == "tools/list":
            return ok({"tools": TOOLS_SPEC})
        if method == "resources/list":
            return ok({
                "resources": [
                    {
                        "uri": APP_URI,
                        "name": "AntWire Trace & Gate Inspector",
                        "description": "Interactive MCP App for signed AntWire trace verification, PreToolUse gate events, and FeedbackCatchGuard status.",
                        "mimeType": APP_MIME,
                        "_meta": {"ui": {"prefersBorder": False}},
                    }
                ]
            })
        if method == "resources/read":
            uri = str(params.get("uri", ""))
            if uri != APP_URI:
                return err(-32602, f"Unknown resource URI: {uri!r}")
            html_path = Path(os.environ.get("ANTWIRE_APP_HTML") or (Path(__file__).resolve().parent / "trace_viewer_app.html"))
            html = html_path.read_text(encoding="utf-8")
            return ok({
                "contents": [
                    {
                        "uri": APP_URI,
                        "mimeType": APP_MIME,
                        "text": html,
                        "_meta": {"ui": {"prefersBorder": False}},
                    }
                ]
            })
        if method == "tools/call":
            name = str(params.get("name", ""))
            targs = params.get("arguments") or {}
            dispatch = {
                "antwire_open_trace_viewer": runtime.tool_open_trace_viewer,
                "antwire_verify_trace": runtime.tool_verify_trace,
                "antwire_feedback_check": runtime.tool_feedback_check,
                "antwire_evaluate_policy": runtime.tool_evaluate_policy,
                "antwire_inspect_packet": runtime.tool_inspect_packet,
            }
            if name not in dispatch:
                return err(-32602, f"Unknown tool: {name!r}")
            try:
                return ok(dispatch[name](targs))
            except Exception as exc:
                return ok({
                    "isError": True,
                    "content": [{"type": "text", "text": f"[AntWire Error] {type(exc).__name__}: {exc}"}],
                })
        return err(-32601, f"Method not found: {method!r}")
    except Exception as exc:
        return err(-32603, f"Internal error: {type(exc).__name__}: {exc}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", default=os.environ.get("PLUGIN_DATA") or str(PLUGIN_ROOT / ".data"))
    args = ap.parse_args()
    runtime = AntWireMcpRuntime(Path(args.data_dir))
    while True:
        req, framing = _read_message()
        if req is None:
            break
        resp = handle_request(runtime, req)
        if resp is not None:
            _write_message(resp, framing)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
