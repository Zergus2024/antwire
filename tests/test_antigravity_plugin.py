"""End-to-end tests for the AntWire Antigravity plugin (PreToolUse hook, MCP server, MCP App resource)."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PLUG = ROOT / "integrations" / "antigravity-plugin"


class TestAntigravityPlugin(unittest.TestCase):
    def setUp(self) -> None:
        if not PLUG.exists():
            self.skipTest("integrations/antigravity-plugin not present in isolated wheel test")

    def test_plugin_manifest_and_configs_valid(self) -> None:
        manifest = json.loads((PLUG / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["name"], "antwire")
        self.assertTrue((PLUG / manifest["logo"]).exists())
        self.assertEqual(len(manifest["suggestedPrompts"]), 3)

        hooks = json.loads((PLUG / "hooks.json").read_text(encoding="utf-8"))
        self.assertIn("antwire-irreversible-gate", hooks)

        mcp_cfg = json.loads((PLUG / "mcp_config.json").read_text(encoding="utf-8"))
        self.assertIn("antwire-gateway", mcp_cfg["mcpServers"])

    def test_pretool_gate_hook_allow_ask_deny_and_receipt(self) -> None:
        hook = PLUG / "hooks" / "antwire_pretool_gate.py"
        with tempfile.TemporaryDirectory() as td:
            env = {**os.environ, "PYTHONUTF8": "1", "PLUGIN_DATA": td}
            env.pop("ANTWIRE_GATE_MODE", None)

            # 1. Benign command -> allow
            r1 = subprocess.run(
                [sys.executable, str(hook)],
                input=json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": "git status"}}}),
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertEqual(json.loads(r1.stdout)["decision"], "allow")

            # 2. Irreversible command -> force_ask (default) and deny (strict)
            bad_cmd = "git push --force origin main"
            r2 = subprocess.run(
                [sys.executable, str(hook)],
                input=json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": bad_cmd}}}),
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertEqual(json.loads(r2.stdout)["decision"], "force_ask")

            r3 = subprocess.run(
                [sys.executable, str(hook)],
                input=json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": bad_cmd}}}),
                capture_output=True, text=True, env={**env, "ANTWIRE_GATE_MODE": "strict"},
            )
            self.assertEqual(r3.returncode, 0, r3.stderr)
            self.assertEqual(json.loads(r3.stdout)["decision"], "deny")

            # 3. With valid admitted receipt -> allow even in strict mode
            h = hashlib.sha256(bad_cmd.encode("utf-8")).hexdigest()
            ad = Path(td) / "admitted_actions"
            ad.mkdir(parents=True, exist_ok=True)
            (ad / f"{h}.json").write_text(
                json.dumps({"action": "ACT_IRREVERSIBLE", "expires_at": time.time() + 60}),
                encoding="utf-8",
            )
            r4 = subprocess.run(
                [sys.executable, str(hook)],
                input=json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": bad_cmd}}}),
                capture_output=True, text=True, env={**env, "ANTWIRE_GATE_MODE": "strict"},
            )
            self.assertEqual(r4.returncode, 0, r4.stderr)
            self.assertEqual(json.loads(r4.stdout)["decision"], "allow")

    def test_mcp_server_tools_and_mcp_app_resource(self) -> None:
        from antwire import (
            AgentKeyRegistry,
            AntBus,
            EnclaveKeyPair,
            EutState,
            EvidenceCertificate,
            InterModelTracer,
            RootAuthority,
        )

        srv = PLUG / "server" / "antwire_mcp_server.py"
        root = RootAuthority.generate("plugin-test-root")
        reg = AgentKeyRegistry(root)
        prod = EnclaveKeyPair.generate("p1", "PRODUCER", "fam_a")
        san = EnclaveKeyPair.generate("s1", "SANITIZER", "det")
        ver = EnclaveKeyPair.generate("v1", "VERIFIER", "fam_b")
        gate = EnclaveKeyPair.generate("g1", "GATE", "det")
        for kp in (prod, san, ver, gate):
            reg.register(root.issue_identity(kp))
        bus = AntBus(reg)
        p1 = bus.create_packet("plug-1", prod, "cons", {"x": 1}, producer_source_ids=("src:p",))
        p2 = bus.sanitize(p1, san)
        p3 = bus.verify(p2, ver, EutState.RESOLVED, EvidenceCertificate("oracle", "v1", "a" * 64, source_ids=("src:v",)))
        p4 = bus.admit(p3, gate)
        tr = InterModelTracer("plugin-test", auditor=gate)
        span = tr.record(p4, "ADMIT", "ALLOW", "allowed_by_permit")
        gate_pub = gate.ed25519_public_bytes().hex()

        with tempfile.TemporaryDirectory() as td:
            trace_file = Path(td) / "signed_trace.jsonl"
            trace_file.write_text(tr.export_jsonl(), encoding="utf-8")
            reqs = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 3, "method": "resources/list"},
                {"jsonrpc": "2.0", "id": 4, "method": "resources/read", "params": {"uri": "ui://antwire/trace-viewer.html"}},
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "antwire_feedback_check", "arguments": {"task_id": "t1", "producer_family": "fam_a", "proposal": 'x = "a b"'}}},
                {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "antwire_feedback_check", "arguments": {"task_id": "t1", "producer_family": "fam_a", "proposal": 'x = "a b"  # comment'}}},
                {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "antwire_evaluate_policy", "arguments": {"action": "ADMIT", "context": {"expired": 1, "stage": "ORTHOGONALLY_VERIFIED"}}}},
                {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "antwire_verify_trace", "arguments": {"trace_path": str(trace_file), "pubkey_hex": gate_pub, "expected_head_sha256": span.span_sha256}}},
                {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "antwire_open_trace_viewer", "arguments": {}}},
            ]
            inp = "\n".join(json.dumps(x) for x in reqs) + "\n"
            p = subprocess.run([sys.executable, str(srv), "--data-dir", td], input=inp, capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            resps = {json.loads(ln)["id"]: json.loads(ln) for ln in p.stdout.splitlines() if ln.strip()}
            self.assertEqual(len(resps), 9)
            self.assertEqual(len(resps[2]["result"]["tools"]), 5)
            self.assertEqual(resps[3]["result"]["resources"][0]["mimeType"], "text/html;profile=mcp-app")
            self.assertIn("AntWire Trace", resps[4]["result"]["contents"][0]["text"])
            self.assertEqual(resps[5]["result"]["structuredContent"]["status"], "PROGRESS")
            self.assertEqual(resps[6]["result"]["structuredContent"]["status"], "HOLD_STAGNATION")
            self.assertFalse(resps[7]["result"]["structuredContent"]["allowed"])
            self.assertIn("invalid_context_type:expired", resps[7]["result"]["structuredContent"]["reason"])
            tv = resps[8]["result"]["structuredContent"]["trace_view"]
            self.assertTrue(tv["verified"], tv)
            self.assertTrue(tv["ed25519_checked"])
            self.assertTrue(tv["head_anchored"])
            self.assertEqual(tv["span_count"], 1)
            self.assertIn("trace_view", resps[9]["result"]["structuredContent"])


if __name__ == "__main__":
    unittest.main()
