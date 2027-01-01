# AntWire Plugin for Google Antigravity

Official Antigravity plugin packaging **AntWire (`v0.1.2`, Apache-2.0)** as a cohesive bundle:

1. **MCP Server + Interactive MCP App (`antwire_antwire-gateway`):**
   - `antwire_feedback_check`: deterministic `FeedbackCatchGuard` (`hash_mode="ast"`) stopping duplicate/oscillating retry loops (`EutState.HOLD`).
   - `antwire_verify_trace`: cryptographic `Ed25519` + hash-chain + `--expected-head` tail-truncation verifier for `trace.jsonl`, rendering results in the interactive **AntWire Trace Inspector** MCP App (`ui://antwire/trace-viewer.html`).
   - `antwire_evaluate_policy`: total decidable AntWire Policy DSL evaluator (`forbid` overrides `permit`, fail-closed runtime type checking).
   - `antwire_inspect_packet`: full `AntPacket` JSON chain, Root-CA role/family binding, timestamp monotonicity, and source-independence verification.
   - `antwire_open_trace_viewer`: opens the interactive **AntWire Inspector** in Antigravity's side pane (`aux_pane`) or sidebar (`global`).
2. **Layer-2 Deterministic `PreToolUse` Hook (`hooks.json`):**
   - Runs *outside* the model's trust boundary before `run_command` executes.
   - Intercepts destructive/irreversible shell commands (e.g., `git push --force`, `rm -rf`, `DROP TABLE`, `uv publish`, `terraform destroy`, `kubectl delete`) and triggers `force_ask` (or `deny` when `ANTWIRE_GATE_MODE=strict`) unless a matching admitted AntWire receipt is present, while logging every decision to `${PLUGIN_DATA}/gate_audit.jsonl`.
3. **Skill (`skills/antwire/SKILL.md`) & Trust-Boundary Rule (`rules/AGENTS.md`):**
   - Guides agents on *when* to use `FeedbackCatchGuard` vs `AntBus.production()`, and enforces honest multi-agent trust boundaries.

## Installation

Copy this directory into `~/.gemini/config/plugins/antwire/` (Windows: `%USERPROFILE%\.gemini\config\plugins\antwire\`) and enable **AntWire** in Antigravity's **Plugins / Customizations** panel.

> **Honest Trust Boundary:** The MCP tools operate at Layer 1 (advisory & verification utilities callable by the model). Deterministic enforcement happens in the `PreToolUse` hook (`hooks/antwire_pretool_gate.py`) at Layer 2. For untrusted code execution in production, always isolate execution inside a separate OS user, container, or microVM with zero access to signing keys.
