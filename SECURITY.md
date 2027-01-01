# Security Policy

## Supported Versions

| Version | Supported | Notes |
|---|---|---|
| `0.1.2` (PyPI & `main`) | Yes | Active RFC & Phase-0 Python reference implementation |
| `< 0.1.2` | No | Upgrade to `>= 0.1.2` (closes early alpha audit findings `AW-01`..`AW-11`) |

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately rather than opening a public GitHub issue:

- **GitHub Security Advisories (preferred):** `https://github.com/Zergus2024/antwire/security/advisories/new`
- **Email:** `zergus2024@gmail.com` (subject prefix: `[SECURITY] AntWire`)

Please include:
1. Affected version / commit SHA and component (`src/antwire/crypto.py`, `bus.py`, `dsl.py`, `trace.py`, `cli.py`, or `integrations/antigravity-plugin/`).
2. Minimal reproduction script or failing probe.
3. Impact assessment (e.g., signature forgery, policy bypass, replay bypass, dissent suppression, key-file permission race, hook regex bypass).

Target response: acknowledgment within **72 hours** and a remediation/disclosure plan within **7 days**.

## Security Scope & Honest Trust Boundaries

### In Scope (Deterministic Security Guarantees)
- Ed25519 signature chain verification, canonical JSON digest binding (`core_digest_sha256`), and monotonic/TTL-bounded attestation timestamps (`antwire.crypto`, `antwire.bus`).
- `RootAuthority` identity attestation and local registry revocation (`AgentKeyRegistry.revoke()` → fail-closed `any_signer_revoked`).
- `AntBus.production(...)` persistent `SqliteReplayStore` (replay guard + out-of-band verifier dissent persistence + rollback on post-claim failure).
- Fail-closed Policy DSL evaluation (`forbid` overrides `permit`, strict runtime context type validation).
- Offline trace verification (`antwire verify trace.jsonl --pubkey <hex> --expected-head <sha256>`) and atomic `0o600` POSIX key-file creation.
- Antigravity plugin `PreToolUse` hook bypasses on destructive/irreversible command patterns and unpinned Root CA labeling.

### Explicitly Out of Scope (Non-Goals in Phase-0 `v0.1.x`)
- **Single-process / same-UID threat models:** Running producer, verifier, untrusted code execution, and gate keys inside one OS process or under one OS UID provides no cryptographic isolation; isolate keys by process/container/microVM or KMS/HSM.
- **Hardware TEE remote attestation:** `RootAuthority` in `v0.1.x` is a software Root CA; hardware enclave attestation is a production extension.
- **Distributed real-time revocation (CRL/OCSP):** `AgentKeyRegistry.revoke()` enforces revocation locally once an updated `identities.json` is loaded; distributed revocation push / short-lived SPIFFE SVIDs are deployment responsibilities.
- **Semantic prompt-injection immunity:** The built-in regex/Unicode sanitizer is a deterministic obfuscation pre-filter, not a semantic classifier.
- **Tail-truncation detection without an external head anchor:** Verifying `trace.jsonl` without `--expected-head` (anchored in WORM storage, transparency log, or signed git trailer) detects mid-log tampering but cannot detect deletion of trailing spans.
- **Post-compromise security (PCS) / receiver-side forward secrecy:** Current E2E payload encryption uses ephemeral-static X25519 + HKDF-SHA256 + AES-256-GCM; full PCS/FS requires MLS/HPKE transport (planned for `v0.3+`).
