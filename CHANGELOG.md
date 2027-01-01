# Changelog

All notable changes to **AntWire** are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- `SECURITY.md` with responsible disclosure policy, supported versions, and explicit in-scope vs out-of-scope trust boundaries.
- `CHANGELOG.md` and canonical `Apache-2.0` `LICENSE` (SPDX verified via GitHub API).
- `docs/API_QUICK_REFERENCE.md` compact machine-oriented public API contract and non-equivalence invariants.
- `docs/CRYPTO_AND_ENCRYPTION.md` explicit Key Revocation procedure & production extension boundaries.
- `benchmarks/PLUGIN_INTEGRATION_BENCHMARK_v0.1.md`, reproducible opaque CI harnesses (`benchmarks/ci_harnesses/`), and live 3-lab cloud Kaggle Model Proxy benchmark (`benchmarks/run_cloud_3lab_antwire_benchmark.py`).

### Changed
- Optimized `integrations/antigravity-plugin/skills/antwire/SKILL.md` with a `v0.1.2` API cheatsheet and *Integration Efficiency* fast-path (preserving source inspection for security audits), reducing `Carbon High` cumulative auto-discovery input context by `−93.8%` in live ablation.
- Hardened `integrations/antigravity-plugin/hooks/antwire_pretool_gate.py` (removed unsigned local receipt bypass; closed 7 destructive-command regex bypasses) and `antwire_mcp_server.py` (added `ANTWIRE_TRUSTED_ROOT_PUBKEY_HEX` Root CA pinning and explicit `dry_run_only: true` policy labeling).

## [0.1.2] — 2027-01-01

### Added
- Cross-process wire serialization (`AntPacket.to_json()` / `AntPacket.from_json()`), key persistence (`EnclaveKeyPair.save_key()` / `load_key()` with atomic `0o600` POSIX creation), and `AgentKeyRegistry.export_identities_json()` / `load_identities_json()`.
- `AntBus.production(registry, db_path, ledger_signer)` enforcing persistent `SqliteReplayStore`, `SignedHashChainLedger`, and active registered `GATE`/`AUDITOR` signers.
- Out-of-band verifier dissent persistence (`gate_bus.record_verified_packet()`) and replay-claim rollback (`replay_store.release()`) on post-claim failure.
- Offline CLI trace verifier `antwire verify trace.jsonl --pubkey <hex> --expected-head <sha256>`.
- Multi-process compromised-agent demonstration (`examples/demo_multiprocess_compromised_agent.py`), `docs/USAGE.md`, `docs/AI_USAGE.md`, `AGENTS.md`, `llms.txt`, and official Google Antigravity Plugin bundle (`integrations/antigravity-plugin/`).
- Complete 7-arm live `N=100` verification study (`benchmarks/N100_CROSS_FAMILY_RESULTS_v0.1.md`).

### Fixed
- Closed static & adversarial security audit findings (`AW-01`..`AW-11`): strict Policy DSL runtime context type validation (`AW-06`), atomic `0o600` secret file creation (`AW-07`), monotonic & TTL-bounded attestation timestamps (`AW-09`), `FeedbackCatchGuard` AST-preserving `hash_mode="ast"` and bounded `max_tasks=10_000`.
- Retracted historical structural Byzantine FAR claim in `benchmarks/RESULTS_v0.1.md` and `run_ollama_abc_benchmark.py`.

## [0.1.1] — 2027-01-01

### Added
- Initial PyPI release (`antwire==0.1.1`): stateless `AntPacket[Stage]`, `RootAuthority` + Ed25519 attestation, ephemeral-static X25519/HKDF/AES-256-GCM E2E payload encryption, total decidable Policy DSL, `FeedbackCatchGuard`, opt-in TOON tabular adapter, `InterModelTracer`, offline Colony & Trace Visualizer, and live Ollama CPU benchmarks.
