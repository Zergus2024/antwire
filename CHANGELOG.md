# Changelog

All notable changes to **AntWire** are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [0.1.4] — 2027-01-02

### Security & Breaking Changes
- **Mandatory Root CA Pinning in `load_identities_json()` (Breaking):** `AgentKeyRegistry.load_identities_json()` now requires `expected_root_pubkey_hex` by default (failing closed with `ValueError` if omitted or mismatched against a rogue Root CA). Pass `allow_unpinned_root=True` explicitly only for untrusted offline inspection tools. *(Note: since `v0.1.3`, unsigned `v0.1.2` `identities.json` bundles missing `registry_signature_ed25519_hex` are also rejected by default.)*
- **Monotonic Registry Snapshot Anti-Rollback (`snapshot_seq`):** `AgentKeyRegistry` now increments a monotonic `snapshot_seq` on every `register()` and `revoke()`, signs it inside `export_identities_json()` (`registry_version: 2`), and enforces anti-rollback in `load_identities_json(..., min_snapshot_seq=..., replay_store=store)` via a persistent `registry_snapshots` high-water-mark table in `SqliteReplayStore` (blocking replay of stale pre-revocation signed snapshots even across process restarts).
- **Explicit Scope Boundaries Documented:** Clarified in `docs/USAGE.md` and `docs/CRYPTO_AND_ENCRYPTION.md` that `payload_dissents` enforces exact canonical-payload match (not semantic rewrites or freshly re-encrypted random ciphertexts), and one-shot `authorize_action()` is scoped to `(packet_id, action)` within a shared `SqliteReplayStore`.

### Added
- 2 new adversarial regression tests covering mandatory Root CA pinning, rogue-root rejection, and persistent pre-revocation snapshot rollback (`59/59 pytest` passing).
- Cloud Benchmark Expansion (`benchmarks/CLOUD_N100_NIM_PERSUASION_AND_OPENROUTER_v0.1.md`, `280/280` verified claims across 25 raw JSON artifacts):
  - Live `N = 100` 3-Lab Cloud Quorum with archived per-task votes (`62` Clean / `38` Buggy, `100/100` Ed25519 trace verified).
  - Live 4-Model NVIDIA NIM Persuasion Collapse (`\$0.00`, `poolside/laguna-xs-2.1` `0/16 → 13/16` R3 collapse `p = 0.000244`, `13/13` blocked by `AntBus.production`; `15/15` pooled across 8 models / 6 labs, `p = 6.10e-5`).
  - Live OpenRouter Free-Tier Study (`\$0.00`) with honest fixed `max_rounds=2/3` cap controls and free-tier `HTTP 429` fail-closed verification.

## [0.1.3] — 2027-01-02

### Security & Fixed
- **Breaking (upgrade from `v0.1.2`):** Unsigned `v0.1.2` `identities.json` bundles (without `registry_signature_ed25519_hex`) are now rejected by `load_identities_json()` unless `require_signed_registry=False` is passed during migration.
- **One-shot `authorize_action()` enforcement:** added atomic `authorized_actions(packet_id, action)` persistence in `SqliteReplayStore` and `InMemoryReplayStore` (`try_claim_action` / `release_action`), preventing repeated execution of `ACT_IRREVERSIBLE` from the same admitted packet even across separate Gate instances sharing SQLite.
- **Payload-hash dissent persistence:** `record_dissent()` and `has_dissent()` now track both `packet_id` and canonical `payload_sha256` (`payload_dissents` table in `SqliteReplayStore`), blocking bypass attempts that re-submit a rejected payload under a fresh `packet_id`.
- **Root-CA signed registry bundles (`identities.json`):** `AgentKeyRegistry.export_identities_json()` now signs the entire registry payload (including the `revoked` list and `identities`) with the Root CA Ed25519 key (`registry_signature_ed25519_hex`), and `load_identities_json()` verifies the signature (plus optional `expected_root_pubkey_hex` pinning), failing closed on any revocation-list tampering.
- **PyPI / `SKILL.md` API parity:** synced `FeedbackCatchGuard(..., hash_mode="ast", max_tasks=10_000)` to PyPI `0.1.3` alongside 4 new adversarial regression tests (`57/57 pytest` passing).

### Added
- `SECURITY.md`, canonical `Apache-2.0` `LICENSE`, `CHANGELOG.md`, `docs/API_QUICK_REFERENCE.md`, and Key Revocation section in `docs/CRYPTO_AND_ENCRYPTION.md`.
- Live cloud multi-lab benchmarks (`Google + OpenAI + Anthropic + Alibaba + NVIDIA + Poolside`): `CLOUD_3LAB_RESULTS_v0.1.md`, `CLOUD_3LAB_QUORUM_AND_NIM_RESULTS_v0.1.md`, and `CLOUD_5LAB_QUORUM_AND_PERSUASION_v0.1.md` (`243/243` verified claims).

### Changed
- Optimized `integrations/antigravity-plugin/skills/antwire/SKILL.md` (`−93.8%` cumulative auto-discovery tokens on `Carbon High`) and hardened `antwire_pretool_gate.py` / `antwire_mcp_server.py`.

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
