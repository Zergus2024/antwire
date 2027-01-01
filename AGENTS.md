# AGENTS.md — Contributor Rules for the `antwire` Repository

This file applies to AI coding agents and developers modifying the **`Zergus2024/antwire`** repository itself.
For integrating `antwire` into *external* projects, read [docs/AI_USAGE.md](docs/AI_USAGE.md) and [docs/USAGE.md](docs/USAGE.md).

## 1. Core Engineering Invariants
- **Zero hidden bypasses:** Every protocol change MUST preserve all invariants in `tests/test_security_invariants.py` (Root-CA family/role binding, monotonic stages & timestamps, fail-closed DSL runtime typing, dissent persistence, atomic SQLite replay claim + rollback on sign failure, mandatory ledger/trace signatures, and `--expected-head` tail-truncation protection).
- **Canonical JSON is the sole cryptographic truth:** Never sign TOON or pretty-printed JSON. `TOON` (`src/antwire/toon_adapter.py`) is strictly an optional string-typed LLM input adapter.
- **No overclaiming in docs or benchmarks:**
  - Never claim semantic prompt-injection immunity for regex/Unicode sanitization.
  - Never claim hardware TEE attestation when only software Root CA is implemented.
  - Never hardcode baseline outcomes in LLM benchmark scripts; separate deterministic unit-tested protocol invariants from live LLM evaluations.
- **Zero external runtime bloat:** Keep `pyproject.toml` runtime dependencies minimal (`cryptography` only; SQLite and CLI use Python stdlib).

## 2. Mandatory Verification Before Every Commit
Run all four checks locally from the repository root:
```bash
python -m unittest discover -s tests -q
python examples/demo_multiprocess_compromised_agent.py
python benchmarks/verify_antwire_claims.py
uv build && uvx twine check dist/*
```
All tests (including `test_usage_md_python_snippets_execute_cleanly` and wheel-installed tests) must pass with zero failures.
