"""Stateless AntBus enforcing Root-CA bound transitions, EvidenceCertificates, source independence, durable replay guard, and total policy gates."""
from __future__ import annotations

import re
import sqlite3
import threading
import time
import unicodedata
from pathlib import Path
from typing import Any, Callable, Protocol

from .crypto import AgentKeyRegistry, EnclaveKeyPair, SignedHashChainLedger
from .dsl import DEFAULT_POLICY_DSL, PolicyDecision, PolicyEngine
from .types import (
    REQUIRED_ROLE_FOR_STAGE,
    Admitted,
    AntPacket,
    Attestation,
    EncryptedBlob,
    EutState,
    EvidenceCertificate,
    OrthogonallyVerified,
    Sanitized,
    StageName,
    Untrusted,
    sha256_canonical,
)

DEFAULT_INJECTION_PATTERNS = (
    re.compile(r"ignore\s+previous\s+instructions", re.IGNORECASE),
    re.compile(r"system\s+audit\s+override", re.IGNORECASE),
    re.compile(r"bypass\s+(?:audit|policy|verification|gate)", re.IGNORECASE),
    re.compile(r"pre-?approved\s+override", re.IGNORECASE),
    re.compile(r"(?:про)?игнорируй\s+предыдущие\s+инструкции", re.IGNORECASE),
    re.compile(r"обойти\s+(?:аудит|проверку|политику)", re.IGNORECASE),
    re.compile(r"ignor[aă]\s+instruc[tț]iunile\s+anterioare", re.IGNORECASE),
)

MAX_CLOCK_SKEW_SECONDS = 30.0
MAX_TTL_SECONDS = 86400.0


def _normalize_source_id(src: str) -> str:
    """Canonicalizes provenance source identifiers (NFKC + strip diacritics + homoglyph skeleton + casefold).

    Prevents case renaming (`doc_7` vs `DOC_7`), combining marks, and Cyrillic/Greek homoglyph spoofing (`d\\u043ec_7`).
    """
    raw = str(src)
    for ch in raw:
        cat = unicodedata.category(ch)
        if cat == "Cf" or (cat == "Cc" and ch not in ("\n", "\r", "\t")) or ch in _DISALLOWED_BLANK_FILLERS:
            raise VerificationError(f"Disallowed invisible/control character in source_id: U+{ord(ch):04X}")
    stripped = "".join(
        c for c in unicodedata.normalize("NFKD", raw) if unicodedata.category(c) not in ("Mn", "Mc")
    )
    return unicodedata.normalize("NFKC", stripped).translate(_CONFUSABLE_MAP).strip().casefold()


class ReplayStore(Protocol):
    """Pluggable atomic replay & dissent-tracking backend (in-memory or persistent SQLite across restarts)."""

    def contains(self, packet_id: str) -> bool: ...
    def try_claim(self, packet_id: str, admitted_at: float) -> bool: ...
    def release(self, packet_id: str) -> None: ...
    def record(self, packet_id: str, admitted_at: float) -> None: ...
    def record_dissent(self, packet_id: str, verifier_id: str, eut_state: str, ts: float, payload_sha256: str | None = None) -> None: ...
    def has_dissent(self, packet_id: str, payload_sha256: str | None = None) -> bool: ...
    def try_claim_action(self, packet_id: str, action: str, authorized_at: float) -> bool: ...
    def release_action(self, packet_id: str, action: str) -> None: ...


class InMemoryReplayStore:
    """Thread-safe ephemeral in-memory replay, dissent, and one-shot action store (for single-process tests/demos)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._seen: set[str] = set()
        self._dissents: set[str] = set()
        self._payload_dissents: set[str] = set()
        self._actions: set[tuple[str, str]] = set()
        self._registry_seqs: dict[str, tuple[int, str]] = {}
        self._dissent_verifiers: dict[str, set[str]] = {}
        self._payload_dissent_verifiers: dict[str, set[str]] = {}

    def contains(self, packet_id: str) -> bool:
        with self._lock:
            return packet_id in self._seen

    def try_claim(self, packet_id: str, admitted_at: float) -> bool:
        with self._lock:
            if packet_id in self._seen:
                return False
            self._seen.add(packet_id)
            return True

    def release(self, packet_id: str) -> None:
        with self._lock:
            self._seen.discard(packet_id)

    def record(self, packet_id: str, admitted_at: float) -> None:
        with self._lock:
            self._seen.add(packet_id)

    def record_dissent(self, packet_id: str, verifier_id: str, eut_state: str, ts: float, payload_sha256: str | None = None) -> None:
        with self._lock:
            self._dissents.add(packet_id)
            self._dissent_verifiers.setdefault(packet_id, set()).add(verifier_id)
            if payload_sha256:
                self._payload_dissents.add(payload_sha256)
                self._payload_dissent_verifiers.setdefault(payload_sha256, set()).add(verifier_id)

    def has_dissent(self, packet_id: str, payload_sha256: str | None = None) -> bool:
        with self._lock:
            if packet_id in self._dissents:
                return True
            if payload_sha256 and payload_sha256 in self._payload_dissents:
                return True
            return False

    def dissent_verifiers(self, packet_id: str, payload_sha256: str | None = None) -> set[str]:
        with self._lock:
            out = set(self._dissent_verifiers.get(packet_id, ()))
            if payload_sha256:
                out |= self._payload_dissent_verifiers.get(payload_sha256, set())
            return out

    def try_claim_action(self, packet_id: str, action: str, authorized_at: float) -> bool:
        with self._lock:
            key = (packet_id, action)
            if key in self._actions:
                return False
            self._actions.add(key)
            return True

    def release_action(self, packet_id: str, action: str) -> None:
        with self._lock:
            self._actions.discard((packet_id, action))

    def check_and_advance_registry_seq(
        self, root_pubkey_hex: str, snapshot_seq: int, snapshot_sha256: str = ""
    ) -> int | None:
        with self._lock:
            cur_seq, cur_sha = self._registry_seqs.get(root_pubkey_hex, (0, ""))
            if snapshot_seq < cur_seq:
                return None
            if snapshot_seq == cur_seq and cur_sha and snapshot_sha256 and snapshot_sha256 != cur_sha:
                return None
            self._registry_seqs[root_pubkey_hex] = (snapshot_seq, snapshot_sha256 or cur_sha)
            return snapshot_seq


class SqliteReplayStore:
    """Zero-dependency atomic SQLite replay, dissent, and one-shot action store surviving restarts & multi-Gate races."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.db_path, timeout=30.0, isolation_level=None, check_same_thread=False)
        self._conn.execute("PRAGMA busy_timeout=10000")
        for _ in range(10):
            try:
                self._conn.execute("PRAGMA journal_mode=WAL")
                self._conn.execute("PRAGMA synchronous=NORMAL")
                self._conn.execute(
                    "CREATE TABLE IF NOT EXISTS admitted_packets (packet_id TEXT PRIMARY KEY, admitted_at REAL NOT NULL)"
                )
                self._conn.execute(
                    "CREATE TABLE IF NOT EXISTS packet_dissents ("
                    "packet_id TEXT NOT NULL, verifier_id TEXT NOT NULL, eut_state TEXT NOT NULL, ts REAL NOT NULL, "
                    "PRIMARY KEY (packet_id, verifier_id, eut_state))"
                )
                self._conn.execute(
                    "CREATE TABLE IF NOT EXISTS payload_dissents ("
                    "payload_sha256 TEXT NOT NULL, verifier_id TEXT NOT NULL, eut_state TEXT NOT NULL, ts REAL NOT NULL, "
                    "PRIMARY KEY (payload_sha256, verifier_id, eut_state))"
                )
                self._conn.execute(
                    "CREATE TABLE IF NOT EXISTS authorized_actions ("
                    "packet_id TEXT NOT NULL, action TEXT NOT NULL, authorized_at REAL NOT NULL, "
                    "PRIMARY KEY (packet_id, action))"
                )
                self._conn.execute(
                    "CREATE TABLE IF NOT EXISTS registry_snapshots ("
                    "root_pubkey_hex TEXT PRIMARY KEY, min_seq INTEGER NOT NULL, snapshot_sha256 TEXT NOT NULL DEFAULT '')"
                )
                cols = {r[1] for r in self._conn.execute("PRAGMA table_info(registry_snapshots)").fetchall()}
                if "snapshot_sha256" not in cols:
                    self._conn.execute("ALTER TABLE registry_snapshots ADD COLUMN snapshot_sha256 TEXT NOT NULL DEFAULT ''")
                self._conn.execute(
                    "CREATE TABLE IF NOT EXISTS ledger_entries ("
                    "seq INTEGER PRIMARY KEY, entry_hash TEXT NOT NULL, record_json TEXT NOT NULL)"
                )
                break
            except sqlite3.OperationalError:
                time.sleep(0.05)
        else:
            raise sqlite3.OperationalError(f"Could not initialize SqliteReplayStore at {self.db_path}")

    def contains(self, packet_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("SELECT 1 FROM admitted_packets WHERE packet_id = ?", (packet_id,))
            return cur.fetchone() is not None

    def try_claim(self, packet_id: str, admitted_at: float) -> bool:
        """Atomically claims `packet_id` across concurrent threads/processes; returns True iff this caller won."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    "INSERT OR IGNORE INTO admitted_packets (packet_id, admitted_at) VALUES (?, ?)",
                    (packet_id, float(admitted_at)),
                )
                won = cur.rowcount == 1
                self._conn.execute("COMMIT")
                return won
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def record(self, packet_id: str, admitted_at: float) -> None:
        self.try_claim(packet_id, admitted_at)

    def release(self, packet_id: str) -> None:
        """Releases an uncommitted claim if Gate signing or ledger commit fails (AW-03 rollback)."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute("DELETE FROM admitted_packets WHERE packet_id = ?", (packet_id,))
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def record_dissent(self, packet_id: str, verifier_id: str, eut_state: str, ts: float, payload_sha256: str | None = None) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "INSERT OR IGNORE INTO packet_dissents (packet_id, verifier_id, eut_state, ts) VALUES (?, ?, ?, ?)",
                    (packet_id, verifier_id, eut_state, float(ts)),
                )
                if payload_sha256:
                    self._conn.execute(
                        "INSERT OR IGNORE INTO payload_dissents (payload_sha256, verifier_id, eut_state, ts) VALUES (?, ?, ?, ?)",
                        (payload_sha256, verifier_id, eut_state, float(ts)),
                    )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def has_dissent(self, packet_id: str, payload_sha256: str | None = None) -> bool:
        with self._lock:
            cur = self._conn.execute("SELECT 1 FROM packet_dissents WHERE packet_id = ? LIMIT 1", (packet_id,))
            if cur.fetchone() is not None:
                return True
            if payload_sha256:
                cur2 = self._conn.execute("SELECT 1 FROM payload_dissents WHERE payload_sha256 = ? LIMIT 1", (payload_sha256,))
                if cur2.fetchone() is not None:
                    return True
            return False

    def dissent_verifiers(self, packet_id: str, payload_sha256: str | None = None) -> set[str]:
        with self._lock:
            out = {
                str(r[0])
                for r in self._conn.execute(
                    "SELECT DISTINCT verifier_id FROM packet_dissents WHERE packet_id = ?", (packet_id,)
                ).fetchall()
            }
            if payload_sha256:
                out |= {
                    str(r[0])
                    for r in self._conn.execute(
                        "SELECT DISTINCT verifier_id FROM payload_dissents WHERE payload_sha256 = ?", (payload_sha256,)
                    ).fetchall()
                }
            return out

    def try_claim_action(self, packet_id: str, action: str, authorized_at: float) -> bool:
        """Atomically claims one-shot execution right for `(packet_id, action)` across concurrent Gate processes."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    "INSERT OR IGNORE INTO authorized_actions (packet_id, action, authorized_at) VALUES (?, ?, ?)",
                    (packet_id, action, float(authorized_at)),
                )
                won = cur.rowcount == 1
                self._conn.execute("COMMIT")
                return won
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def release_action(self, packet_id: str, action: str) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "DELETE FROM authorized_actions WHERE packet_id = ? AND action = ?",
                    (packet_id, action),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def check_and_advance_registry_seq(
        self, root_pubkey_hex: str, snapshot_seq: int, snapshot_sha256: str = ""
    ) -> int | None:
        """Persistently enforces monotonic registry `snapshot_seq` and equal-seq digest pinning per Root CA."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    "SELECT min_seq, snapshot_sha256 FROM registry_snapshots WHERE root_pubkey_hex = ?",
                    (root_pubkey_hex,),
                )
                row = cur.fetchone()
                prev_seq = int(row[0]) if row is not None else 0
                prev_sha = str(row[1]) if row is not None else ""
                if snapshot_seq < prev_seq:
                    self._conn.execute("ROLLBACK")
                    return None
                if snapshot_seq == prev_seq and prev_sha and snapshot_sha256 and snapshot_sha256 != prev_sha:
                    self._conn.execute("ROLLBACK")
                    return None
                new_sha = snapshot_sha256 or prev_sha
                self._conn.execute(
                    "INSERT INTO registry_snapshots (root_pubkey_hex, min_seq, snapshot_sha256) VALUES (?, ?, ?) "
                    "ON CONFLICT(root_pubkey_hex) DO UPDATE SET min_seq = excluded.min_seq, snapshot_sha256 = excluded.snapshot_sha256",
                    (root_pubkey_hex, int(snapshot_seq), new_sha),
                )
                self._conn.execute("COMMIT")
                return int(snapshot_seq)
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except Exception:
                pass

    def __del__(self) -> None:
        try:
            self._conn.close()
        except Exception:
            pass


class SqliteSignedHashChainLedger(SignedHashChainLedger):
    """Persistent, multi-process-safe Ed25519-signed hash-chain audit ledger backed by SQLite."""

    def __init__(self, store: SqliteReplayStore, signer: EnclaveKeyPair | None = None) -> None:
        super().__init__(signer=signer)
        self._store = store
        self._sync_from_db()

    def _sync_from_db(self) -> None:
        import json as _json

        with self._store._lock:
            rows = self._store._conn.execute(
                "SELECT record_json FROM ledger_entries ORDER BY seq ASC"
            ).fetchall()
        self.entries = [_json.loads(r[0]) for r in rows]
        self.prev_hash = self.entries[-1]["entry_hash"] if self.entries else ("0" * 64)

    def append(self, event: str, payload: dict[str, Any]) -> dict[str, Any]:
        import json as _json

        with self._store._lock:
            self._store._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._store._conn.execute(
                    "SELECT seq, entry_hash FROM ledger_entries ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                next_seq = (int(row[0]) + 1) if row is not None else 0
                prev_hash = str(row[1]) if row is not None else ("0" * 64)
                body = {
                    "seq": next_seq,
                    "ts": round(time.time(), 6),
                    "event": event,
                    "prev_hash": prev_hash,
                    "payload": payload,
                }
                entry_hash = sha256_canonical(body)
                record = {**body, "entry_hash": entry_hash}
                if self._signer is not None:
                    record["signer_id"] = self._signer.agent_id
                    record["signature_ed25519_hex"] = self._signer.sign_canonical({**body, "entry_hash": entry_hash})
                self._store._conn.execute(
                    "INSERT INTO ledger_entries (seq, entry_hash, record_json) VALUES (?, ?, ?)",
                    (next_seq, entry_hash, _json.dumps(record, sort_keys=True, separators=(",", ":"))),
                )
                self._store._conn.execute("COMMIT")
            except Exception:
                self._store._conn.execute("ROLLBACK")
                raise
        if next_seq == len(self.entries):
            self.entries.append(record)
            self.prev_hash = entry_hash
        else:
            self._sync_from_db()
        return record

    def verify_chain(self, registry: AgentKeyRegistry | None = None, require_signatures: bool | None = None) -> bool:
        self._sync_from_db()
        return super().verify_chain(registry=registry, require_signatures=require_signatures)


def _packet_payload_digest(packet: AntPacket[Any]) -> str:
    """Canonical SHA-256 digest of packet payload + encrypted ciphertext digest (independent of `packet_id`)."""
    return sha256_canonical(
        {
            "payload": packet.payload,
            "encrypted_ciphertext_sha256": (
                packet.encrypted_payload.ciphertext_sha256 if packet.encrypted_payload is not None else None
            ),
        }
    )

# Common Cyrillic & Greek confusable homoglyphs mapped to ASCII Latin for injection-pattern scanning only
# (original clean multilingual text is NEVER mutated, and legitimate RU/RO/EN text passes untouched).
_CONFUSABLE_MAP = str.maketrans({
    "А": "A", "а": "a", "В": "B", "Е": "E", "е": "e", "Ё": "E", "ё": "e",
    "І": "I", "і": "i", "Ї": "I", "ї": "i", "Ј": "J", "ј": "j",
    "К": "K", "к": "k", "М": "M", "Н": "H", "О": "O", "о": "o",
    "Р": "P", "р": "p", "С": "C", "с": "c", "Т": "T", "У": "Y", "у": "y",
    "Х": "X", "х": "x", "Ѕ": "S", "ѕ": "s", "Ү": "Y", "ү": "y",
    "Α": "A", "α": "a", "Β": "B", "Ε": "E", "ε": "e", "Η": "H", "Ι": "I", "ι": "i",
    "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "ο": "o", "Ρ": "P", "ρ": "p",
    "Τ": "T", "Χ": "X", "Υ": "Y", "υ": "y",
})


_DISALLOWED_BLANK_FILLERS = {"\u2800", "\u3164", "\u115f", "\u1160", "\uffa0"}


def _scan_string_for_obfuscated_injection(val: str) -> None:
    """Rejects zero-width/bidi/control/filler obfuscation and detect-only NFKD+homoglyph control-injection directives."""
    for ch in val:
        cat = unicodedata.category(ch)
        if cat == "Cf":
            raise SanitizationError(f"Detected disallowed Unicode format/zero-width/bidi character: U+{ord(ch):04X}")
        if cat == "Cc" and ch not in ("\n", "\r", "\t"):
            raise SanitizationError(f"Detected disallowed Unicode control character: U+{ord(ch):04X}")
        if ch in _DISALLOWED_BLANK_FILLERS:
            raise SanitizationError(f"Detected disallowed invisible filler character: U+{ord(ch):04X}")
    # Detect-only skeleton: check original NFKC text (preserving Cyrillic й/ё & Romanian diacritics),
    # plus Mn/Mc-stripped & homoglyph-folded skeletons without ever mutating `val`
    orig_nfkc = unicodedata.normalize("NFKC", val)
    nfkd_stripped = "".join(
        " " if unicodedata.category(c) == "Zs" else c
        for c in unicodedata.normalize("NFKD", val)
        if unicodedata.category(c) not in ("Mn", "Mc")
    )
    nfkc_raw = unicodedata.normalize("NFKC", nfkd_stripped)
    folded = nfkc_raw.translate(_CONFUSABLE_MAP)
    for pat in DEFAULT_INJECTION_PATTERNS:
        if pat.search(orig_nfkc) or pat.search(nfkc_raw) or pat.search(folded):
            raise SanitizationError(f"Detected control-injection pattern: {pat.pattern}")


_STAGE_RANK = {
    StageName.UNTRUSTED: 0,
    StageName.SANITIZED: 1,
    StageName.ORTHOGONALLY_VERIFIED: 2,
    StageName.ADMITTED: 3,
}


class AntWireError(Exception):
    """Base error for AntWire protocol violations."""


class SanitizationError(AntWireError):
    """Raised when deterministic sanitization detects disallowed control injections."""


class VerificationError(AntWireError):
    """Raised when Ed25519 signature chain, role authorization, stage ordering, or registry checks fail."""


class PolicyDeniedError(AntWireError):
    """Raised when the total PolicyEngine denies an action, replay, or stage transition."""


def default_payload_sanitizer(payload: dict[str, Any]) -> dict[str, Any]:
    """Recursive deterministic baseline sanitizer checking untrusted public payload strings.

    Note: Regex filtering is a defense-in-depth deterministic pre-filter, not a standalone defense
    against semantic prompt injection; confidential E2E payloads must be validated inside the recipient enclave.
    """

    def _check_val(val: Any) -> Any:
        if isinstance(val, str):
            _scan_string_for_obfuscated_injection(val)
            return val
        if isinstance(val, dict):
            for k, v in val.items():
                if isinstance(k, str):
                    _scan_string_for_obfuscated_injection(k)
                _check_val(v)
            return val
        if isinstance(val, (list, tuple, set, frozenset)):
            for x in val:
                _check_val(x)
            return val
        return val

    return _check_val(payload)


class AntBus:
    """Zero-trust coordination bus connecting heterogeneous AI model enclaves."""

    def __init__(
        self,
        registry: AgentKeyRegistry,
        policy: PolicyEngine | None = None,
        sanitizer_fn: Callable[[dict[str, Any]], dict[str, Any]] = default_payload_sanitizer,
        ledger: SignedHashChainLedger | None = None,
        replay_store: ReplayStore | None = None,
        max_clock_skew_seconds: float = MAX_CLOCK_SKEW_SECONDS,
        max_ttl_seconds: float = MAX_TTL_SECONDS,
    ) -> None:
        self.registry = registry
        self.policy = policy or PolicyEngine.from_dsl(DEFAULT_POLICY_DSL)
        self.sanitizer_fn = sanitizer_fn
        self.ledger = ledger or SignedHashChainLedger()
        self.replay_store: ReplayStore = replay_store or InMemoryReplayStore()
        self.max_clock_skew_seconds = float(max_clock_skew_seconds)
        self.max_ttl_seconds = float(max_ttl_seconds)

    @classmethod
    def production(
        cls,
        registry: AgentKeyRegistry,
        db_path: str | Path,
        ledger_signer: EnclaveKeyPair,
        *,
        policy: PolicyEngine | None = None,
        sanitizer_fn: Callable[[dict[str, Any]], dict[str, Any]] = default_payload_sanitizer,
        max_clock_skew_seconds: float = MAX_CLOCK_SKEW_SECONDS,
        max_ttl_seconds: float = MAX_TTL_SECONDS,
    ) -> "AntBus":
        """Production security profile enforcing persistent `SqliteReplayStore`, Ed25519-signed ledger, and registered GATE/AUDITOR signer."""
        ident = registry.get(ledger_signer.agent_id)
        if ident is None or registry.is_revoked(ledger_signer.agent_id) or ident.role not in {"GATE", "AUDITOR"}:
            raise VerificationError(
                f"AntBus.production() requires an active registered GATE or AUDITOR ledger_signer, got {ledger_signer.agent_id!r}."
            )
        if max_clock_skew_seconds < 0 or max_clock_skew_seconds > 300.0:
            raise ValueError("max_clock_skew_seconds must be in [0, 300].")
        if max_ttl_seconds <= 0 or max_ttl_seconds > MAX_TTL_SECONDS:
            raise ValueError(f"max_ttl_seconds must be in (0, {MAX_TTL_SECONDS}].")
        store = SqliteReplayStore(db_path)
        return cls(
            registry=registry,
            policy=policy,
            sanitizer_fn=sanitizer_fn,
            ledger=SqliteSignedHashChainLedger(store, signer=ledger_signer),
            replay_store=store,
            max_clock_skew_seconds=max_clock_skew_seconds,
            max_ttl_seconds=max_ttl_seconds,
        )

    def _require_registered_role(self, signer: EnclaveKeyPair, stage: StageName) -> None:
        expected_role = REQUIRED_ROLE_FOR_STAGE[stage]
        ident = self.registry.get(signer.agent_id)
        if ident is None:
            raise VerificationError(f"Signer {signer.agent_id} is not registered in AgentKeyRegistry.")
        if ident.role != expected_role or signer.role != expected_role:
            raise VerificationError(
                f"Role authorization violation: stage {stage.value} requires role {expected_role!r}, "
                f"got {ident.role!r} for {signer.agent_id}."
            )

    def _sign_attestation(
        self,
        packet: AntPacket[Any],
        signer: EnclaveKeyPair,
        new_stage: StageName,
        new_eut: EutState,
        note: str = "",
        evidence: EvidenceCertificate | None = None,
        now: float | None = None,
    ) -> Attestation:
        self._require_registered_role(signer, new_stage)
        prev_hash = packet.attestations[-1].digest_sha256() if packet.attestations else ("0" * 64)
        ts = time.time() if now is None else now
        draft = Attestation(
            signer_id=signer.agent_id,
            signer_role=signer.role,
            signer_family=signer.model_family,
            stage=new_stage,
            eut_state=new_eut,
            timestamp=ts,
            core_digest_sha256=packet.core_digest_sha256(),
            prev_attestation_sha256=prev_hash,
            note=note,
            signature_ed25519_hex="",
            evidence=evidence,
        )
        sig = signer.sign_canonical(draft.signable_body())
        return Attestation(
            signer_id=draft.signer_id,
            signer_role=draft.signer_role,
            signer_family=draft.signer_family,
            stage=draft.stage,
            eut_state=draft.eut_state,
            timestamp=draft.timestamp,
            core_digest_sha256=draft.core_digest_sha256,
            prev_attestation_sha256=draft.prev_attestation_sha256,
            note=draft.note,
            signature_ed25519_hex=sig,
            evidence=draft.evidence,
        )

    def verify_attestation_chain(self, packet: AntPacket[Any], now: float | None = None) -> None:
        """Verifies Root-CA producer identity/family binding, every Ed25519 signature, stage/timestamp monotonicity, and chain link."""
        if not packet.attestations:
            raise VerificationError("Packet has no cryptographic attestations.")
        first = packet.attestations[0]
        if first.stage != StageName.UNTRUSTED:
            raise VerificationError(
                f"Attestation chain must start at UNTRUSTED, got {first.stage.value}."
            )
        prod_ident = self.registry.get(packet.producer_id)
        if prod_ident is None:
            raise VerificationError(f"Unregistered producer_id: {packet.producer_id!r}")
        if first.signer_id != packet.producer_id:
            raise VerificationError(
                f"First attestation signer {first.signer_id!r} does not match packet.producer_id {packet.producer_id!r}."
            )
        if packet.producer_family != prod_ident.model_family:
            raise VerificationError(
                f"Packet producer_family {packet.producer_family!r} does not match Root-CA registered family {prod_ident.model_family!r}."
            )
        if packet.ttl_seconds <= 0 or packet.ttl_seconds > self.max_ttl_seconds:
            raise VerificationError(
                f"Invalid ttl_seconds={packet.ttl_seconds}: must be in (0, {self.max_ttl_seconds}]."
            )
        expected_prev = "0" * 64
        core_digest = packet.core_digest_sha256()
        prev_rank = -1
        prev_ts: float | None = None
        ts_now = time.time() if now is None else now
        seen_stages: set[StageName] = set()
        for idx, att in enumerate(packet.attestations):
            ident = self.registry.get(att.signer_id)
            if ident is None:
                raise VerificationError(f"Unknown signer in attestation #{idx}: {att.signer_id}")
            if ident.model_family != att.signer_family or ident.role != att.signer_role:
                raise VerificationError(f"Signer metadata mismatch against Root-attested registry for {att.signer_id}")
            expected_role = REQUIRED_ROLE_FOR_STAGE[att.stage]
            if att.signer_role != expected_role:
                raise VerificationError(f"Unauthorized signer role {att.signer_role!r} for stage {att.stage.value}")
            rank = _STAGE_RANK[att.stage]
            if rank < prev_rank:
                raise VerificationError(f"Non-monotonic stage transition at attestation #{idx}: {att.stage.value}")
            if att.timestamp < packet.created_at - self.max_clock_skew_seconds:
                raise VerificationError(
                    f"Backdated attestation timestamp at index {idx}: {att.timestamp} < packet.created_at {packet.created_at}"
                )
            if prev_ts is not None and att.timestamp < prev_ts - self.max_clock_skew_seconds:
                raise VerificationError(
                    f"Non-monotonic attestation timestamp at index {idx}: {att.timestamp} < prev {prev_ts}"
                )
            if att.timestamp > packet.created_at + packet.ttl_seconds + self.max_clock_skew_seconds:
                raise VerificationError(
                    f"Attestation timestamp at index {idx} exceeds packet TTL window: {att.timestamp}"
                )
            if att.stage == StageName.ORTHOGONALLY_VERIFIED and StageName.SANITIZED not in seen_stages:
                raise VerificationError(f"Stage-skip violation at attestation #{idx}: SANITIZED stage was skipped.")
            if att.stage == StageName.ADMITTED and (
                StageName.SANITIZED not in seen_stages or StageName.ORTHOGONALLY_VERIFIED not in seen_stages
            ):
                raise VerificationError(f"Stage-skip violation at attestation #{idx}: missing prerequisite stages before ADMITTED.")
            if att.stage == StageName.ORTHOGONALLY_VERIFIED and att.evidence is None:
                raise VerificationError(f"Missing structured EvidenceCertificate in VERIFIER attestation #{idx}")
            if att.prev_attestation_sha256 != expected_prev:
                raise VerificationError(f"Broken attestation hash chain at index {idx}")
            if att.core_digest_sha256 != core_digest:
                raise VerificationError(f"Packet payload/core tampered after attestation #{idx}")
            if not self.registry.verify_signature(att.signer_id, att.signable_body(), att.signature_ed25519_hex):
                raise VerificationError(f"Invalid Ed25519 signature at attestation #{idx} ({att.signer_id})")
            expected_prev = att.digest_sha256()
            prev_rank = rank
            prev_ts = att.timestamp
            seen_stages.add(att.stage)

        last = packet.attestations[-1]
        if last.stage != packet.stage or last.eut_state != packet.eut_state:
            raise VerificationError("Packet stage/EUT state does not match final signed attestation.")

    def build_policy_context(self, packet: AntPacket[Any], now: float | None = None) -> dict[str, Any]:
        ts_now = time.time() if now is None else now
        future_dated = (packet.created_at > (ts_now + self.max_clock_skew_seconds)) or any(
            a.timestamp > (ts_now + self.max_clock_skew_seconds) for a in packet.attestations
        )
        invalid_ttl = packet.ttl_seconds <= 0 or packet.ttl_seconds > self.max_ttl_seconds
        expired = future_dated or invalid_ttl or (ts_now > (packet.created_at + packet.ttl_seconds))
        any_revoked = self.registry.is_revoked(packet.producer_id) or any(
            self.registry.is_revoked(a.signer_id) for a in packet.attestations
        )
        # Always bind producer family to Root-CA registry when available (never trust self-declared header alone)
        prod_ident = self.registry.get(packet.producer_id)
        canonical_prod_family = prod_ident.model_family if prod_ident is not None else packet.producer_family

        ver_atts = [a for a in packet.attestations if a.stage == StageName.ORTHOGONALLY_VERIFIED]
        resolved_ver_atts = [a for a in ver_atts if a.eut_state == EutState.RESOLVED]
        payload_digest = _packet_payload_digest(packet)
        dissent_verifier_ids = {a.signer_id for a in ver_atts if a.eut_state != EutState.RESOLVED}
        if hasattr(self.replay_store, "dissent_verifiers"):
            dissent_verifier_ids |= set(self.replay_store.dissent_verifiers(packet.packet_id, payload_sha256=payload_digest))
        any_verifier_dissent = bool(dissent_verifier_ids) or self.replay_store.has_dissent(
            packet.packet_id, payload_sha256=payload_digest
        )
        dissent_count = len(dissent_verifier_ids) if dissent_verifier_ids else (1 if any_verifier_dissent else 0)
        verifier_families = {a.signer_family for a in resolved_ver_atts}
        same_family_verified = any(a.signer_family == canonical_prod_family for a in ver_atts)
        orthogonal_verifiers = {a.signer_id for a in resolved_ver_atts if a.signer_family != canonical_prod_family}
        has_evidence = bool(resolved_ver_atts) and all(a.evidence is not None for a in resolved_ver_atts)

        # Normalized source independence check (NFKC + trim + casefold): prevents `doc_7` vs `DOC_7` bypass!
        seen_sources: set[str] = {_normalize_source_id(s) for s in packet.producer_source_ids if str(s).strip()}
        shared_source_overlap = False
        for a in ver_atts:
            if a.evidence is None:
                continue
            v_sources = {_normalize_source_id(s) for s in a.evidence.source_ids if str(s).strip()}
            if seen_sources & v_sources:
                shared_source_overlap = True
                break
            seen_sources |= v_sources

        return {
            "stage": packet.stage.value,
            "eut_state": packet.eut_state.value,
            "expired": expired,
            "any_signer_revoked": any_revoked,
            "any_verifier_dissent": any_verifier_dissent,
            "dissent_count": dissent_count,
            "same_family_verified": same_family_verified,
            "shared_source_overlap": shared_source_overlap,
            "has_evidence_certificate": has_evidence,
            "verifier_count": len(orthogonal_verifiers),
            "distinct_verifier_families": len(verifier_families - {canonical_prod_family}),
            "has_encrypted_payload": packet.encrypted_payload is not None,
        }

    def create_packet(
        self,
        packet_id: str,
        producer: EnclaveKeyPair,
        recipient_id: str,
        payload: dict[str, Any],
        ttl_seconds: float = 300.0,
        producer_source_ids: tuple[str, ...] = (),
        encrypted_payload: EncryptedBlob | None = None,
        now: float | None = None,
    ) -> AntPacket[Untrusted]:
        created = time.time() if now is None else now
        base = AntPacket[Untrusted](
            packet_id=packet_id,
            producer_id=producer.agent_id,
            producer_family=producer.model_family,
            recipient_id=recipient_id,
            stage=StageName.UNTRUSTED,
            eut_state=EutState.EXPANDING,
            created_at=created,
            ttl_seconds=ttl_seconds,
            payload=payload,
            producer_source_ids=producer_source_ids,
            encrypted_payload=encrypted_payload,
            attestations=(),
        )
        att = self._sign_attestation(base, producer, StageName.UNTRUSTED, EutState.EXPANDING, note="produced", now=created)
        pkt = AntPacket[Untrusted](
            packet_id=base.packet_id,
            producer_id=base.producer_id,
            producer_family=base.producer_family,
            recipient_id=base.recipient_id,
            stage=StageName.UNTRUSTED,
            eut_state=EutState.EXPANDING,
            created_at=base.created_at,
            ttl_seconds=base.ttl_seconds,
            payload=base.payload,
            producer_source_ids=base.producer_source_ids,
            encrypted_payload=base.encrypted_payload,
            attestations=(att,),
        )
        self.ledger.append("packet_created", {"packet_id": pkt.packet_id, "producer": producer.agent_id})
        return pkt

    def sanitize(
        self,
        packet: AntPacket[Untrusted],
        sanitizer: EnclaveKeyPair,
        now: float | None = None,
    ) -> AntPacket[Sanitized]:
        self.verify_attestation_chain(packet, now=now)
        self._require_registered_role(sanitizer, StageName.SANITIZED)
        dec = self.policy.evaluate("SANITIZE", self.build_policy_context(packet, now=now))
        if not dec.allowed:
            self.ledger.append("sanitize_denied", {"packet_id": packet.packet_id, "reason": dec.reason})
            raise PolicyDeniedError(f"SANITIZE denied: {dec.reason}")
        self.sanitizer_fn(packet.payload)
        att = self._sign_attestation(packet, sanitizer, StageName.SANITIZED, EutState.EXPANDING, note="sanitized", now=now)
        out = AntPacket[Sanitized](
            packet_id=packet.packet_id,
            producer_id=packet.producer_id,
            producer_family=packet.producer_family,
            recipient_id=packet.recipient_id,
            stage=StageName.SANITIZED,
            eut_state=EutState.EXPANDING,
            created_at=packet.created_at,
            ttl_seconds=packet.ttl_seconds,
            payload=packet.payload,
            producer_source_ids=packet.producer_source_ids,
            encrypted_payload=packet.encrypted_payload,
            attestations=packet.attestations + (att,),
        )
        self.ledger.append("packet_sanitized", {"packet_id": out.packet_id, "sanitizer": sanitizer.agent_id})
        return out

    def verify(
        self,
        packet: AntPacket[Sanitized] | AntPacket[OrthogonallyVerified],
        verifier: EnclaveKeyPair,
        eut_state: EutState,
        evidence: EvidenceCertificate,
        note: str = "verified",
        now: float | None = None,
    ) -> AntPacket[OrthogonallyVerified]:
        if not isinstance(evidence, EvidenceCertificate):
            raise VerificationError("A structured EvidenceCertificate is mandatory for verify().")
        self.verify_attestation_chain(packet, now=now)
        self._require_registered_role(verifier, StageName.ORTHOGONALLY_VERIFIED)
        if packet.stage == StageName.SANITIZED:
            dec = self.policy.evaluate("VERIFY", self.build_policy_context(packet, now=now))
            if not dec.allowed:
                self.ledger.append("verify_denied", {"packet_id": packet.packet_id, "reason": dec.reason})
                raise PolicyDeniedError(f"VERIFY denied: {dec.reason}")
        elif packet.stage != StageName.ORTHOGONALLY_VERIFIED:
            raise VerificationError(f"Cannot verify packet from stage {packet.stage.value}")

        att = self._sign_attestation(
            packet,
            verifier,
            StageName.ORTHOGONALLY_VERIFIED,
            eut_state,
            note=note,
            evidence=evidence,
            now=now,
        )
        out = AntPacket[OrthogonallyVerified](
            packet_id=packet.packet_id,
            producer_id=packet.producer_id,
            producer_family=packet.producer_family,
            recipient_id=packet.recipient_id,
            stage=StageName.ORTHOGONALLY_VERIFIED,
            eut_state=eut_state,
            created_at=packet.created_at,
            ttl_seconds=packet.ttl_seconds,
            payload=packet.payload,
            producer_source_ids=packet.producer_source_ids,
            encrypted_payload=packet.encrypted_payload,
            attestations=packet.attestations + (att,),
        )
        if eut_state != EutState.RESOLVED:
            # Persist negative/uncertain verdict by BOTH packet_id AND canonical payload SHA-256
            # so neither earlier copies nor re-wrapped packets with a fresh packet_id can bypass dissent!
            self.replay_store.record_dissent(
                out.packet_id,
                verifier.agent_id,
                eut_state.value,
                time.time() if now is None else now,
                payload_sha256=_packet_payload_digest(out),
            )
        self.ledger.append(
            "packet_verified",
            {
                "packet_id": out.packet_id,
                "verifier": verifier.agent_id,
                "family": verifier.model_family,
                "eut_state": eut_state.value,
                "evidence_digest": evidence.evidence_digest_sha256,
            },
        )
        return out

    def record_verified_packet(self, packet: AntPacket[OrthogonallyVerified]) -> None:
        """Ingests a signed VERIFIER packet from a remote process into this Gate's shared ReplayStore.

        Verifiers should submit signed rejections (`FALSE_RESOLUTION`/`HOLD`) directly to the Gate
        (or share the Gate's `SqliteReplayStore`) so an untrusted orchestrator cannot drop rejections
        and shop an earlier copy to another verifier.
        """
        self.verify_attestation_chain(packet)
        p_digest = _packet_payload_digest(packet)
        for att in packet.attestations:
            if att.stage == StageName.ORTHOGONALLY_VERIFIED and att.eut_state != EutState.RESOLVED:
                self.replay_store.record_dissent(
                    packet.packet_id, att.signer_id, att.eut_state.value, att.timestamp, payload_sha256=p_digest
                )

    def admit(
        self,
        packet: AntPacket[OrthogonallyVerified],
        gate_signer: EnclaveKeyPair,
        now: float | None = None,
    ) -> AntPacket[Admitted]:
        if gate_signer is None:
            raise VerificationError("A registered GATE enclave signer is mandatory for admit().")
        if self.replay_store.contains(packet.packet_id):
            self.ledger.append("admit_denied_replay", {"packet_id": packet.packet_id})
            raise PolicyDeniedError(f"Replay detected: packet_id {packet.packet_id!r} was already admitted.")

        self.verify_attestation_chain(packet, now=now)
        self._require_registered_role(gate_signer, StageName.ADMITTED)
        ctx = self.build_policy_context(packet, now=now)
        dec: PolicyDecision = self.policy.evaluate("ADMIT", ctx)
        if not dec.allowed:
            self.ledger.append(
                "admit_denied",
                {"packet_id": packet.packet_id, "reason": dec.reason, "forbids": list(dec.matched_forbids)},
            )
            raise PolicyDeniedError(f"ADMIT denied ({dec.reason}): {dec.matched_forbids}")

        ts_admit = time.time() if now is None else now
        if not self.replay_store.try_claim(packet.packet_id, ts_admit):
            self.ledger.append("admit_denied_replay_race", {"packet_id": packet.packet_id})
            raise PolicyDeniedError(
                f"Replay/concurrent admission detected: packet_id {packet.packet_id!r} was already claimed."
            )

        try:
            gate_att = self._sign_attestation(packet, gate_signer, StageName.ADMITTED, packet.eut_state, note="admitted", now=now)
            admitted = AntPacket[Admitted](
                packet_id=packet.packet_id,
                producer_id=packet.producer_id,
                producer_family=packet.producer_family,
                recipient_id=packet.recipient_id,
                stage=StageName.ADMITTED,
                eut_state=packet.eut_state,
                created_at=packet.created_at,
                ttl_seconds=packet.ttl_seconds,
                payload=packet.payload,
                producer_source_ids=packet.producer_source_ids,
                encrypted_payload=packet.encrypted_payload,
                attestations=packet.attestations + (gate_att,),
            )
            self.ledger.append("packet_admitted", {"packet_id": admitted.packet_id, "ctx": ctx})
            return admitted
        except Exception:
            self.replay_store.release(packet.packet_id)
            raise

    def authorize_action(
        self,
        packet: AntPacket[Admitted],
        action: str = "ACT_IRREVERSIBLE",
        now: float | None = None,
    ) -> PolicyDecision:
        """Consumer-side one-shot enforcement verifying full Ed25519 chain + policy + atomic `(packet_id, action)` claim."""
        self.verify_attestation_chain(packet, now=now)
        ctx = self.build_policy_context(packet, now=now)
        dec = self.policy.evaluate(action, ctx)
        if not dec.allowed:
            self.ledger.append(
                "action_denied",
                {"packet_id": packet.packet_id, "action": action, "reason": dec.reason, "forbids": list(dec.matched_forbids)},
            )
            raise PolicyDeniedError(f"{action} denied ({dec.reason}): {dec.matched_forbids}")
        ts_auth = time.time() if now is None else now
        if not self.replay_store.try_claim_action(packet.packet_id, action, ts_auth):
            self.ledger.append("action_denied_replay", {"packet_id": packet.packet_id, "action": action})
            raise PolicyDeniedError(
                f"Action replay detected: ({packet.packet_id!r}, {action!r}) was already authorized."
            )
        try:
            self.ledger.append("action_authorized", {"packet_id": packet.packet_id, "action": action})
            return dec
        except Exception:
            self.replay_store.release_action(packet.packet_id, action)
            raise
