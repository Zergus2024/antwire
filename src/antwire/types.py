"""Core canonical types, EUT epistemic states, EvidenceCertificate, and phantom pipeline typestate for AntWire v0.1.1."""
from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass
from enum import Enum
from typing import Any, Generic, TypeVar

PROTOCOL_VERSION = "antwire/0.1"
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class EutState(str, Enum):
    """Epistemic states grounded in Expanding Uncertainty Theory (EUT)."""

    EXPANDING = "EXPANDING"
    HOLD = "HOLD"
    FALSE_RESOLUTION = "FALSE_RESOLUTION"
    RESOLVED = "RESOLVED"


class StageName(str, Enum):
    """Monotonic pipeline stages enforced by AntWire."""

    UNTRUSTED = "UNTRUSTED"
    SANITIZED = "SANITIZED"
    ORTHOGONALLY_VERIFIED = "ORTHOGONALLY_VERIFIED"
    ADMITTED = "ADMITTED"


# Strict role authorization per stage transition (enforced by AntBus).
REQUIRED_ROLE_FOR_STAGE: dict[StageName, str] = {
    StageName.UNTRUSTED: "PRODUCER",
    StageName.SANITIZED: "SANITIZER",
    StageName.ORTHOGONALLY_VERIFIED: "VERIFIER",
    StageName.ADMITTED: "GATE",
}


class Untrusted:
    """Phantom stage marker for newly produced, unverified packets."""


class Sanitized:
    """Phantom stage marker for deterministically sanitized packets."""


class OrthogonallyVerified:
    """Phantom stage marker for packets attested with a structured EvidenceCertificate."""


class Admitted:
    """Phantom stage marker for Gate-signed, policy-admitted packets."""


StageT = TypeVar("StageT")


def _validate_json_finite(obj: Any) -> None:
    if isinstance(obj, float) and not math.isfinite(obj):
        raise ValueError("Non-finite float is forbidden in canonical AntWire JSON.")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise ValueError("Canonical JSON object keys must be strings.")
            _validate_json_finite(v)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _validate_json_finite(item)


def canonical_json_bytes(obj: Any) -> bytes:
    """Deterministic UTF-8 canonical JSON serialization (sorted keys, compact separators)."""
    _validate_json_finite(obj)
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def sha256_canonical(obj: Any) -> str:
    """Computes SHA-256 hex digest over canonical JSON representation."""
    return hashlib.sha256(canonical_json_bytes(obj)).hexdigest()


@dataclass(frozen=True)
class AgentIdentity:
    """Deployment-Root-attested public cryptographic identity of an AI agent enclave."""

    agent_id: str
    role: str
    model_family: str
    model_card_sha256: str
    ed25519_pubkey_hex: str
    x25519_pubkey_hex: str
    root_issuer_id: str
    root_signature_ed25519_hex: str

    def signable_body(self) -> dict[str, str]:
        return {
            "agent_id": self.agent_id,
            "role": self.role,
            "model_family": self.model_family,
            "model_card_sha256": self.model_card_sha256,
            "ed25519_pubkey_hex": self.ed25519_pubkey_hex,
            "x25519_pubkey_hex": self.x25519_pubkey_hex,
            "root_issuer_id": self.root_issuer_id,
        }

    def to_dict(self) -> dict[str, str]:
        return {**self.signable_body(), "root_signature_ed25519_hex": self.root_signature_ed25519_hex}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "AgentIdentity":
        return cls(
            agent_id=str(d["agent_id"]),
            role=str(d["role"]),
            model_family=str(d["model_family"]),
            model_card_sha256=str(d["model_card_sha256"]),
            ed25519_pubkey_hex=str(d["ed25519_pubkey_hex"]),
            x25519_pubkey_hex=str(d["x25519_pubkey_hex"]),
            root_issuer_id=str(d["root_issuer_id"]),
            root_signature_ed25519_hex=str(d["root_signature_ed25519_hex"]),
        )

    def to_json(self) -> str:
        return canonical_json_bytes(self.to_dict()).decode("utf-8")

    @classmethod
    def from_json(cls, raw: str) -> "AgentIdentity":
        return cls.from_dict(json.loads(raw))


@dataclass(frozen=True)
class EvidenceCertificate:
    """Structured proof metadata required for any VERIFIER attestation (no bare RESOLVED claims)."""

    method: str
    oracle_version: str
    evidence_digest_sha256: str
    source_ids: tuple[str, ...]
    limitations: str = ""

    def __post_init__(self) -> None:
        if not self.method.strip():
            raise ValueError("EvidenceCertificate.method must be non-empty.")
        if not self.oracle_version.strip():
            raise ValueError("EvidenceCertificate.oracle_version must be non-empty.")
        if not _SHA256_HEX_RE.match(self.evidence_digest_sha256):
            raise ValueError(
                "EvidenceCertificate.evidence_digest_sha256 must be a valid 64-character hex SHA-256 digest."
            )
        if not self.source_ids or any(not str(s).strip() for s in self.source_ids):
            raise ValueError("EvidenceCertificate.source_ids must contain at least one non-empty source identifier.")

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "oracle_version": self.oracle_version,
            "evidence_digest_sha256": self.evidence_digest_sha256,
            "source_ids": list(self.source_ids),
            "limitations": self.limitations,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "EvidenceCertificate":
        return cls(
            method=str(d["method"]),
            oracle_version=str(d["oracle_version"]),
            evidence_digest_sha256=str(d["evidence_digest_sha256"]),
            source_ids=tuple(str(x) for x in d["source_ids"]),
            limitations=str(d.get("limitations", "")),
        )


@dataclass(frozen=True)
class EncryptedBlob:
    """X25519 (ephemeral-static) + HKDF-SHA256 + AES-256-GCM authenticated ciphertext envelope."""

    scheme: str
    ephemeral_x25519_pubkey_hex: str
    salt_hex: str
    nonce_hex: str
    ciphertext_hex: str
    ciphertext_sha256: str

    def to_dict(self) -> dict[str, str]:
        return {
            "scheme": self.scheme,
            "ephemeral_x25519_pubkey_hex": self.ephemeral_x25519_pubkey_hex,
            "salt_hex": self.salt_hex,
            "nonce_hex": self.nonce_hex,
            "ciphertext_hex": self.ciphertext_hex,
            "ciphertext_sha256": self.ciphertext_sha256,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "EncryptedBlob":
        return cls(
            scheme=str(d["scheme"]),
            ephemeral_x25519_pubkey_hex=str(d["ephemeral_x25519_pubkey_hex"]),
            salt_hex=str(d["salt_hex"]),
            nonce_hex=str(d["nonce_hex"]),
            ciphertext_hex=str(d["ciphertext_hex"]),
            ciphertext_sha256=str(d["ciphertext_sha256"]),
        )


@dataclass(frozen=True)
class Attestation:
    """Ed25519-signed transition record appended at each pipeline stage."""

    signer_id: str
    signer_role: str
    signer_family: str
    stage: StageName
    eut_state: EutState
    timestamp: float
    core_digest_sha256: str
    prev_attestation_sha256: str
    note: str
    signature_ed25519_hex: str
    evidence: EvidenceCertificate | None = None

    def signable_body(self) -> dict[str, Any]:
        return {
            "signer_id": self.signer_id,
            "signer_role": self.signer_role,
            "signer_family": self.signer_family,
            "stage": self.stage.value,
            "eut_state": self.eut_state.value,
            "timestamp": round(self.timestamp, 6),
            "core_digest_sha256": self.core_digest_sha256,
            "prev_attestation_sha256": self.prev_attestation_sha256,
            "note": self.note,
            "evidence": self.evidence.to_dict() if self.evidence is not None else None,
        }

    def digest_sha256(self) -> str:
        return sha256_canonical(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {**self.signable_body(), "signature_ed25519_hex": self.signature_ed25519_hex}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Attestation":
        ev_raw = d.get("evidence")
        return cls(
            signer_id=str(d["signer_id"]),
            signer_role=str(d["signer_role"]),
            signer_family=str(d["signer_family"]),
            stage=StageName(d["stage"]),
            eut_state=EutState(d["eut_state"]),
            timestamp=float(d["timestamp"]),
            core_digest_sha256=str(d["core_digest_sha256"]),
            prev_attestation_sha256=str(d["prev_attestation_sha256"]),
            note=str(d.get("note", "")),
            signature_ed25519_hex=str(d["signature_ed25519_hex"]),
            evidence=EvidenceCertificate.from_dict(ev_raw) if ev_raw is not None else None,
        )


@dataclass(frozen=True)
class AntPacket(Generic[StageT]):
    """Immutable, canonically hashable inter-model wire envelope."""

    packet_id: str
    producer_id: str
    producer_family: str
    recipient_id: str
    stage: StageName
    eut_state: EutState
    created_at: float
    ttl_seconds: float
    payload: dict[str, Any]
    producer_source_ids: tuple[str, ...] = ()
    encrypted_payload: EncryptedBlob | None = None
    attestations: tuple[Attestation, ...] = ()
    protocol_version: str = PROTOCOL_VERSION

    def core_body(self) -> dict[str, Any]:
        """Immutable content core bound into every Ed25519 attestation."""
        return {
            "protocol_version": self.protocol_version,
            "packet_id": self.packet_id,
            "producer_id": self.producer_id,
            "producer_family": self.producer_family,
            "recipient_id": self.recipient_id,
            "created_at": round(self.created_at, 6),
            "ttl_seconds": round(self.ttl_seconds, 6),
            "payload": self.payload,
            "producer_source_ids": list(self.producer_source_ids),
            "encrypted_payload": self.encrypted_payload.to_dict() if self.encrypted_payload else None,
        }

    def core_digest_sha256(self) -> str:
        return sha256_canonical(self.core_body())

    def aad_bytes(self) -> bytes:
        """Standard Associated Authenticated Data (AAD) binding ciphertext to packet routing."""
        return f"{self.protocol_version}|{self.packet_id}|{self.producer_id}|{self.recipient_id}".encode("utf-8")

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.core_body(),
            "stage": self.stage.value,
            "eut_state": self.eut_state.value,
            "attestations": [a.to_dict() for a in self.attestations],
        }

    def to_json(self) -> str:
        """Serializes the full signed packet (including attestations & E2E blob) to canonical JSON for wire/IPC transfer."""
        return canonical_json_bytes(self.to_dict()).decode("utf-8")

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "AntPacket[Any]":
        enc_raw = d.get("encrypted_payload")
        return cls(
            packet_id=str(d["packet_id"]),
            producer_id=str(d["producer_id"]),
            producer_family=str(d["producer_family"]),
            recipient_id=str(d["recipient_id"]),
            stage=StageName(d["stage"]),
            eut_state=EutState(d["eut_state"]),
            created_at=float(d["created_at"]),
            ttl_seconds=float(d["ttl_seconds"]),
            payload=dict(d["payload"]),
            producer_source_ids=tuple(str(x) for x in d.get("producer_source_ids", ())),
            encrypted_payload=EncryptedBlob.from_dict(enc_raw) if enc_raw is not None else None,
            attestations=tuple(Attestation.from_dict(a) for a in d.get("attestations", ())),
            protocol_version=str(d.get("protocol_version", PROTOCOL_VERSION)),
        )

    @classmethod
    def from_json(cls, raw: str | bytes) -> "AntPacket[Any]":
        """Deserializes an AntPacket received over HTTP, IPC, queues, or files."""
        text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw
        return cls.from_dict(json.loads(text))
