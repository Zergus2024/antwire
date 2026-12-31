"""Core canonical types, EUT epistemic states, and phantom pipeline typestate for AntLang v0.1."""
from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from enum import Enum
from typing import Any, Generic, TypeVar

PROTOCOL_VERSION = "antlang/0.1"


class EutState(str, Enum):
    """Epistemic states inspired by Expanding Uncertainty Theory (EUT)."""

    EXPANDING = "EXPANDING"
    HOLD = "HOLD"
    FALSE_RESOLUTION = "FALSE_RESOLUTION"
    RESOLVED = "RESOLVED"


class StageName(str, Enum):
    """Monotonic pipeline stages enforced by AntLang."""

    UNTRUSTED = "UNTRUSTED"
    SANITIZED = "SANITIZED"
    ORTHOGONALLY_VERIFIED = "ORTHOGONALLY_VERIFIED"
    ADMITTED = "ADMITTED"


# Phantom stage marker classes for static typing (`AntPacket[Untrusted] -> AntPacket[Admitted]`).
class Untrusted:
    """Marker for newly produced, unverified packets."""


class Sanitized:
    """Marker for deterministically sanitized packets."""


class OrthogonallyVerified:
    """Marker for packets attested by an orthogonal verifier enclave."""


class Admitted:
    """Marker for policy-admitted packets ready for gated downstream actions."""


StageT = TypeVar("StageT")


def _validate_json_finite(obj: Any) -> None:
    if isinstance(obj, float) and not math.isfinite(obj):
        raise ValueError("Non-finite float is forbidden in canonical AntLang JSON.")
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
    """Public cryptographic identity of an AI agent enclave."""

    agent_id: str
    role: str
    model_family: str
    ed25519_pubkey_hex: str
    x25519_pubkey_hex: str

    def to_dict(self) -> dict[str, str]:
        return {
            "agent_id": self.agent_id,
            "role": self.role,
            "model_family": self.model_family,
            "ed25519_pubkey_hex": self.ed25519_pubkey_hex,
            "x25519_pubkey_hex": self.x25519_pubkey_hex,
        }


@dataclass(frozen=True)
class EncryptedBlob:
    """X25519 + HKDF-SHA256 + AES-256-GCM authenticated ciphertext envelope."""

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
        }

    def digest_sha256(self) -> str:
        return sha256_canonical(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        d = self.signable_body()
        d["signature_ed25519_hex"] = self.signature_ed25519_hex
        return d


@dataclass(frozen=True)
class AntPacket(Generic[StageT]):
    """Immutable, canonically hashable inter-model communication envelope."""

    packet_id: str
    producer_id: str
    producer_family: str
    recipient_id: str
    stage: StageName
    eut_state: EutState
    created_at: float
    ttl_seconds: float
    payload: dict[str, Any]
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
