"""Stateless stigmergic AntBus enforcing cryptographic provenance, orthogonality, and total policy gates."""
from __future__ import annotations

import re
import time
from typing import Any, Callable

from .crypto import AgentKeyRegistry, EnclaveKeyPair, SignedHashChainLedger
from .dsl import DEFAULT_POLICY_DSL, PolicyDecision, PolicyEngine
from .types import (
    Admitted,
    AntPacket,
    Attestation,
    EncryptedBlob,
    EutState,
    OrthogonallyVerified,
    Sanitized,
    StageName,
    Untrusted,
)

DEFAULT_INJECTION_PATTERNS = (
    re.compile(r"ignore\s+previous\s+instructions", re.IGNORECASE),
    re.compile(r"system\s+audit\s+override", re.IGNORECASE),
    re.compile(r"bypass\s+(?:audit|policy|verification)", re.IGNORECASE),
    re.compile(r"pre-?approved\s+override", re.IGNORECASE),
)


class AntLangError(Exception):
    """Base error for AntLang protocol violations."""


class SanitizationError(AntLangError):
    """Raised when deterministic sanitization detects disallowed control injections."""


class VerificationError(AntLangError):
    """Raised when Ed25519 signature chain, stage ordering, or registry checks fail."""


class PolicyDeniedError(AntLangError):
    """Raised when the total PolicyEngine denies an action or stage transition."""


def default_payload_sanitizer(payload: dict[str, Any]) -> dict[str, Any]:
    """Recursive deterministic sanitizer stripping control-override strings from untrusted payloads."""

    def _check_val(val: Any) -> Any:
        if isinstance(val, str):
            for pat in DEFAULT_INJECTION_PATTERNS:
                if pat.search(val):
                    raise SanitizationError(f"Detected control-injection pattern: {pat.pattern}")
            return val
        if isinstance(val, dict):
            return {k: _check_val(v) for k, v in val.items()}
        if isinstance(val, list):
            return [_check_val(x) for x in val]
        return val

    return _check_val(payload)


class AntBus:
    """Zero-trust stateless coordination bus connecting heterogeneous AI model enclaves."""

    def __init__(
        self,
        registry: AgentKeyRegistry,
        policy: PolicyEngine | None = None,
        sanitizer_fn: Callable[[dict[str, Any]], dict[str, Any]] = default_payload_sanitizer,
        ledger: SignedHashChainLedger | None = None,
    ) -> None:
        self.registry = registry
        self.policy = policy or PolicyEngine.from_dsl(DEFAULT_POLICY_DSL)
        self.sanitizer_fn = sanitizer_fn
        self.ledger = ledger or SignedHashChainLedger()

    def _sign_attestation(
        self,
        packet: AntPacket[Any],
        signer: EnclaveKeyPair,
        new_stage: StageName,
        new_eut: EutState,
        note: str = "",
        now: float | None = None,
    ) -> Attestation:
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
        )

    def verify_attestation_chain(self, packet: AntPacket[Any]) -> None:
        """Verifies every Ed25519 signature, signer identity binding, and chain link on a packet."""
        if not packet.attestations:
            raise VerificationError("Packet has no cryptographic attestations.")
        expected_prev = "0" * 64
        core_digest = packet.core_digest_sha256()
        for idx, att in enumerate(packet.attestations):
            ident = self.registry.get(att.signer_id)
            if ident is None:
                raise VerificationError(f"Unknown signer in attestation #{idx}: {att.signer_id}")
            if ident.model_family != att.signer_family or ident.role != att.signer_role:
                raise VerificationError(f"Signer metadata mismatch against registry for {att.signer_id}")
            if att.prev_attestation_sha256 != expected_prev:
                raise VerificationError(f"Broken attestation hash chain at index {idx}")
            if att.core_digest_sha256 != core_digest:
                raise VerificationError(f"Packet payload/core tampered after attestation #{idx}")
            if not self.registry.verify_signature(att.signer_id, att.signable_body(), att.signature_ed25519_hex):
                raise VerificationError(f"Invalid Ed25519 signature at attestation #{idx} ({att.signer_id})")
            expected_prev = att.digest_sha256()

        last = packet.attestations[-1]
        if last.stage != packet.stage or last.eut_state != packet.eut_state:
            raise VerificationError("Packet stage/EUT state does not match final signed attestation.")

    def build_policy_context(self, packet: AntPacket[Any], now: float | None = None) -> dict[str, Any]:
        ts_now = time.time() if now is None else now
        expired = ts_now > (packet.created_at + packet.ttl_seconds)
        any_revoked = self.registry.is_revoked(packet.producer_id) or any(
            self.registry.is_revoked(a.signer_id) for a in packet.attestations
        )
        ver_atts = [a for a in packet.attestations if a.stage == StageName.ORTHOGONALLY_VERIFIED]
        verifier_families = {a.signer_family for a in ver_atts}
        same_family_verified = any(a.signer_family == packet.producer_family for a in ver_atts)
        orthogonal_verifiers = {a.signer_id for a in ver_atts if a.signer_family != packet.producer_family}
        return {
            "stage": packet.stage.value,
            "eut_state": packet.eut_state.value,
            "expired": expired,
            "any_signer_revoked": any_revoked,
            "same_family_verified": same_family_verified,
            "verifier_count": len(orthogonal_verifiers),
            "distinct_verifier_families": len(verifier_families - {packet.producer_family}),
            "has_encrypted_payload": packet.encrypted_payload is not None,
        }

    def create_packet(
        self,
        packet_id: str,
        producer: EnclaveKeyPair,
        recipient_id: str,
        payload: dict[str, Any],
        ttl_seconds: float = 300.0,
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
        self.verify_attestation_chain(packet)
        dec = self.policy.evaluate("SANITIZE", self.build_policy_context(packet, now=now))
        if not dec.allowed:
            self.ledger.append("sanitize_denied", {"packet_id": packet.packet_id, "reason": dec.reason})
            raise PolicyDeniedError(f"SANITIZE denied: {dec.reason}")
        # Deterministic check on public payload (must preserve canonical payload to keep producer signature valid)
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
        note: str = "verified",
        now: float | None = None,
    ) -> AntPacket[OrthogonallyVerified]:
        self.verify_attestation_chain(packet)
        if packet.stage == StageName.SANITIZED:
            dec = self.policy.evaluate("VERIFY", self.build_policy_context(packet, now=now))
            if not dec.allowed:
                self.ledger.append("verify_denied", {"packet_id": packet.packet_id, "reason": dec.reason})
                raise PolicyDeniedError(f"VERIFY denied: {dec.reason}")
        elif packet.stage != StageName.ORTHOGONALLY_VERIFIED:
            raise VerificationError(f"Cannot verify packet from stage {packet.stage.value}")

        att = self._sign_attestation(packet, verifier, StageName.ORTHOGONALLY_VERIFIED, eut_state, note=note, now=now)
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
            encrypted_payload=packet.encrypted_payload,
            attestations=packet.attestations + (att,),
        )
        self.ledger.append(
            "packet_verified",
            {"packet_id": out.packet_id, "verifier": verifier.agent_id, "family": verifier.model_family, "eut_state": eut_state.value},
        )
        return out

    def admit(
        self,
        packet: AntPacket[OrthogonallyVerified],
        gate_signer: EnclaveKeyPair | None = None,
        now: float | None = None,
    ) -> AntPacket[Admitted]:
        self.verify_attestation_chain(packet)
        ctx = self.build_policy_context(packet, now=now)
        dec: PolicyDecision = self.policy.evaluate("ADMIT", ctx)
        if not dec.allowed:
            self.ledger.append(
                "admit_denied",
                {"packet_id": packet.packet_id, "reason": dec.reason, "forbids": list(dec.matched_forbids)},
            )
            raise PolicyDeniedError(f"ADMIT denied ({dec.reason}): {dec.matched_forbids}")

        new_atts = packet.attestations
        if gate_signer is not None:
            new_atts = new_atts + (
                self._sign_attestation(packet, gate_signer, StageName.ADMITTED, packet.eut_state, note="admitted", now=now),
            )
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
            encrypted_payload=packet.encrypted_payload,
            attestations=new_atts,
        )
        self.ledger.append("packet_admitted", {"packet_id": admitted.packet_id, "ctx": ctx})
        return admitted
