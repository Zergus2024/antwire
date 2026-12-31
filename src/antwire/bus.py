"""Stateless stigmergic AntBus enforcing role-bound transitions, EvidenceCertificates, source independence, replay guard, and total policy gates."""
from __future__ import annotations

import re
import time
import unicodedata
from typing import Any, Callable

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
)

DEFAULT_INJECTION_PATTERNS = (
    re.compile(r"ignore\s+previous\s+instructions", re.IGNORECASE),
    re.compile(r"system\s+audit\s+override", re.IGNORECASE),
    re.compile(r"bypass\s+(?:audit|policy|verification)", re.IGNORECASE),
    re.compile(r"pre-?approved\s+override", re.IGNORECASE),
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
    # Detect-only skeleton: strip combining diacritics (Mn/Mc) and normalize exotic Zs spaces without mutating `val`
    nfkd_stripped = "".join(
        " " if unicodedata.category(c) == "Zs" else c
        for c in unicodedata.normalize("NFKD", val)
        if unicodedata.category(c) not in ("Mn", "Mc")
    )
    folded = unicodedata.normalize("NFKC", nfkd_stripped).translate(_CONFUSABLE_MAP)
    for pat in DEFAULT_INJECTION_PATTERNS:
        if pat.search(folded):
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
        if isinstance(val, list):
            for x in val:
                _check_val(x)
            return val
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
        self._admitted_packet_ids: set[str] = set()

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

    def verify_attestation_chain(self, packet: AntPacket[Any]) -> None:
        """Verifies every Ed25519 signature, Root-attested role & family binding, stage monotonicity, and chain link."""
        if not packet.attestations:
            raise VerificationError("Packet has no cryptographic attestations.")
        if packet.attestations[0].stage != StageName.UNTRUSTED:
            raise VerificationError(
                f"Attestation chain must start at UNTRUSTED, got {packet.attestations[0].stage.value}."
            )
        expected_prev = "0" * 64
        core_digest = packet.core_digest_sha256()
        prev_rank = -1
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
            seen_stages.add(att.stage)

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
        resolved_ver_atts = [a for a in ver_atts if a.eut_state == EutState.RESOLVED]
        any_verifier_dissent = any(a.eut_state != EutState.RESOLVED for a in ver_atts)
        verifier_families = {a.signer_family for a in resolved_ver_atts}
        same_family_verified = any(a.signer_family == packet.producer_family for a in ver_atts)
        orthogonal_verifiers = {a.signer_id for a in resolved_ver_atts if a.signer_family != packet.producer_family}
        has_evidence = bool(resolved_ver_atts) and all(a.evidence is not None for a in resolved_ver_atts)

        # Source independence check: detect shared source_ids between producer and any verifier, or between verifiers
        seen_sources: set[str] = set(packet.producer_source_ids)
        shared_source_overlap = False
        for a in ver_atts:
            if a.evidence is None:
                continue
            v_sources = set(a.evidence.source_ids)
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
            "same_family_verified": same_family_verified,
            "shared_source_overlap": shared_source_overlap,
            "has_evidence_certificate": has_evidence,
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
        self.verify_attestation_chain(packet)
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
        self.verify_attestation_chain(packet)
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

    def admit(
        self,
        packet: AntPacket[OrthogonallyVerified],
        gate_signer: EnclaveKeyPair,
        now: float | None = None,
    ) -> AntPacket[Admitted]:
        if gate_signer is None:
            raise VerificationError("A registered GATE enclave signer is mandatory for admit().")
        if packet.packet_id in self._admitted_packet_ids:
            self.ledger.append("admit_denied_replay", {"packet_id": packet.packet_id})
            raise PolicyDeniedError(f"Replay detected: packet_id {packet.packet_id!r} was already admitted.")

        self.verify_attestation_chain(packet)
        self._require_registered_role(gate_signer, StageName.ADMITTED)
        ctx = self.build_policy_context(packet, now=now)
        dec: PolicyDecision = self.policy.evaluate("ADMIT", ctx)
        if not dec.allowed:
            self.ledger.append(
                "admit_denied",
                {"packet_id": packet.packet_id, "reason": dec.reason, "forbids": list(dec.matched_forbids)},
            )
            raise PolicyDeniedError(f"ADMIT denied ({dec.reason}): {dec.matched_forbids}")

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
        self._admitted_packet_ids.add(packet.packet_id)
        self.ledger.append("packet_admitted", {"packet_id": admitted.packet_id, "ctx": ctx})
        return admitted
