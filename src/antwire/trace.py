"""Cryptographically verifiable inter-model trace export aligned with EU AI Act Art. 12 & W3C Trace Context concepts."""
from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .crypto import ALLOWED_AUDIT_ROLES, AgentKeyRegistry, EnclaveKeyPair
from .types import AntPacket, canonical_json_bytes, sha256_canonical


@dataclass(frozen=True)
class TraceSpan:
    """Tamper-evident inter-model audit span suitable for structured compliance export (JSONL)."""

    trace_id: str
    span_id: str
    parent_span_id: str | None
    timestamp_utc: float
    event_type: str
    packet_id: str
    producer_id: str
    producer_family: str
    recipient_id: str
    stage: str
    eut_state: str
    decision: str
    policy_reason: str
    core_digest_sha256: str
    encrypted_confidential_payload: bool
    attestation_signers: tuple[str, ...]
    prev_span_sha256: str
    span_sha256: str
    auditor_id: str | None = None
    signature_ed25519_hex: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "parent_span_id": self.parent_span_id,
            "timestamp_utc": round(self.timestamp_utc, 6),
            "event_type": self.event_type,
            "packet_id": self.packet_id,
            "producer_id": self.producer_id,
            "producer_family": self.producer_family,
            "recipient_id": self.recipient_id,
            "stage": self.stage,
            "eut_state": self.eut_state,
            "decision": self.decision,
            "policy_reason": self.policy_reason,
            "core_digest_sha256": self.core_digest_sha256,
            "encrypted_confidential_payload": self.encrypted_confidential_payload,
            "attestation_signers": list(self.attestation_signers),
            "prev_span_sha256": self.prev_span_sha256,
            "span_sha256": self.span_sha256,
            "auditor_id": self.auditor_id,
            "signature_ed25519_hex": self.signature_ed25519_hex,
        }


class InterModelTracer:
    """Builds hash-chained, Ed25519-signed inter-model trace logs without exposing E2E-encrypted plaintext."""

    def __init__(self, trace_id: str, auditor: EnclaveKeyPair | None = None) -> None:
        self.trace_id = trace_id
        self._auditor = auditor
        self._prev_hash = "0" * 64
        self.spans: list[TraceSpan] = []

    def record(
        self,
        packet: AntPacket[Any],
        event_type: str,
        decision: str,
        policy_reason: str = "",
        parent_span_id: str | None = None,
        now: float | None = None,
    ) -> TraceSpan:
        ts = time.time() if now is None else now
        span_id = f"{self.trace_id}-sp-{len(self.spans):04d}"
        signers = tuple(a.signer_id for a in packet.attestations)
        body = {
            "trace_id": self.trace_id,
            "span_id": span_id,
            "parent_span_id": parent_span_id,
            "timestamp_utc": round(ts, 6),
            "event_type": event_type,
            "packet_id": packet.packet_id,
            "producer_id": packet.producer_id,
            "producer_family": packet.producer_family,
            "recipient_id": packet.recipient_id,
            "stage": packet.stage.value,
            "eut_state": packet.eut_state.value,
            "decision": decision,
            "policy_reason": policy_reason,
            "core_digest_sha256": packet.core_digest_sha256(),
            "encrypted_confidential_payload": packet.encrypted_payload is not None,
            "attestation_signers": list(signers),
            "prev_span_sha256": self._prev_hash,
        }
        span_hash = sha256_canonical(body)
        auditor_id = None
        sig_hex = None
        if self._auditor is not None:
            auditor_id = self._auditor.agent_id
            sig_hex = self._auditor.sign_canonical({**body, "span_sha256": span_hash})

        span = TraceSpan(
            trace_id=self.trace_id,
            span_id=span_id,
            parent_span_id=parent_span_id,
            timestamp_utc=ts,
            event_type=event_type,
            packet_id=packet.packet_id,
            producer_id=packet.producer_id,
            producer_family=packet.producer_family,
            recipient_id=packet.recipient_id,
            stage=packet.stage.value,
            eut_state=packet.eut_state.value,
            decision=decision,
            policy_reason=policy_reason,
            core_digest_sha256=packet.core_digest_sha256(),
            encrypted_confidential_payload=packet.encrypted_payload is not None,
            attestation_signers=signers,
            prev_span_sha256=self._prev_hash,
            span_sha256=span_hash,
            auditor_id=auditor_id,
            signature_ed25519_hex=sig_hex,
        )
        self._prev_hash = span_hash
        self.spans.append(span)
        return span

    def export_jsonl(self) -> str:
        """Exports the complete trace in deterministic JSONL format for external auditors/SIEM."""
        return "\n".join(json.dumps(s.to_dict(), sort_keys=True, ensure_ascii=False) for s in self.spans)

    def verify_trace(self, registry: AgentKeyRegistry | None = None, require_signatures: bool | None = None) -> bool:
        """Verifies hash-chain continuity and mandatory Ed25519 auditor signatures & roles across all spans."""
        enforce_sig = (registry is not None) if require_signatures is None else require_signatures
        expected_prev = "0" * 64
        for s in self.spans:
            if s.prev_span_sha256 != expected_prev:
                return False
            d = s.to_dict()
            body = {k: d[k] for k in d if k not in ("span_sha256", "auditor_id", "signature_ed25519_hex")}
            calc = sha256_canonical(body)
            if calc != s.span_sha256:
                return False
            if enforce_sig:
                if not s.auditor_id or not s.signature_ed25519_hex or registry is None:
                    return False
                ident = registry.get(s.auditor_id)
                if ident is None or ident.role not in ALLOWED_AUDIT_ROLES or registry.is_revoked(s.auditor_id):
                    return False
                if not registry.verify_signature(
                    s.auditor_id,
                    {**body, "span_sha256": calc},
                    s.signature_ed25519_hex,
                ):
                    return False
            expected_prev = calc
        return expected_prev == self._prev_hash


def verify_jsonl_trace(
    jsonl_text: str,
    *,
    pubkey_hex: str | None = None,
    registry: AgentKeyRegistry | None = None,
    require_signatures: bool = True,
    expected_head_sha256: str | None = None,
) -> tuple[bool, str, int]:
    """Standalone offline verifier for exported AntWire JSONL traces (`antwire verify trace.jsonl`).

    Verifies:
      1. Valid JSONL structure and non-empty trace;
      2. Exact SHA-256 hash-chain continuity (`prev_span_sha256` -> `span_sha256`) on every span;
      3. Mandatory Ed25519 auditor signatures against either a raw `--pubkey <hex>` or a Root-CA `AgentKeyRegistry`
         (checking `role in {GATE, AUDITOR}` and non-revocation when `registry` is supplied).
    """
    raw_lines = [ln.strip() for ln in jsonl_text.splitlines() if ln.strip()]
    if not raw_lines:
        return False, "Empty JSONL trace.", 0

    raw_pub: Ed25519PublicKey | None = None
    if pubkey_hex is not None:
        try:
            raw_pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubkey_hex.strip()))
        except ValueError as exc:
            return False, f"Invalid Ed25519 public key hex: {exc}", 0

    expected_prev = "0" * 64
    for idx, line in enumerate(raw_lines):
        try:
            d = json.loads(line)
        except json.JSONDecodeError as exc:
            return False, f"Invalid JSON on line {idx + 1}: {exc}", idx
        if not isinstance(d, dict):
            return False, f"Span on line {idx + 1} is not a JSON object.", idx
        if d.get("prev_span_sha256") != expected_prev:
            return False, f"Broken prev_span_sha256 chain link at span #{idx + 1}.", idx
        body = {k: d[k] for k in d if k not in ("span_sha256", "auditor_id", "signature_ed25519_hex")}
        calc = sha256_canonical(body)
        if calc != d.get("span_sha256"):
            return False, f"Tampered span_sha256 digest at span #{idx + 1}.", idx
        if require_signatures:
            auditor_id = d.get("auditor_id")
            sig_hex = d.get("signature_ed25519_hex")
            if not auditor_id or not sig_hex:
                return False, f"Missing auditor_id or signature_ed25519_hex at span #{idx + 1}.", idx
            signed_obj = {**body, "span_sha256": calc}
            if registry is not None:
                ident = registry.get(auditor_id)
                if ident is None or ident.role not in ALLOWED_AUDIT_ROLES or registry.is_revoked(auditor_id):
                    return False, f"Unauthorized or revoked auditor {auditor_id!r} at span #{idx + 1}.", idx
                if not registry.verify_signature(auditor_id, signed_obj, sig_hex):
                    return False, f"Invalid Ed25519 signature at span #{idx + 1}.", idx
            elif raw_pub is not None:
                try:
                    raw_pub.verify(bytes.fromhex(sig_hex), canonical_json_bytes(signed_obj))
                except (ValueError, InvalidSignature):
                    return False, f"Invalid Ed25519 signature for provided pubkey at span #{idx + 1}.", idx
            else:
                return False, "Signature verification required: supply pubkey_hex or registry.", idx
        expected_prev = calc
    if expected_head_sha256 is not None and expected_prev != expected_head_sha256.strip().lower():
        return (
            False,
            f"Head hash mismatch (possible tail truncation): expected {expected_head_sha256.strip()[:16]}..., got {expected_prev[:16]}...",
            len(raw_lines),
        )
    return True, f"VERIFIED ({len(raw_lines)} spans, head={expected_prev[:16]}...)", len(raw_lines)
