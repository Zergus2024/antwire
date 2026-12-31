"""AntWire v0.1.1 — Epistemic Wire Protocol & Total Policy DSL for Multi-Model AI."""
__version__ = "0.1.1"

from .bus import AntBus, AntWireError, PolicyDeniedError, SanitizationError, VerificationError
from .crypto import (
    AgentKeyRegistry,
    EnclaveKeyPair,
    RootAuthority,
    SignedHashChainLedger,
    decrypt_payload,
    encrypt_payload,
)
from .dsl import DEFAULT_POLICY_DSL, PolicyDecision, PolicyEngine, PolicyRule
from .feedback_catch import (
    FeedbackCatchGuard,
    FeedbackDecision,
    normalize_proposal_for_hash,
)
from .toon_adapter import (
    ToonFormatError,
    ToonOmissionError,
    parse_toon_table_strict,
    render_toon_table,
)
from .trace import InterModelTracer, TraceSpan
from .types import (
    PROTOCOL_VERSION,
    Admitted,
    AgentIdentity,
    AntPacket,
    Attestation,
    EncryptedBlob,
    EutState,
    EvidenceCertificate,
    OrthogonallyVerified,
    Sanitized,
    StageName,
    Untrusted,
    canonical_json_bytes,
    sha256_canonical,
)

__all__ = [
    "__version__",
    "PROTOCOL_VERSION",
    "EutState",
    "StageName",
    "Untrusted",
    "Sanitized",
    "OrthogonallyVerified",
    "Admitted",
    "AgentIdentity",
    "EvidenceCertificate",
    "Attestation",
    "EncryptedBlob",
    "AntPacket",
    "canonical_json_bytes",
    "sha256_canonical",
    "RootAuthority",
    "EnclaveKeyPair",
    "AgentKeyRegistry",
    "encrypt_payload",
    "decrypt_payload",
    "SignedHashChainLedger",
    "DEFAULT_POLICY_DSL",
    "PolicyRule",
    "PolicyDecision",
    "PolicyEngine",
    "FeedbackCatchGuard",
    "FeedbackDecision",
    "normalize_proposal_for_hash",
    "ToonFormatError",
    "ToonOmissionError",
    "render_toon_table",
    "parse_toon_table_strict",
    "TraceSpan",
    "InterModelTracer",
    "AntBus",
    "AntWireError",
    "SanitizationError",
    "VerificationError",
    "PolicyDeniedError",
]
