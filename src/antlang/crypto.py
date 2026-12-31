"""Cryptographic primitives for AntLang v0.1: Ed25519 attestations, X25519+AES-256-GCM E2E encryption, and signed hash-chain ledger."""
from __future__ import annotations

import hashlib
import os
import time
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .types import AgentIdentity, EncryptedBlob, canonical_json_bytes, sha256_canonical

E2E_SCHEME = "X25519-HKDF-SHA256-AES256GCM"
E2E_HKDF_INFO = b"antlang-v0.1-e2e-aes256gcm"


@dataclass
class EnclaveKeyPair:
    """Private cryptographic enclave keys kept inside a single agent process."""

    agent_id: str
    role: str
    model_family: str
    ed25519_private_key: Ed25519PrivateKey
    x25519_private_key: X25519PrivateKey

    @classmethod
    def generate(cls, agent_id: str, role: str, model_family: str) -> "EnclaveKeyPair":
        return cls(
            agent_id=agent_id,
            role=role,
            model_family=model_family,
            ed25519_private_key=Ed25519PrivateKey.generate(),
            x25519_private_key=X25519PrivateKey.generate(),
        )

    def ed25519_public_bytes(self) -> bytes:
        return self.ed25519_private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def x25519_public_bytes(self) -> bytes:
        return self.x25519_private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def public_identity(self) -> AgentIdentity:
        return AgentIdentity(
            agent_id=self.agent_id,
            role=self.role,
            model_family=self.model_family,
            ed25519_pubkey_hex=self.ed25519_public_bytes().hex(),
            x25519_pubkey_hex=self.x25519_public_bytes().hex(),
        )

    def sign_canonical(self, obj: Any) -> str:
        return self.ed25519_private_key.sign(canonical_json_bytes(obj)).hex()


class AgentKeyRegistry:
    """Public-key trust store with revocation support (never holds private keys)."""

    def __init__(self) -> None:
        self._identities: dict[str, AgentIdentity] = {}
        self._revoked: set[str] = set()

    def register(self, identity: AgentIdentity) -> None:
        if identity.agent_id in self._identities:
            raise ValueError(f"Agent identity already registered: {identity.agent_id}")
        self._identities[identity.agent_id] = identity

    def get(self, agent_id: str) -> AgentIdentity | None:
        return self._identities.get(agent_id)

    def revoke(self, agent_id: str) -> None:
        self._revoked.add(agent_id)

    def is_revoked(self, agent_id: str) -> bool:
        return agent_id in self._revoked

    def verify_signature(self, agent_id: str, obj: Any, signature_hex: str) -> bool:
        ident = self._identities.get(agent_id)
        if ident is None:
            return False
        try:
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(ident.ed25519_pubkey_hex))
            pub.verify(bytes.fromhex(signature_hex), canonical_json_bytes(obj))
            return True
        except (ValueError, InvalidSignature):
            return False


def encrypt_payload(plaintext: bytes, recipient_x25519_pub: bytes, aad: bytes) -> EncryptedBlob:
    """Encrypts confidential inter-model bytes using ephemeral X25519 ECDH + HKDF-SHA256 + AES-256-GCM."""
    eph_priv = X25519PrivateKey.generate()
    eph_pub_bytes = eph_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    recip_pub = X25519PublicKey.from_public_bytes(recipient_x25519_pub)
    shared_secret = eph_priv.exchange(recip_pub)

    salt = os.urandom(16)
    aes_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=E2E_HKDF_INFO,
    ).derive(shared_secret)

    nonce = os.urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext, aad)
    return EncryptedBlob(
        scheme=E2E_SCHEME,
        ephemeral_x25519_pubkey_hex=eph_pub_bytes.hex(),
        salt_hex=salt.hex(),
        nonce_hex=nonce.hex(),
        ciphertext_hex=ciphertext.hex(),
        ciphertext_sha256=hashlib.sha256(ciphertext).hexdigest(),
    )


def decrypt_payload(blob: EncryptedBlob, recipient_x25519_priv: X25519PrivateKey, aad: bytes) -> bytes:
    """Decrypts and authenticates an AntLang E2E encrypted blob; raises ValueError on tamper/wrong key/AAD mismatch."""
    if blob.scheme != E2E_SCHEME:
        raise ValueError(f"Unsupported encryption scheme: {blob.scheme}")
    ciphertext = bytes.fromhex(blob.ciphertext_hex)
    if hashlib.sha256(ciphertext).hexdigest() != blob.ciphertext_sha256:
        raise ValueError("Ciphertext digest mismatch (tampered encrypted blob).")
    eph_pub = X25519PublicKey.from_public_bytes(bytes.fromhex(blob.ephemeral_x25519_pubkey_hex))
    shared_secret = recipient_x25519_priv.exchange(eph_pub)
    aes_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=bytes.fromhex(blob.salt_hex),
        info=E2E_HKDF_INFO,
    ).derive(shared_secret)
    try:
        return AESGCM(aes_key).decrypt(bytes.fromhex(blob.nonce_hex), ciphertext, aad)
    except InvalidTag as exc:
        raise ValueError("AES-256-GCM authentication failed (wrong recipient key, tampered ciphertext, or AAD mismatch).") from exc


class SignedHashChainLedger:
    """Append-only SHA-256 hash-chained audit ledger with optional Ed25519 entry signing."""

    def __init__(self, signer: EnclaveKeyPair | None = None) -> None:
        self._signer = signer
        self.prev_hash = "0" * 64
        self.entries: list[dict[str, Any]] = []

    def append(self, event: str, payload: dict[str, Any]) -> dict[str, Any]:
        body = {
            "seq": len(self.entries),
            "ts": round(time.time(), 6),
            "event": event,
            "prev_hash": self.prev_hash,
            "payload": payload,
        }
        entry_hash = sha256_canonical(body)
        record = {**body, "entry_hash": entry_hash}
        if self._signer is not None:
            record["signer_id"] = self._signer.agent_id
            record["signature_ed25519_hex"] = self._signer.sign_canonical({**body, "entry_hash": entry_hash})
        self.prev_hash = entry_hash
        self.entries.append(record)
        return record

    def verify_chain(self, registry: AgentKeyRegistry | None = None) -> bool:
        expected_prev = "0" * 64
        for idx, rec in enumerate(self.entries):
            if rec.get("seq") != idx or rec.get("prev_hash") != expected_prev:
                return False
            body = {k: rec[k] for k in ("seq", "ts", "event", "prev_hash", "payload")}
            calc_hash = sha256_canonical(body)
            if calc_hash != rec.get("entry_hash"):
                return False
            if "signature_ed25519_hex" in rec and registry is not None:
                if not registry.verify_signature(
                    rec["signer_id"],
                    {**body, "entry_hash": calc_hash},
                    rec["signature_ed25519_hex"],
                ):
                    return False
            expected_prev = calc_hash
        return expected_prev == self.prev_hash
