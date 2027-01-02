"""Cryptographic primitives for AntWire v0.1.1: Root-CA attested identities, Ed25519, X25519+AES-256-GCM, and signed hash-chain ledger."""
from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .types import AgentIdentity, EncryptedBlob, canonical_json_bytes, sha256_canonical

E2E_SCHEME = "X25519-EPHEMERAL-STATIC-HKDF-SHA256-AES256GCM"
E2E_HKDF_INFO = b"antwire-v0.1-e2e-aes256gcm"


def _write_secret_file(path: str | Path, content: str) -> None:
    """Writes secret key material with restrictive 0o600 creation mode on POSIX (no post-write chmod TOCTOU).

    For production deployments, prefer KMS/HSM or OS secret stores over local plaintext JSON keyfiles.
    """
    p = Path(path)
    if os.name == "posix":
        fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
        except Exception:
            raise
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass
    else:
        p.write_text(content, encoding="utf-8")


@dataclass
class RootAuthority:
    """Deployment Trust Root signing AgentIdentity bindings (pubkey -> role + model_family + model_card)."""

    issuer_id: str
    ed25519_private_key: Ed25519PrivateKey

    @classmethod
    def generate(cls, issuer_id: str = "antwire_deployment_root_ca") -> "RootAuthority":
        return cls(issuer_id=issuer_id, ed25519_private_key=Ed25519PrivateKey.generate())

    def public_bytes(self) -> bytes:
        return self.ed25519_private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def public_hex(self) -> str:
        return self.public_bytes().hex()

    def save_key(self, path: str | Path) -> None:
        """Saves RootAuthority private key material to a local JSON keyfile (0o600 at creation on POSIX; use KMS/HSM in prod)."""
        raw = self.ed25519_private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        ).hex()
        _write_secret_file(path, json.dumps({"issuer_id": self.issuer_id, "ed25519_priv_hex": raw}, indent=2))

    @classmethod
    def load_key(cls, path: str | Path) -> "RootAuthority":
        d = json.loads(Path(path).read_text(encoding="utf-8"))
        sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(d["ed25519_priv_hex"]))
        return cls(issuer_id=str(d["issuer_id"]), ed25519_private_key=sk)

    def issue_identity(self, enclave: "EnclaveKeyPair") -> AgentIdentity:
        draft = AgentIdentity(
            agent_id=enclave.agent_id,
            role=enclave.role,
            model_family=enclave.model_family,
            model_card_sha256=enclave.model_card_sha256,
            ed25519_pubkey_hex=enclave.ed25519_public_bytes().hex(),
            x25519_pubkey_hex=enclave.x25519_public_bytes().hex(),
            root_issuer_id=self.issuer_id,
            root_signature_ed25519_hex="",
        )
        sig = self.ed25519_private_key.sign(canonical_json_bytes(draft.signable_body())).hex()
        return AgentIdentity(
            agent_id=draft.agent_id,
            role=draft.role,
            model_family=draft.model_family,
            model_card_sha256=draft.model_card_sha256,
            ed25519_pubkey_hex=draft.ed25519_pubkey_hex,
            x25519_pubkey_hex=draft.x25519_pubkey_hex,
            root_issuer_id=draft.root_issuer_id,
            root_signature_ed25519_hex=sig,
        )

    def sign_canonical(self, obj: Any) -> str:
        return self.ed25519_private_key.sign(canonical_json_bytes(obj)).hex()

    def verify_identity(self, identity: AgentIdentity) -> bool:
        if identity.root_issuer_id != self.issuer_id:
            return False
        try:
            self.ed25519_private_key.public_key().verify(
                bytes.fromhex(identity.root_signature_ed25519_hex),
                canonical_json_bytes(identity.signable_body()),
            )
            return True
        except (ValueError, InvalidSignature):
            return False


@dataclass
class EnclaveKeyPair:
    """Private cryptographic enclave keys kept inside a single agent process."""

    agent_id: str
    role: str
    model_family: str
    model_card_sha256: str
    ed25519_private_key: Ed25519PrivateKey
    x25519_private_key: X25519PrivateKey

    @classmethod
    def generate(
        cls,
        agent_id: str,
        role: str,
        model_family: str,
        model_card_sha256: str | None = None,
    ) -> "EnclaveKeyPair":
        card_digest = model_card_sha256 or sha256_canonical({"agent_id": agent_id, "model_family": model_family})
        return cls(
            agent_id=agent_id,
            role=role,
            model_family=model_family,
            model_card_sha256=card_digest,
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

    def sign_canonical(self, obj: Any) -> str:
        return self.ed25519_private_key.sign(canonical_json_bytes(obj)).hex()

    def save_key(self, path: str | Path) -> None:
        """Saves this single enclave's private keys to a local JSON keyfile (0o600 at creation on POSIX; use KMS/HSM in prod)."""
        ed_raw = self.ed25519_private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        ).hex()
        x_raw = self.x25519_private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        ).hex()
        _write_secret_file(
            path,
            json.dumps(
                {
                    "agent_id": self.agent_id,
                    "role": self.role,
                    "model_family": self.model_family,
                    "model_card_sha256": self.model_card_sha256,
                    "ed25519_priv_hex": ed_raw,
                    "x25519_priv_hex": x_raw,
                },
                indent=2,
            ),
        )

    @classmethod
    def load_key(cls, path: str | Path) -> "EnclaveKeyPair":
        d = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(
            agent_id=str(d["agent_id"]),
            role=str(d["role"]),
            model_family=str(d["model_family"]),
            model_card_sha256=str(d["model_card_sha256"]),
            ed25519_private_key=Ed25519PrivateKey.from_private_bytes(bytes.fromhex(d["ed25519_priv_hex"])),
            x25519_private_key=X25519PrivateKey.from_private_bytes(bytes.fromhex(d["x25519_priv_hex"])),
        )


class AgentKeyRegistry:
    """Public-key trust store verifying Root-CA identity attestations and tracking revocations."""

    def __init__(
        self,
        root_authority: RootAuthority | None = None,
        *,
        root_issuer_id: str | None = None,
        root_pubkey_hex: str | None = None,
        initial_snapshot_seq: int = 0,
    ) -> None:
        self._root_authority: RootAuthority | None = root_authority
        if root_authority is not None:
            self._root_pubkey = Ed25519PublicKey.from_public_bytes(root_authority.public_bytes())
            self._root_issuer_id = root_authority.issuer_id
        elif root_issuer_id and root_pubkey_hex:
            self._root_pubkey = Ed25519PublicKey.from_public_bytes(bytes.fromhex(root_pubkey_hex.strip()))
            self._root_issuer_id = root_issuer_id
        else:
            raise ValueError("Provide either root_authority or both root_issuer_id and root_pubkey_hex.")
        if int(initial_snapshot_seq) < 0:
            raise ValueError("initial_snapshot_seq must be >= 0.")
        self._identities: dict[str, AgentIdentity] = {}
        self._revoked: set[str] = set()
        self._snapshot_seq: int = int(initial_snapshot_seq)

    @property
    def snapshot_seq(self) -> int:
        return self._snapshot_seq

    @classmethod
    def from_root_pubkey_hex(cls, root_issuer_id: str, root_pubkey_hex: str) -> "AgentKeyRegistry":
        """Creates a verification-only registry without needing the Root CA private key (for remote processes)."""
        return cls(root_issuer_id=root_issuer_id, root_pubkey_hex=root_pubkey_hex)

    def export_identities_json(self, root_authority: RootAuthority | None = None) -> str:
        """Exports the entire Root-CA signed registry bundle (identities + revocation list + monotonic snapshot_seq).

        Signs the canonical body (including `revoked` and `snapshot_seq`) with the Root CA Ed25519 key so an untrusted
        intermediary cannot silently delete revocations or roll back to an older pre-revocation snapshot.
        """
        signer = root_authority or self._root_authority
        if signer is None:
            raise ValueError("RootAuthority private key is required to sign exported registry bundles (including revocations).")
        if signer.issuer_id != self._root_issuer_id or signer.public_bytes() != self._root_pubkey.public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        ):
            raise ValueError("Provided RootAuthority does not match this registry's root key.")
        body = {
            "registry_version": 2,
            "snapshot_seq": self._snapshot_seq,
            "root_issuer_id": self._root_issuer_id,
            "root_pubkey_hex": self._root_pubkey.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            ).hex(),
            "identities": [self._identities[k].to_dict() for k in sorted(self._identities)],
            "revoked": sorted(self._revoked),
        }
        sig = signer.sign_canonical(body)
        return json.dumps({**body, "registry_signature_ed25519_hex": sig}, indent=2)

    @classmethod
    def load_identities_json(
        cls,
        raw_or_path: str | Path,
        *,
        expected_root_pubkey_hex: str | None = None,
        allow_unpinned_root: bool = False,
        min_snapshot_seq: int = 0,
        replay_store: Any | None = None,
        require_signed_registry: bool = True,
    ) -> "AgentKeyRegistry":
        text = Path(raw_or_path).read_text(encoding="utf-8") if isinstance(raw_or_path, Path) or (isinstance(raw_or_path, str) and not raw_or_path.lstrip().startswith("{")) else raw_or_path
        d = json.loads(text)
        root_pub_hex = str(d["root_pubkey_hex"]).strip()
        if expected_root_pubkey_hex is None:
            if not allow_unpinned_root:
                raise ValueError(
                    "expected_root_pubkey_hex is required to pin the trusted Root CA "
                    "(pass allow_unpinned_root=True only for untrusted inspection/tests)."
                )
        elif root_pub_hex.lower() != expected_root_pubkey_hex.strip().lower():
            raise ValueError("Registry root_pubkey_hex does not match pinned expected_root_pubkey_hex.")
        reg = cls.from_root_pubkey_hex(d["root_issuer_id"], root_pub_hex)
        body = {k: d[k] for k in d if k != "registry_signature_ed25519_hex"}
        body_sha256 = sha256_canonical(body)
        if require_signed_registry:
            sig_hex = d.get("registry_signature_ed25519_hex")
            if not sig_hex:
                raise ValueError("Missing Root-CA registry_signature_ed25519_hex (unsigned revocation list rejected).")
            try:
                reg._root_pubkey.verify(bytes.fromhex(str(sig_hex)), canonical_json_bytes(body))
            except (ValueError, InvalidSignature) as exc:
                raise ValueError("Invalid Root-CA registry signature (possible identities/revoked tampering).") from exc
        snap_seq = int(d.get("snapshot_seq", 0))
        if snap_seq < int(min_snapshot_seq):
            raise ValueError(
                f"Registry snapshot rollback detected: snapshot_seq={snap_seq} < min_snapshot_seq={min_snapshot_seq}."
            )
        if replay_store is not None and hasattr(replay_store, "check_and_advance_registry_seq"):
            try:
                prev_min = replay_store.check_and_advance_registry_seq(root_pub_hex.lower(), snap_seq, body_sha256)
            except TypeError:
                prev_min = replay_store.check_and_advance_registry_seq(root_pub_hex.lower(), snap_seq)
            if prev_min is None:
                raise ValueError(
                    f"Registry snapshot rollback or equal-seq equivocation detected in persistent store: "
                    f"snapshot_seq={snap_seq} (sha256={body_sha256[:16]}...)."
                )
        for item in d["identities"]:
            reg.register(AgentIdentity.from_dict(item))
        for aid in d.get("revoked", ()):
            reg.revoke(aid)
        reg._snapshot_seq = snap_seq
        return reg

    def _verify_root_cert(self, identity: AgentIdentity) -> bool:
        if identity.root_issuer_id != self._root_issuer_id:
            return False
        try:
            self._root_pubkey.verify(
                bytes.fromhex(identity.root_signature_ed25519_hex),
                canonical_json_bytes(identity.signable_body()),
            )
            return True
        except (ValueError, InvalidSignature):
            return False

    def register(self, identity: AgentIdentity) -> None:
        if identity.agent_id in self._identities:
            raise ValueError(f"Agent identity already registered: {identity.agent_id}")
        if not self._verify_root_cert(identity):
            raise ValueError(f"Rejected unattested or forged AgentIdentity for {identity.agent_id}")
        self._identities[identity.agent_id] = identity
        self._snapshot_seq += 1

    def get(self, agent_id: str) -> AgentIdentity | None:
        return self._identities.get(agent_id)

    def revoke(self, agent_id: str) -> None:
        if agent_id not in self._revoked:
            self._revoked.add(agent_id)
            self._snapshot_seq += 1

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
    """Encrypts confidential inter-model bytes using ephemeral-static X25519 ECDH + HKDF-SHA256 + AES-256-GCM.

    Note: Provides per-message sender randomness and confidentiality against passive relays,
    not full receiver-side Forward Secrecy (FS) / Post-Compromise Security (PCS).
    """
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
    """Decrypts and authenticates an AntWire E2E encrypted blob; raises ValueError on tamper/wrong key/AAD mismatch."""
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


ALLOWED_AUDIT_ROLES = frozenset({"GATE", "AUDITOR"})


class SignedHashChainLedger:
    """Append-only SHA-256 hash-chained audit ledger with mandatory Ed25519 entry signing when verified with a registry."""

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

    def verify_chain(self, registry: AgentKeyRegistry | None = None, require_signatures: bool | None = None) -> bool:
        enforce_sig = (registry is not None) if require_signatures is None else require_signatures
        expected_prev = "0" * 64
        for idx, rec in enumerate(self.entries):
            if rec.get("seq") != idx or rec.get("prev_hash") != expected_prev:
                return False
            body = {k: rec[k] for k in ("seq", "ts", "event", "prev_hash", "payload")}
            calc_hash = sha256_canonical(body)
            if calc_hash != rec.get("entry_hash"):
                return False
            if enforce_sig:
                signer_id = rec.get("signer_id")
                sig_hex = rec.get("signature_ed25519_hex")
                if not signer_id or not sig_hex or registry is None:
                    return False
                ident = registry.get(signer_id)
                if ident is None or ident.role not in ALLOWED_AUDIT_ROLES or registry.is_revoked(signer_id):
                    return False
                if not registry.verify_signature(signer_id, {**body, "entry_hash": calc_hash}, sig_hex):
                    return False
            expected_prev = calc_hash
        return expected_prev == self.prev_hash
