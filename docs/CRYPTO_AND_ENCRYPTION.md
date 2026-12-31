# AntWire Cryptographic & Encryption Architecture (v0.1.1)

## 1. Threat Model & Trust Root

In multi-model AI pipelines, relays, routers, and individual model workers may be untrusted or compromised by prompt injection. AntWire establishes a clear trust hierarchy:

- **Deployment Trust Root (`RootAuthority`):** An offline or hardware-isolated deployment authority holding a root Ed25519 signing key (in production, backed by **SPIFFE/SPIRE**, **in-toto**, or cloud KMS/TEE attestation). It signs every `AgentIdentity`, cryptographically binding `agent_id`, `role`, `model_family`, `model_card_sha256`, and public keys.
- **Public Registry (`AgentKeyRegistry`):** Holds ONLY the Trust Root's public key, Root-verified `AgentIdentity` certificates, and a revocation set. Unattested or self-declared agent identities are rejected at registration time.
- **Private Enclaves (`EnclaveKeyPair`):** Each agent process generates and holds its private Ed25519 (signing) and X25519 (encryption) keys locally.
- **Revocation Propagation:** In v0.1.1, `registry.revoke(agent_id)` immediately invalidates any in-flight or future transitions involving that agent inside the local bus; in distributed deployments (v0.2), revocations are intended to propagate via short-lived SPIFFE SVIDs and signed revocation lists (CRLs) alongside short packet TTLs.

---

## 2. Why Root-Attested Ed25519 Beats Plain SHA-256

Hashing a JSON envelope with plain `SHA-256` detects accidental bit flips, but provides **zero authentication**: any compromised worker can set `"eut_state": "RESOLVED"` and recompute the SHA-256 digest.

With AntWire v0.1.1:
- Only a Root-attested **`VERIFIER`** enclave can produce a valid Ed25519 signature for `ORTHOGONALLY_VERIFIED` (and must attach a structured `EvidenceCertificate`).
- Only a Root-attested **`GATE`** enclave can sign `ADMITTED`.
- Any post-signing edit to `payload`, `producer_source_ids`, `encrypted_payload`, or `evidence` breaks the Ed25519 attestation chain immediately.

---

## 3. End-to-End Payload Encryption & Explicit Forward-Secrecy Boundary

When confidential inter-model data must traverse shared buses or audit pipelines without exposing plaintext:

1. **Key Exchange:** Sender generates a fresh one-time **X25519** ephemeral keypair `(eph_priv, eph_pub)` and performs ECDH against the recipient's static X25519 public key (**ephemeral-static X25519**).
2. **Key Derivation:** **HKDF-SHA256** with a random 16-byte salt and domain-separation info `b"antwire-v0.1-e2e-aes256gcm"` derives a 256-bit key.
3. **Authenticated Encryption:** **AES-256-GCM** with a random 96-bit nonce encrypts the plaintext while binding `protocol_version|packet_id|producer_id|recipient_id` as **Associated Authenticated Data (AAD)**.

### Honest Cryptographic Limitation (FS / PCS Non-Goal in v0.1.1)
- Ephemeral-static X25519 provides **per-message sender randomness, confidentiality against passive relays, and AAD context binding**, so moving a ciphertext into another packet or recipient fails authentication.
- It does **NOT** provide full receiver-side **Forward Secrecy (FS)** or **Post-Compromise Security (PCS)**: if a recipient's static X25519 private key is later compromised, previously captured ciphertexts addressed to that key can be decrypted.
- For deployments requiring full FS/PCS or multi-party group confidentiality, AntWire payloads should be carried over **MLS (RFC 9420)** (e.g., via AGNTCY SLIM) or **HPKE (RFC 9180)** with short-lived rotating recipient keys.

---

## 4. Sanitizer Scope Boundary

`default_payload_sanitizer` is a deterministic regex pre-filter over public metadata fields. It is **not** a complete semantic prompt-injection defense and intentionally cannot inspect E2E-encrypted payloads (which remain opaque to intermediate relays and must be validated inside the recipient enclave after decryption).
