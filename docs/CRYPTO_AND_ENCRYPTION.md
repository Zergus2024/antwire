# AntWire Cryptographic & Encryption Architecture (v0.1.4)

## 1. Threat Model & Trust Root

In multi-model AI pipelines, relays, routers, and individual model workers may be untrusted or compromised by prompt injection. AntWire establishes a clear trust hierarchy:

- **Deployment Trust Root (`RootAuthority`):** An offline or hardware-isolated deployment authority holding a root Ed25519 signing key (in production, backed by **SPIFFE/SPIRE**, **in-toto**, or cloud KMS/TEE attestation). It signs every `AgentIdentity`, cryptographically binding `agent_id`, `role`, `model_family`, `model_card_sha256`, and public keys.
- **Public Registry (`AgentKeyRegistry`):** Holds ONLY the Trust Root's public key, Root-verified `AgentIdentity` certificates, and a revocation set. Unattested or self-declared agent identities are rejected at registration time.
- **Private Enclaves (`EnclaveKeyPair`):** Each agent process generates and holds its private Ed25519 (signing) and X25519 (encryption) keys locally.
- **Revocation & Propagation:** See **Section 2A (Key Revocation Procedure & Scope)** below.

---

## 2A. Key Revocation, Signed Registry Snapshots & Anti-Rollback (`v0.1.4`)

1. **Control-Plane Revocation & Monotonic Versioning:** Call `reg.revoke(agent_id)` on the offline/admin `AgentKeyRegistry` (which automatically increments the monotonic integer `snapshot_seq`) and re-export the public registry (`reg.export_identities_json()`). Since `v0.1.3`, the entire canonical registry body — including `identities`, `revoked`, and (from `v0.1.4`) `snapshot_seq` — is signed by the Root CA (`registry_signature_ed25519_hex`). Unsigned `v0.1.2` bundles are rejected by default.
2. **Mandatory Root CA Pinning & Anti-Rollback (`v0.1.4`):** `AgentKeyRegistry.load_identities_json(path, expected_root_pubkey_hex=..., min_snapshot_seq=..., replay_store=store)` fails closed if `expected_root_pubkey_hex` is omitted (unless `allow_unpinned_root=True` is explicitly passed for untrusted offline inspection), rejects any bundle signed by an unpinned/rogue Root CA, and rejects any stale signed pre-revocation snapshot whose `snapshot_seq` is below `min_snapshot_seq` or the persistent high-water mark in `SqliteReplayStore` (`registry_snapshots` table).
3. **Enforced Fail-Closed Checks:** Once a host loads the updated `identities.json`, AntWire enforces revocation automatically in three places:
   - **`AntBus.build_policy_context()`:** sets `any_signer_revoked = True` whenever `producer_id` or ANY attestation signer in the packet chain is revoked, triggering `forbid ADMIT / ACT_IRREVERSIBLE when any_signer_revoked == true;`.
   - **`AntBus.production(...)`:** refuses initialization (`VerificationError`) if `ledger_signer` is revoked.
   - **`SignedHashChainLedger.verify_chain()`:** fails verification if any audit entry signer is revoked in the supplied registry.
4. **Explicit Scope & Non-Goals:**
   - **Distributed Propagation:** AntWire `v0.1.4` enforces revocation and monotonic snapshot anti-rollback against the loaded `AgentKeyRegistry` and persistent local `SqliteReplayStore`, but does **not** yet bundle an online CRL/OCSP server or push-revocation daemon across hosts. In multi-host production deployments, distribute signed `identities.json` snapshots atomically, persist the `SqliteReplayStore` high-water mark, and combine short packet TTLs with short-lived workload identities (e.g., SPIFFE SVIDs).
   - **Exact-Match Dissent & One-Shot Scope:** `payload_dissents` blocks re-submission of the exact canonical payload digest under a new `packet_id` (not semantic paraphrases, added fields/whitespace, or freshly encrypted X25519/AES-GCM ciphertexts whose random nonces change the ciphertext hash). `authorize_action()` enforces one-shot consumption per `(packet_id, action)` within a shared `SqliteReplayStore` (not across disconnected Gate databases or freshly re-verified packets with new IDs).

---

## 2. Why Root-Attested Ed25519 Beats Plain SHA-256

Hashing a JSON envelope with plain `SHA-256` detects accidental bit flips, but provides **zero authentication**: any compromised worker can set `"eut_state": "RESOLVED"` and recompute the SHA-256 digest.

With AntWire v0.1.4:
- Only a Root-attested **`VERIFIER`** enclave can produce a valid Ed25519 signature for `ORTHOGONALLY_VERIFIED` (and must attach a structured `EvidenceCertificate`).
- Only a Root-attested **`GATE`** enclave can sign `ADMITTED`.
- Any post-signing edit to `payload`, `producer_source_ids`, `encrypted_payload`, or `evidence` breaks the Ed25519 attestation chain immediately.

---

## 3. End-to-End Payload Encryption & Explicit Forward-Secrecy Boundary

When confidential inter-model data must traverse shared buses or audit pipelines without exposing plaintext:

1. **Key Exchange:** Sender generates a fresh one-time **X25519** ephemeral keypair `(eph_priv, eph_pub)` and performs ECDH against the recipient's static X25519 public key (**ephemeral-static X25519**).
2. **Key Derivation:** **HKDF-SHA256** with a random 16-byte salt and domain-separation info `b"antwire-v0.1-e2e-aes256gcm"` derives a 256-bit key.
3. **Authenticated Encryption:** **AES-256-GCM** with a random 96-bit nonce encrypts the plaintext while binding `protocol_version|packet_id|producer_id|recipient_id` as **Associated Authenticated Data (AAD)**.

### Honest Cryptographic Limitation (FS / PCS Non-Goal in v0.1.4)
- Ephemeral-static X25519 provides **per-message sender randomness, confidentiality against passive relays, and AAD context binding**, so moving a ciphertext into another packet or recipient fails authentication.
- It does **NOT** provide full receiver-side **Forward Secrecy (FS)** or **Post-Compromise Security (PCS)**: if a recipient's static X25519 private key is later compromised, previously captured ciphertexts addressed to that key can be decrypted.
- For deployments requiring full FS/PCS or multi-party group confidentiality, AntWire payloads should be carried over **MLS (RFC 9420)** (e.g., via AGNTCY SLIM) or **HPKE (RFC 9180)** with short-lived rotating recipient keys.

---

## 4. Sanitizer Scope Boundary

`default_payload_sanitizer` is a deterministic regex pre-filter over public metadata fields. It is **not** a complete semantic prompt-injection defense and intentionally cannot inspect E2E-encrypted payloads (which remain opaque to intermediate relays and must be validated inside the recipient enclave after decryption).
