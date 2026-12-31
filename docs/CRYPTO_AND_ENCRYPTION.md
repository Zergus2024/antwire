# AntLang Cryptographic & Encryption Architecture

## 1. Threat Model

In multi-model AI pipelines, agents, routers, tool runners, and storage buses may be partially trusted, misconfigured, or compromised by prompt injection. AntLang assumes:

- **Untrusted transport & intermediate relays:** A compromised relay or worker may attempt to read confidential payloads, modify payload contents in transit, replay expired packets, or forge verifier approval.
- **Compromised worker enclaves:** A single compromised worker may attempt to self-approve its own outputs or impersonate a verifier.
- **Trusted enclave key isolation:** Each agent enclave (`PRODUCER`, `SANITIZER`, `VERIFIER`, `CONSUMER`) generates and retains its private keys inside its own process/enclave boundary and shares only public keys with the `AgentKeyRegistry`.

---

## 2. Why SHA-256 Alone Is Insufficient

Hashing a JSON object with `SHA-256` proves **accidental corruption** did not occur, but provides **zero authentication**: any worker that can read the schema can modify `"verified": false` to `"verified": true` and recompute the SHA-256 digest.

AntLang solves this with **asymmetric Ed25519 signatures**:
- Every stage transition appends an `Attestation` signed with the enclave's private **Ed25519** key over the canonical hash of `(packet_core, prev_attestation_hash, stage, eut_state)`.
- The `AgentKeyRegistry` binds `agent_id -> (role, model_family, ed25519_pubkey, x25519_pubkey)`.
- Any attempt to alter `payload`, `producer_family`, `eut_state`, or `encrypted_payload` after signing fails Ed25519 verification immediately.
- Compromised agents can be invalidated immediately via `registry.revoke(agent_id)`.

---

## 3. End-to-End Payload Encryption (`X25519 + HKDF-SHA256 + AES-256-GCM`)

When two AI agents must exchange confidential data (e.g., proprietary code, private documents, sensitive user context) across a shared bus or router without exposing plaintext to intermediate nodes:

1. **Ephemeral Key Exchange:** The sender generates a fresh one-time **X25519** ephemeral keypair `(eph_priv, eph_pub)` and computes a shared secret with the recipient's static X25519 public key (`ECDH`).
2. **Key Derivation:** A 256-bit symmetric key is derived via **HKDF-SHA256** (`info = b"antlang-v0.1-e2e-aes256gcm"`, random 16-byte salt).
3. **Authenticated Encryption:** The plaintext is encrypted with **AES-256-GCM** using a fresh 96-bit cryptographically random nonce (`os.urandom(12)`), binding packet routing metadata (`packet_id|producer_id|recipient_id`) as **Associated Authenticated Data (AAD)**.
4. **Properties Guaranteed:**
   - **Confidentiality:** Intermediate routers and unauthorized agents cannot decrypt the payload.
   - **Forward secrecy per message:** Every packet uses a fresh ephemeral X25519 keypair.
   - **Context binding (anti-cut-and-paste):** Moving a valid ciphertext into a different packet or redirecting it to another `recipient_id` fails AES-GCM AAD authentication.

---

## 4. Signed Append-Only Audit Ledger

Every accepted or rejected packet event can be appended to `SignedHashChainLedger`:
- Each entry links to `prev_hash` (`SHA-256` over canonical JSON of the previous record) and is optionally signed by the bus/auditor's Ed25519 key.
- `ledger.verify_chain()` recomputes every link and signature end-to-end, detecting any retroactive deletion, reordering, or tampering.
