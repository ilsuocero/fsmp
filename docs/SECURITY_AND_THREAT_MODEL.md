# FSMP Security & Threat Model (`v0.11.1`)

> **Experimental Alpha:** FSMP `v0.11.1` has not yet undergone an independent external cryptographic security audit. All claims below map directly to implemented code in `v1/` and automated tests in [docs/SECURITY_INVARIANTS.md](SECURITY_INVARIANTS.md).

---

## 1. Core Security Mechanisms

- **RFC 9476 `.fsmp.alt` Fail-Closed Grammar:** Strictly separates `domain_anchored` (`local@fqdn.fsmp.alt`), `self_certifying` (`local@[hint.]key_id.key.fsmp.alt`), and rejects legacy SMTP addresses at every boundary (`550` on loopback SMTP).
- **Split-Plane 4-Daemon Separation:**
  - `fsmp-directory` holds KT leaves (`subject_hash` only on `open_provider`; zero plaintext emails) and enforces `403` on all operator user-control routes for `open_provider`.
  - `fsmp-witness` cosigns Merkle `SignedTreeHead` updates and flags equivocation immediately.
  - `fsmp-dropbox` stores only opaque `4096 B` `FSM1` frames (uniform 14-day TTL, delete-on-ACK) and PADMÉ-padded `256 KiB` encrypted chunks.
  - `fsmp-ohttp` terminates client TLS, strips all identifying IP headers (`X-Forwarded-For`, `X-Real-IP`, `Forwarded`, etc.), and enforces HMAC-keyed in-memory rate limits with zero IP logging.
- **Post-Quantum Hybrid Cryptography:** IETF `X-Wing` (`X25519 + ML-KEM-768`), PQXDH single-use OTKs (erased after decrypt), `XChaCha20-Poly1305` AEAD, `Ed25519` strict signatures, `Argon2id` vaults, and Feldman `3-of-5` verifiable secret sharing.
- **Isolated Admin Console & RFC 6238 TOTP 2FA:** `FSMP Domain Admin` stores credentials separately (`org.fsmp.admin`). Server-side `X-FSMP-TOTP` enforces single-use codes with replay-window pruning.
- **Zero-PII Operational Telemetry:** `/v1/ops/metrics`, `/v1/ops/gc`, and `/v1/ops/tune` expose only aggregate counts, system resources (`VmRSS`, DB bytes, disk free), and sanitized system log events — never client IPs, email addresses, target URLs, or `mailbox_id`.

---

## 2. Honest Residual Limits & Threat Matrix

| Threat Actor | Implemented Defenses (`v0.11.1`) | Residual Limits / Future Work |
| :--- | :--- | :--- |
| **Passive Wire Eavesdropper / HNDL** | `X-Wing` PQ KEM, PQXDH OTKs, `4096 B` frames, PADMÉ chunks | Signatures use classical `Ed25519` until hybrid `ML-DSA-65` lands |
| **Curious Public Node Operator** | `open_provider` stores zero plaintext emails, returns `403` on user admin routes, blind dropbox + OHTTP | Single-operator domain metadata still visible in aggregate counts |
| **Malicious / Split-View Directory** | RFC 6962 KT inclusion + consistency proofs + independent `fsmp-witness` cosigning | Requires `>= 1` independent witness operated by another party |
| **Spam Botnet** | Isolated `pass` vs `pow` quota lanes, calibrated Argon2id PoW (live-tunable), HMAC rate limiter | GPU botnets beat low PoW; pair with blind passes & rate limits |
| **Global Passive Adversary (GPA)** | Single-hop OHTTP + uniform `4096 B` frames + PADMÉ padding | Multi-hop **Sphinx mixnet** (`fsmp-transport/src/mixnet_stub.rs`) is planned post-`1.0` |
| **Compromised Endpoint OS** | Loopback Bearer/Host/Origin guards, `0600` files, Android Keystore wrapping | Rootkit/malware with live memory access can read decrypted state |
| **Memory Safety / FFI Panics** | Zero production `.unwrap()`/`.expect()`, `catch_unwind` on every `fsmp-ffi` boundary | Formal fuzzing & external audit pending |
