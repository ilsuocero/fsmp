# FSMP v1.0 — Paper Red-Team Review of Specifications

**Date:** 2026-12-20  
**Scope:** Adversarial review of `RFC-0001` through `RFC-0005` *before* writing production Rust code.

## 1. Attack Matrix & Design Verification

### 1.1 DNS / Domain Hijack & Squatting
- **Attack:** Attacker pre-registers `ministero.gov.it` without controlling DNS to lock out the real ministry.
  - **v1.0 Mitigation:** No `pending-dns` state exists in `RFC-0001`. Unverified domain claims are never persisted or gossiped. Legitimate owners anchor `_fsmp.<fqdn>` via DNSSEC (`AD=1`). Verified by `INV-11`.
- **Attack:** Malicious relay returns `"anchorTier": "dns-verified"` to spoof a badge or silently overwrite a pinned root key.
  - **v1.0 Mitigation:** Clients resolve `_fsmp.<fqdn>` themselves across `>= 2` independent DoH resolvers requiring `AD=1`. `PinnedDomainAnchor` rejects silent replacement unless authorized by a dual-signed `DomainRootRotation` or explicit user-confirmed emergency recovery. Verified by `INV-10`.
- **Residual Risk (Honest):** If a domain registrar *and* DNSSEC zone signer are seized simultaneously, an adversary can change `_fsmp.<fqdn>`. Existing clients pinning the old `K_domain` will detect the mismatch and fail closed; only brand-new first-contact clients are exposed unless witnesses reject an unauthorized root change.

### 1.2 Key Transparency Split-View
- **Attack:** Directory shows Alice a fake key at `tree_size = 5` and Bob a real key at `tree_size = 5`, OR shifts Alice to `tree_size = 6` to dodge equal-size checks.
  - **v1.0 Mitigation:** `KtLog` leaf hashes are strictly deterministic over canonical CBOR (`logical_time_s` inside signed entry, zero local `Date.now()`). Witnesses enforce monotonic append-only consistency across *both* equal and shifted `tree_size`, emitting signed `EquivocationProof` on any divergence. Verified by `INV-08`.
- **Residual Risk (Honest):** A Directory colluding with `>= q` of its own witnesses can equivocate until an auditor observes conflicting STHs. Enterprises/governments MUST select independent witnesses across separate jurisdictions/operators.

### 1.3 Cryptographic & Forward Secrecy Attacks
- **Attack:** Adversary steals backup/sync data containing OTK private keys or old mail ciphertexts.
  - **v1.0 Mitigation:** Transport keys (`K_dev_sign`, `K_dev_spk`, `K_dev_otk`) are strictly per-device and **never** placed into relay sync frames. OTKs live on one authoritative Dropbox, are popped atomically on claim, and are deleted/zeroized on decrypt. Verified by `INV-06`.
- **Attack:** Thief steals a secondary phone and tries to revoke the user's laptop or mint new devices.
  - **v1.0 Mitigation:** `K_user_root` is never copied to secondary devices. Compromised devices hold only their `DeviceGrant` keypair; `RevokeDevice` signed by `K_user_root` terminates them permanently. Verified by `INV-07`.
- **Attack:** Low-order Curve25519 point forces `ss_X = 0` in X-Wing; malleable Ed25519 signature; reordered/truncated attachment chunk.
  - **v1.0 Mitigation:** Constant-time all-zero `ss_X` rejection, `verify_strict` exclusively, and `(blob_id, msg_id, chunk_index, total_chunks)` bound into PADMÉ chunk AAD. Verified by `INV-09`.

### 1.4 Model B Compliance Bypass ("Salamander Attack")
- **Attack:** Sender puts 1192 random bytes in `ArchiveProof`, OR encrypts a *different* harmless `CEK` to the Org Archive while encrypting a secret payload `CEK` to the recipient (multi-key partitioning / Salamander).
  - **v1.0 Mitigation:** `key_commit = BLAKE3::derive_key("FSMP-V1-PAYLOAD-COMMIT", CEK)` sits in `frame[1188..1220]` and is bound into BOTH `wrapped_cek` AAD, `payload_ct` AAD, and `archive_cek_box` AAD. The Org Archive Gateway decapsulates `ArchiveProof`, recomputes `key_commit`, AEAD-decrypts `payload_ct`, verifies target domain membership, and appends a signed hash-chained WORM record *before* storing the frame. Verified by `INV-13`.
- **Attack:** Compromised guardian tampers with a Shamir share during recovery; disk theft grabs plaintext org root seed.
  - **v1.0 Mitigation:** Feldman VSS over Ristretto255 verifies every share mathematically against public commitments $C_j$. `fsmp-admin` writes only Argon2id (`64 MiB`) encrypted vaults and separate per-guardian share files. Verified by `INV-14`.

### 1.5 Terminated Employee Spoofing
- **Attack:** Fired employee sends `Verified Org` mail using keys cached by Bob months ago.
  - **v1.0 Mitigation:** `MembershipAttestation` is strictly `<= 72h`, stapled inside the envelope, and verified on every inbound message against current time (no infinite cache bypass). Verified by `INV-12`.
- **Residual Window (Honest):** Offline recipients who have not polled revocation updates may trust a valid attestation until its `expires_at_s` (max 72h; recommended 24h for high-security government deployments).

### 1.6 Anti-Profiling & Metadata Leakage
- **Attack:** Curious dropbox distinguishes cover traffic, receipts, and real mail via TTL or `prekey_hint`; scraper dumps `/cds/export` or stalks `/presence/:tag`.
  - **v1.0 Mitigation:** Uniform `4096 B` frames, fixed server-side 14-day TTL, XOR-masked `key_selector` derived via X25519 DH with recipient SPK, opt-in receipts only, zero `/export` or `/presence` endpoints, OHTTP stripping IP headers. Verified by `INV-01`..`INV-05`.
- **Residual Risk (Honest):** Level 2 assumes `fsmp-ohttp` and the destination Directory/Dropbox do not collude, and does not defeat a Global Passive Adversary correlating packet arrival times across all network links. Level 3 (`SphinxMixnetTransport` in `v1.1`) addresses that adversary without changing wire or identity layers.

### 1.7 DoS, Lane Starvation, SSRF & Storage Hygiene
- **Attack:** Botnet floods cheap PoW frames to evict legitimate trusted mail.
  - **v1.0 Mitigation:** Memory-hard Argon2id PoW + strictly isolated `pass` vs `pow` storage quota lanes. Verified by `INV-16`.
- **Attack:** Malicious QR `ContactCard` or OHTTP request targets `http://169.254.169.254/` or relies on HTTP 302 redirect bypass.
  - **v1.0 Mitigation:** `SsrfPolicy` rejects loopback/private/link-local/metadata IPs (unless test-only flag set) and disables redirects (`Policy::none()`). Verified by `INV-17`.
- **Attack:** User types `boss@acme.com` into local mail client expecting encrypted delivery; IMAP cache breaks when UIDs shift.
  - **v1.0 Mitigation:** Fail-closed SMTP immediately returns `550` for any non-`.fsmp.alt` recipient; `fsmp-vault` encrypts secrets/bodies at rest and uses strictly monotonic SQLite `AUTOINCREMENT` IMAP UIDs. Verified by `INV-18` and `INV-19`.

## 2. Subtle Edge Cases Caught During Red-Team

1. **Clock Skew on `MembershipAttestation`:** Allow a narrow 300s future skew tolerance for `issued_at_s`, never extending `expires_at_s` past `issued_at_s + 72*3600`.
2. **Duplicate `key_commit` on Replay:** `ArchiveGateway` hashes the full `4096 B` frame into the WORM chain and Dropbox deduplicates by `frame_hash` per mailbox so replayed frames cannot corrupt audit logs.
3. **Self-Certifying `.key.fsmp.alt` `mailbox_id` Rotation:** When a user updates their Dropbox via `DropboxUpdate`, their `mailbox_id` remains bound to `device_xwing_pk`, so frame formatting does not change.
4. **OHTTP Response Key Separation:** Request and response AEAD keys derive from separate BLAKE3 labels (`FSMP-V1-OHTTP-REQ-KEY` vs `FSMP-V1-OHTTP-RESP-KEY`) and distinct nonces to prevent reflection attacks.
5. **Keyed Rate-Limit Secret:** If `FSMP_IP_HMAC_SECRET` is omitted, generate a fresh CSPRNG 32-byte key in memory per process lifetime so buckets stay opaque without crashing startup.

## 3. Verdict

All 20 invariants are internally consistent and implementable with clean module boundaries under the 500-line/file rule. Cleared to begin Phase 3 (modular Rust core).
