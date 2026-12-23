# FSMP Security Invariants Matrix (`v0.11.1`)

Every security property claimed by FSMP `v0.11.1` is verified automatically on every run of `./v1/scripts/check-rules.sh`.

| Test Suite | Invariants / Guarantees Covered |
| :--- | :--- |
| `fsmp-crypto` unit tests | `X-Wing` round-trip & zero-key reject, `XChaCha20-Poly1305` AAD, `Ed25519` strict verify, `Argon2id` floor, `PADMÉ` chunk AAD, PoW & blind pass, Feldman VSS tamper detect, RFC 4226 / RFC 6238 TOTP official vectors |
| `fsmp-identity` unit tests | Strict `.fsmp.alt` / `.key.fsmp.alt` grammar, `_fsmp.<fqdn>` TXT round-trip (Model A & B) |
| `fsmp-kt` unit tests | Exhaustive RFC 6962 inclusion & consistency proofs |
| `inv_01_to_05_privacy.rs` | Blind transport, uniform `4096 B` frames, zero-PII headers, no automatic receipt leaks |
| `inv_06_to_09_crypto_kt.rs` | Sender spoofing rejection, KT inclusion & consistency, witness quorum enforcement |
| `inv_10_dual_tier_dns.rs` | DNSSEC `AD=1` vs multi-DoH TOFU anchor pinning |
| `inv_10_to_14_org_compliance.rs` | Pin immutability, fired-employee attestation rejection, Model B archive gateway fail-closed, Feldman VSS tamper detection |
| `inv_15_to_20_ops.rs` | Split-plane independence, `pass` vs `pow` lane isolation, SSRF/redirect blocking, SMTP `550` fail-closed, encrypted vault + stable IMAP UIDs, HMAC rate limiting & uniform 14-day TTL |
| `inv_21_to_22_hardening.rs` | Dropbox replay timestamp rejection, OHTTP rate limit, signed open registration, KT binding & forged grant rejection |
| `inv_23_open_sovereignty_and_totp.rs` | Blind `open_provider` (`403` on invites/revoke/attest, zero plaintext email), server-side TOTP 2FA + single-use replay protection, zero `/api/admin/*` in `FSMP Mail`, `FSMP Domain Admin` blocks user ops on `open_provider` (`403`) & rejects bad tokens (`401`) |
| `e2e_admin_ops_and_telemetry.rs` | Zero-PII `/v1/ops/metrics` across all 4 daemons (zero email leakage), manual GC + `VACUUM`, live PoW & rate-limit tuning without restart, unauthenticated `401` |
| `e2e_thunderbird_bridge.rs` | Full SMTP → OHTTP → KT → Witness → Model B WORM → Poller → IMAP4rev1 pipeline |
| `e2e_thunderbird_multi_mime_idle.rs` | Multi-account isolation, `AUTH LOGIN` / `AUTHENTICATE PLAIN`, RFC 2047 UTF-8, `multipart/mixed` attachments, `BODY.PEEK`, `HEADER.FIELDS`, live `IDLE`, `UID MOVE`, `APPEND` |
| `e2e_attachments_and_reply.rs` | Parallel PoW, overflow body manifest, PADMÉ chunked attachments |
| `e2e_outbox_and_folders.rs` | Calibrated PoW, async encrypted Outbox, folder moves, recent peers |
| `e2e_pairing_and_recovery.rs` | Bidirectional Desktop↔Phone QR pairing, password & 3-of-5 Shamir recovery |
| `e2e_witness_sync.rs` | Automatic multi-witness cosigning across KT tree growth |
| `e2e_sdk_and_ffi_roundtrip.rs` | `fsmp-client` SDK & `fsmp-ffi` C-ABI round-trip + TOTP over live local servers |
