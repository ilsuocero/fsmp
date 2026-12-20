# RFC-0005 — Verifiable Security Invariants (`INV-01`..`INV-20`)

**Status:** Draft Standard (`0.10.0`)  
**Rule:** Every invariant below MUST have at least one automated adversarial test in `v1/crates/fsmp-tests/` proving that the corresponding attack fails closed.

## Privacy & Anti-Profiling (`inv_01_to_05_privacy.rs`)

| ID | Invariant Statement | Attacker Model | Adversarial Test |
| :--- | :--- | :--- | :--- |
| **INV-01** | All `FSM1` wire frames (mail, control, opt-in receipt, cover) are strictly `4096 B` with zero plaintext TTL, frame kind, or sender identity fields; dropboxes reject non-4096 B uploads. | Curious dropbox / passive observer | `inv_01_uniform_frame_size_and_no_kind_leak` |
| **INV-02** | `masked_key_selector` hides whether `SPK` or `OTK` (and which `otk_id`) was used from anyone lacking `target_spk_x25519_sk`. | Curious dropbox knowing `ephem_ct` and public `SPK`/`OTK` | `inv_02_masked_key_selector_indistinguishability` |
| **INV-03** | `fsmp-directory` exposes NO `/export`, NO `/presence`, and NO wildcard/prefix listing endpoints; lookup accepts exact `subject_hash` only. | External scraper / OSINT profiler | `inv_03_directory_no_export_no_presence_no_enum` |
| **INV-04** | `OhttpTransport` encapsulates lookup/deposit inside X-Wing OHTTP so `fsmp-directory` / `fsmp-dropbox` never see client IP headers (`X-Forwarded-For`, `X-Real-IP`) and `fsmp-ohttp` never sees inner path/body. | Non-colluding OHTTP relay or destination server | `inv_04_ohttp_strips_ip_and_hides_inner_request` |
| **INV-05** | Delivery receipts are strictly opt-in (`receipt_requested=false` by default) and NEVER emitted automatically on decrypt; `reply_pass_token` is never consumed by receipts. | Sender timing-oracle / presence prober | `inv_05_no_automatic_receipt_and_pass_preserved` |

## Cryptography & Key Transparency (`inv_06_to_09_crypto_kt.rs`)

| ID | Invariant Statement | Attacker Model | Adversarial Test |
| :--- | :--- | :--- | :--- |
| **INV-06** | Per-device single-use OTK private keys are deleted and zeroized immediately after decrypting a frame, are never serialized for relay sync, and Dropbox claims OTKs atomically (zero double-claim). | Seized backup/sync store or concurrent senders | `inv_06_otk_atomic_claim_and_zeroize_after_open` |
| **INV-07** | Compromising a secondary device (`DeviceGrant`) cannot forge new `DeviceGrant`s, revoke other devices, or alter `K_user_root`; revoking it immediately blocks future trust. | Thief holding secondary device keys | `inv_07_device_revocation_without_master_seed` |
| **INV-08** | RFC 6962 KT leaf hashes are strictly deterministic (independent of server wall clock), and clients detect split-view attacks at both equal AND shifted `tree_size` via `ConsistencyProof` and Witness `EquivocationProof`. | Equivocating Directory mirror | `inv_08_kt_deterministic_and_split_view_detected` |
| **INV-09** | `X-Wing` rejects all-zero `ss_X` in constant time, `Ed25519` uses `verify_strict`, and `PADMÉ` chunk AAD rejects reordered, truncated, or cross-message replayed chunks. | Active MITM / malleability attacker | `inv_09_xwing_all_zero_reject_and_padme_aad` |

## Organization, DNSSEC & Compliance (`inv_10_to_14_org_compliance.rs`)

| ID | Invariant Statement | Attacker Model | Adversarial Test |
| :--- | :--- | :--- | :--- |
| **INV-10** | Domain anchoring enforces dual-tier trust: `--strict-dnssec` requires unanimous DNSSEC `AD=1` across `>= 2` DoH resolvers (Gold); default fallback requires unanimous `>= 3` independent `https://` DoH resolvers pinned as distinct TOFU status (Silver) with strict anti-downgrade; relay-claimed `"dns-verified"` labels NEVER grant verified status or overwrite a pinned anchor. | Malicious relay / DNS spoofer | `inv_10_no_unverified_dns_or_pin_overwrite`, `inv_10_dual_tier_tofu_anti_downgrade_and_distinct_status` |
| **INV-11** | No `pending-dns` or unverified claim can be registered or gossiped to lock out a legitimate DNS domain owner. | Domain squatter | `inv_11_no_pending_dns_lockout` |
| **INV-12** | `MembershipAttestation` validity is strictly `<= 72h`, stapled inside the envelope, and checked on every inbound message against current time (no infinite cache bypass for fired employees). | Terminated employee holding old keys | `inv_12_fired_employee_attestation_rejected` |
| **INV-13** | Model B (`archive_required`) Org Archive Gateway fails closed on missing `ArchiveProof`, random escrow bytes, mismatched `CEK` (Salamander attack), or wrong target domain, and writes a valid hash-chained WORM record before accepting. | Malicious sender attempting to bypass archive | `inv_13_model_b_archive_gateway_fail_closed` |
| **INV-14** | Feldman VSS over Ristretto255 detects any tampered guardian share via public commitment verification, and `fsmp-admin` writes only Argon2id-encrypted vaults and separate per-guardian share files. | Corrupt/malicious guardian or disk theft | `inv_14_feldman_vss_detects_tamper_and_no_plaintext` |

## Operational Resilience, Storage & Boundary Hygiene (`inv_15_to_20_ops.rs`)

| ID | Invariant Statement | Attacker Model | Adversarial Test |
| :--- | :--- | :--- | :--- |
| **INV-15** | Strict split-plane: `fsmp-dropbox` accepts deposits and OTKs for opaque `mailbox_id` with zero Directory access, zero email knowledge, and zero deadlock regardless of network size. | Network scale / cross-plane coupling | `inv_15_split_plane_dropbox_independent` |
| **INV-16** | `pass` lane and `pow` lane maintain isolated storage quotas; flooding Argon2id PoW frames cannot evict `pass` lane frames. | Botnet flooding PoW lane | `inv_16_isolated_pass_vs_pow_quotas` |
| **INV-17** | `SsrfPolicy` blocks loopback (unless explicitly enabled in test), RFC 1918 private, link-local/metadata (`169.254.169.254`), and disables HTTP redirects. | Malicious QR card / OHTTP target | `inv_17_ssrf_and_redirect_blocked` |
| **INV-18** | Strict `.fsmp.alt` RFC 9476 parsing rejects bare `.fsmp`, legacy 20-bit `open` domains, `.com`/SMTP addresses, and reserved TLDs; local SMTP immediately returns `550` on non-`.fsmp.alt` recipients. | User typo / downgrade to plaintext SMTP | `inv_18_strict_alt_grammar_and_smtp_550` |
| **INV-19** | `fsmp-vault` stores secrets and message bodies encrypted at rest (no plaintext leaks on disk) and assigns strictly monotonic persistent IMAP UIDs that never shift on delete. | Local disk dump / MUA cache corruption | `inv_19_encrypted_vault_and_stable_imap_uids` |
| **INV-20** | Server-side rate limiter keys buckets via `HMAC-BLAKE3(FSMP_IP_HMAC_SECRET, ip)` with zero raw IP persistence, and Dropbox enforces uniform 14-day TTL ignoring client-requested TTL headers. | Log subpoena / TTL fingerprinting | `inv_20_hmac_rate_limit_and_uniform_ttl` |
| **INV-21** | Dropbox owner APIs (`upload_otks`, `poll_frames`, `ack_frame`) bind action, mailbox, extra digest, and `timestamp_s`, rejecting replayed signatures older than 300s skew with `401`. | Replay attacker | `inv_21_dropbox_replay_timestamp_rejected` |
| **INV-22** | `fsmp-ohttp` enforces HMAC IP rate limiting (`429`), `open_provider` requires `register_sig` signed by `user_root_pk`, and `/v1/devices/update` requires `sig_by_user_root` and records KT entries. | DoS abuser / hijacker | `inv_22_ohttp_rate_limit_and_signed_open_register` |
