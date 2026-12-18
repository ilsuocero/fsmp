# RFC-0005: `Argon2id` Backups, Shamir Recovery & Loopback Bridge Boundary

- **Status:** Partially Implemented in `v0.9.0` *(Argon2id backups, Shamir recovery, and localhost IMAP/SMTP bridge are Implemented; External Legacy SMTP/DKIM Gateway is Future Work)*
- **Date:** 2026-12-18
- **License:** CC0 1.0 Universal (Public Domain)
- **Test Vectors:** [`tests/vectors/fsmp-v0.9-vectors.json`](../../tests/vectors/fsmp-v0.9-vectors.json) (`wireAndCrypto.argon2id`, `encryptedCertV2`) and [`crates/fsmp-recovery`](../../crates/fsmp-recovery/src/lib.rs)

---

## 1. `Argon2id` Encrypted Vaults & Certificates (`fsmp-encrypted-cert-v2`)

`.fsmpid` exports, `.fsmp-vault` multi-account archives, and `.fsmp-org` admin vaults enforce at least 16 passphrase characters (`MIN_CERT_PASSPHRASE_CHARS = 16`), derive a 256-bit key via **`Argon2id`** (`m = 19456 KiB`, `t = 2`, `p = 1`) with a random 16-byte salt, and encrypt JSON payloads with `XChaCha20-Poly1305` authenticated under `"FSMP-CERT-v2|<certKind>|<hint>"`. Legacy `fsmp-encrypted-cert-v1` backups (`BLAKE3-iter-65536`) remain readable for one-way migration.

---

## 2. Unified `M`-of-`N` Shamir Secret Sharing (`fsmp-shamir-share-v2`)

Personal accounts and organizational root vaults use verifiable Shamir splitting over `GF(2^8)` (irreducible polynomial `0x11b`):
- Constraints: `threshold >= 2`, `threshold <= total`, unique share indices `1..=total`, matching `target` / `scope` metadata across combined shares.
- Commitments & MACs:
  - `commitment = BLAKE3("FSMP-VSS-v1" || secret32)`
  - `share_mac = BLAKE3("FSMP-SHARE-v1" || commitment || u8(index) || u8(threshold) || share_bytes)`
- Reconstruction verifies both per-share MACs and the recovered secret's `FSMP-VSS-v1` commitment before returning seed material. Legacy `.fsmp-usb-recovery` (`fsmp-personal-usb-recovery-v1`) and `fsmp-org-shamir-share-v1` formats remain supported on import.

---

## 3. Authenticated Loopback Bridge Boundary (`127.0.0.1`)

In `v0.9.0`, `fsmpd` exposes multi-account `IMAP4rev1` (`127.0.0.1:1143`) and `ESMTP` (`127.0.0.1:1025`) strictly on loopback using each account's native `.fsmp` address (`<local>@<domain>.fsmp`) 1:1 with a unique CSPRNG `localPassword`.
- SMTP enforces `MAIL FROM` ownership against the authenticated account (`550` on mismatch), rejects unauthenticated `MAIL FROM` (`530`), enforces the 25 MiB (`26,214,400 B`) attachment limit (`552` + local postmaster bounce), and rejects non-`.fsmp` external addresses (`550`).
- Both IMAP and SMTP strip `\r`, `\n`, and `\0` from rendered headers and sanitize filenames.

---

## 4. Security Considerations

1. **No Unencrypted Auto-Boot:** `fsmpd` refuses to boot without a valid 32-byte seed unless explicitly launched in `FSMP_ALLOW_EMPTY_BOOTSTRAP=1` onboarding mode, and writes local secret files `0600` (`0700` dirs) on Unix or AES-256-GCM wrapped via Android Keystore on mobile.
2. **Loopback HTTP & MUA Isolation:** Loopback bridge endpoints enforce per-account passwords, and `:7780` rejects unauthenticated requests (`401`), foreign `Host` headers (`403`), and cross-site `Origin`/`Sec-Fetch-Site` requests (`403`).

---

## 5. Future Work: Opt-In Legacy SMTP / DKIM Gateway

External federation with legacy `SMTP / IMAP / DNS-MX` domains is **not implemented** in `v0.9.0`. When built as an optional gateway node, it will:
- **Outbound (`FSMP -> SMTP`):** Strip CRDT metadata and sign RFC 5322 messages with **DKIM**, **SPF/DMARC**, and **DANE / MTA-STS**.
- **Inbound (`SMTP -> FSMP`):** Verify `SPF + DKIM + DMARC`, sanitize HTML, seal into `FSMP02`, and display an explicit trust-downgrade indicator for legacy-origin mail.
