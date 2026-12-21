# FSMP Mailbox Workflows (`v0.11.0`)

Lifecycle across **FSMP Mail** (Desktop Tauri v2 + Android APK) and external mail clients connected to the local multi-account loopback bridge (**Thunderbird**, **Apple Mail**, **K-9 Mail**, **Evolution**).

---

## 1. Choosing an Account Type

| Type | Address Format | Best For | Key Custody |
| :--- | :--- | :--- | :--- |
| **Public Node (`open_provider`)** | `alice@example.org.fsmp.alt` | Personal email on a community node | User-sovereign (`user_root` stays on user device; server stores **zero** plaintext emails) |
| **Organization (`org_only`)** | `john.doe@acme.com.fsmp.alt` | Companies, institutions, teams | Invite-only; `<= 72h` auto-renewing membership attestation |
| **Self-Certifying** | `alice@example.<key_id>.key.fsmp.alt` | Zero-DNS peer-to-peer privacy | Exchanged strictly via signed QR `ContactCard` |

---

## 2. Asynchronous Encrypted Outbox & 25 MiB Attachments
- Clicking **Send** validates recipients (strictly `.fsmp.alt`), saves the encrypted job in local `Outbox`, and **frees the UI immediately**.
- In the background, `fsmp-bridge` resolves DNS/DoH + KT + Witness quorum, discovers live PoW parameters from the recipient's `fsmp-dropbox` `/v1/health` (`4096 KiB, t=1, bits=6` default), splits attachments up to **25 MiB** into PADMÉ-padded encrypted chunks, seals `4096 B` `FSM1` frames with `X-Wing` (`X25519 + ML-KEM-768`), and submits via OHTTP.
- On delivery, the message moves automatically from **Outbox → Sent**. On failure, a red banner displays the error reason with **Retry** and **Edit** buttons.

---

## 3. Bidirectional Desktop ↔ Phone QR Pairing
1. **Adding a Desktop account onto Phone:** Desktop generates an encrypted pairing QR; scan it on Phone to transfer the device grant securely via ephemeral X-Wing + Blind Dropbox blob.
2. **Adding a Phone account onto Desktop:** Desktop always emits the pairing QR (`PendingReceiveSession`), Phone scans it, verifies the 6-digit PIN, and sends the encrypted account bundle back to Desktop.

---

## 4. Sovereign Account Backups (Public & Self-Certifying)
From **FSMP Mail → Backup & Recovery**, export either:
1. **Password-Protected File (`fsmp-backup-password-v1`):** Single JSON file encrypted with `Argon2id` + `XChaCha20-Poly1305` (minimum 8-char password; recommended 16+).
2. **5 Passwordless Shamir Files (`3-of-5` Feldman VSS):** Split across 5 locations (USB stick, cloud, trusted friend, safe, etc.); **any 3 valid shares** recover your account without a password.

---

## 5. Multi-Account Loopback Bridge (`127.0.0.1`)
- **IMAP4rev1 (`127.0.0.1:1143`):** Supports `IDLE` live push, `MOVE`, `COPY`, `APPEND`, `UID EXPUNGE`, `NAMESPACE`, `ID`, `AUTHENTICATE PLAIN`, `BODY.PEEK[]`, `HEADER.FIELDS (...)`, and MIME attachment rendering from the encrypted local cache.
- **SMTP (`127.0.0.1:1025`):** Supports `AUTH PLAIN` (1/2-step), `AUTH LOGIN`, `RSET`, dot-unstuffing, full MIME `multipart/mixed` + `multipart/alternative` + RFC 2047 UTF-8 parsing, and async Outbox delivery. Non-`.fsmp.alt` recipients are rejected immediately with `550 5.1.1`.
- **Multiple accounts** coexist simultaneously on ports `1143`/`1025`, isolated by their full `.fsmp.alt` username and per-account CSPRNG local password (shown in **FSMP Mail → Settings → Thunderbird / K-9 Mail Loopback Bridge**).
