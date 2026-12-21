# Frequently Asked Questions (`FSMP v0.11.0`)

### 1. Why `.fsmp.alt` instead of `.fsmp`?
Under **IETF RFC 9476**, the `.alt` top-level domain is explicitly reserved for non-DNS alternate naming systems. Using `.fsmp.alt` guarantees zero future collision with ICANN gTLDs and ensures legacy SMTP clients fail closed instead of accidentally sending plaintext mail to an external server.

### 2. Why is `FSMP Domain Admin` a separate app from `FSMP Mail`?
Keeping administrative bearer tokens, offline `K_domain` vaults, and TOTP 2FA setup completely isolated from the daily mail client (`org.fsmp.admin` vs `org.fsmp.mail`) minimizes attack surface: an everyday mail user never sees admin controls, and `FSMP Mail` exposes zero `/api/admin/*` endpoints.

### 3. Can I manage a public `open_provider` node in `FSMP Domain Admin`?
**Yes — infrastructure only, never users.** On `open_provider` nodes, `FSMP Domain Admin` lets operators inspect zero-PII resource metrics (RAM, disk, SQLite DB size, KT tree size, queue depth, sanitized logs), run manual GC + `VACUUM`, and tune PoW / rate limits live. All user-facing admin endpoints (`/v1/invites/*`, `/v1/revoke`, `/v1/attest/*`) return **`403 Forbidden`** at the server, and no plaintext email addresses are stored in SQLite.

### 4. Does FSMP require DNSSEC?
**No.** When DNSSEC is enabled on a domain, senders get the strongest **`DNSSEC AD=1`** verification badge. Because several registrars charge extra or omit DNSSEC, FSMP gracefully supports domains without DNSSEC using **multi-DoH TOFU pinning**.

### 5. Why does `fsmp-directory` take ~1 second to respond after a restart?
On startup, `fsmp-directory` decrypts its encrypted domain vault using **Argon2id (64 MiB)** before binding `127.0.0.1:8101`. Always wait `sleep 2` after `systemctl restart fsmp-directory` before running a `curl` health check.

### 6. How can Thunderbird or third-party apps integrate FSMP?
1. **Today (zero changes to Thunderbird):** connect to the local multi-account loopback bridge (`127.0.0.1:1143` IMAP4rev1 with `IDLE`/`MOVE`/`MIME` + `127.0.0.1:1025` SMTP).
2. **Native Rust integration:** import the pure-Rust crate [`v1/crates/fsmp-client`](../v1/crates/fsmp-client/src/lib.rs).
3. **C/C++/Python/Swift/Kotlin integration:** link against `dist/sdk/libfsmp.so` / `libfsmp.a` using [`fsmp.h`](../v1/crates/fsmp-ffi/include/fsmp.h) or the UniFFI schema [`fsmp.udl`](../v1/crates/fsmp-ffi/src/fsmp.udl). See [docs/SDK_AND_INTEGRATION.md](SDK_AND_INTEGRATION.md).

### 7. Why is FSMP closed to legacy SMTP / DNS-MX?
Any SMTP bridge would have to decrypt mail, leak metadata (`From`, `To`, `Subject`, sizes), and reintroduce legacy spam/reputation attack surface. FSMP keeps a strict invariant: every message inside `.fsmp.alt` is guaranteed end-to-end post-quantum encrypted (`X-Wing` = `X25519 + ML-KEM-768` + `XChaCha20-Poly1305`). Run your legacy email account side-by-side inside Thunderbird or K-9 Mail.

### 8. Is Argon2id PoW enough to stop a botnet?
No — PoW (`4096 KiB, t=1, bits=6` default, tunable live via `FSMP Domain Admin`) raises spam cost above zero for cold contacts while keeping mobile sends fast. Primary DoS defense comes from **single-use Blind Passes** (isolated `pass` vs `pow` quota lanes), **HMAC-keyed IP rate limiting**, **14-day uniform TTL**, and **per-mailbox caps**.
