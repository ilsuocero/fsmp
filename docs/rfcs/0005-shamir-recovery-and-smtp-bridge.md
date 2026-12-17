# RFC-0005: Unified `Argon2id` Backups, Shamir Recovery & Legacy SMTP Boundary

- **Status:** Draft `v0.7.0`
- **License:** CC0 1.0 Universal (Public Domain)

## 1. Hardened Certificate Backups (`fsmp-encrypted-cert-v2`)

Both personal `.fsmpid` and organizational `.fsmp-org` archives enforce a minimum `16`-character passphrase (`MIN_CERT_PASSPHRASE_CHARS = 16`) and derive their 256-bit wrapping key via **`Argon2id`** (`m = 19456 KiB`, `t = 2`, `p = 1`) over a random 16-byte salt, sealing the JSON seed payload with `XChaCha20-Poly1305` authenticated with AAD `"FSMP-CERT-v2|<certKind>|<hint>"`. Legacy `fsmp-encrypted-cert-v1` backups (`BLAKE3-iter-65536`) remain readable for one-way migration.

## 2. Unified `M`-of-`N` Shamir Secret Sharing (`fsmp-shamir-share-v2`)

Both personal mailboxes (`p:`), organizational mailboxes (`o:`), and org root keys (`org-root`) share the unified `SovereignShamirShareFile` envelope (`GF(2^8)`, AES irreducible polynomial `0x11b`):
- A 32-byte seed is split into `N` shares (`3-of-5` default), each carrying:
  - `scope` (`"personal"` | `"org-mailbox"` | `"org-root"`) & `target` (`address` or `org`)
  - `shareIndex` (`1..=N`), `threshold` (`M`), `total` (`N`)
  - `commitment` (`BLAKE3("FSMP-VSS-v1" || secret)`)
  - `shareMac` (`BLAKE3("FSMP-SHARE-v1" || commitment || share_index || share_bytes)`)
- During reconstruction from any `M` matching shares, Lagrange interpolation recovers the 32-byte seed and verifies `commitment` deterministically. Legacy `fsmp-personal-usb-recovery-v1` and `fsmp-org-shamir-share-v1` files remain readable on import.

## 3. Authenticated Local Bridge Boundary (`fsmpd`)

In `v0.7.0`, local MUAs (Thunderbird Desktop & Android / K-9 Mail) interact over loopback `127.0.0.1:1143` (`IMAP`) and `127.0.0.1:1025` (`SMTP`) with mandatory per-account CSPRNG passwords and `MAIL FROM` ownership enforcement. Non-`.fsmp` recipients currently return an explicit SMTP boundary error on the local bridge until a dedicated federated SMTP gateway is enabled.

## 4. Future Extensions: Bidirectional Legacy `SMTP` Gateway
When deployed as an explicit federated gateway node:
- **Outbound (`FSMP -> SMTP`):** Strip CRDT/HLC metadata, emit RFC 5322 MIME with **DKIM**, **SPF/DMARC**, and **DANE / MTA-STS**.
- **Inbound (`SMTP -> FSMP`):** Verify `SPF + DKIM + DMARC`, sanitize HTML tracking pixels/scripts, encapsulate into `FSMP02` `X-Wing` frames, and render a mandatory **amber trust-downgrade indicator** on bridged messages.
