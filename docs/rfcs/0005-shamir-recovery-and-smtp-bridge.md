# RFC-0005: Offline Shamir Recovery & Legacy SMTP Interoperability Bridge

- **Status:** Draft `v0.1`
- **License:** CC0 1.0 Universal (Public Domain)

## 1. Verifiable `M`-of-`N` Shamir Secret Sharing (`GF(2^8)`)

Both personal identity recovery (recommended `3-of-5`) and Model B corporate trustee recovery (`2-of-3` or `3-of-3`) use Shamir's Secret Sharing over `GF(2^8)` (AES irreducible polynomial `x^8 + x^4 + x^3 + x + 1` / `0x11b`):

- A 32-byte `secret` is split into `N` shares (`1 <= M <= N <= 255`), each tagged with:
  - `share_index` (`1..=N`)
  - `threshold` (`M`)
  - `commitment` (`BLAKE3("FSMP-VSS-v1" || secret)`)
  - `share_mac` (`BLAKE3("FSMP-SHARE-v1" || commitment || share_index || share_bytes)`)
- During offline reconstruction from any `M` shares, Lagrange interpolation at `x = 0` recovers the `32`-byte secret, which MUST match `commitment` before being accepted. Tampered or mixed-batch shares fail deterministically.
- From the recovered Master Seed, a personal client derives both `K_master` (identity & device revocation) and `K_vault_backup` (decryption of blind CRDT checkpoint snapshots).

## 2. Bidirectional Legacy `SMTP` Bridge

For interoperability with legacy email (`@gmail.com`, `@company.it`):
- **Outbound (`FSMP -> SMTP`):** The client routes a sealed message to an authorized `SMTP-Bridge` node, which strips all `FSMP` CRDT/HLC metadata, emits clean RFC 5322 MIME, signs with **DKIM**, aligns **SPF/DMARC**, and transmits over TLS with **DANE / MTA-STS**.
- **Inbound (`SMTP -> FSMP`):** The bridge verifies `SPF + DKIM + DMARC`, converts HTML into sanitized Markdown/text (stripping remote tracking pixels and scripts), immediately encapsulates the payload in `X-Wing` (`X25519 + ML-KEM-768`) toward the recipient's Key-Transparency-verified public key, applies `PADMÉ` padding, and injects the `4096`-byte frame into the `ZK-Relay`.
- **Mandatory Trust-Downgrade Indicator:** Clients MUST render a distinct **amber boundary warning** on any message that traversed legacy `SMTP`.
