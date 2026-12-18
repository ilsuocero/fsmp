# RFC-0002: `FSMP02` Wire Format, IETF `X-Wing` + PQXDH, Authenticated Relays & Blobs

- **Status:** Implemented in `v0.9.0` *(transport decoupling updated for RFC-0001 `mailbox_tag` HRW)*
- **Date:** 2026-12-18
- **License:** CC0 1.0 Universal (Public Domain)
- **Test Vectors:** [`tests/vectors/fsmp-v0.9-vectors.json`](../../tests/vectors/fsmp-v0.9-vectors.json) (`wireAndCrypto`)

---

## 1. Split-Plane Transport Architecture

Transport relays operate strictly on opaque 32-byte `mailbox_tag = BLAKE3("FSMP-MBOX-TAG-v1" || user_ed25519_pk)` and never hold plaintext email, `DomainKtLog` trust roots, or address books:

1. **Transport Rendezvous (`HRW("FSMP-TRANSPORT-v1" || mailbox_tag)`):** Clients rank active relays in distinct `/24` IPv4 (`/48` IPv6) subnets to compute the primary transport drop set (`R = 3`), or use out-of-band preferred relays negotiated inside E2E `ContactPass` messages.
2. **Direct-First & Live Cut-Through:** Senders try **Direct P2P HTTP Ingress (`:7790`) -> Zero-Disk Live Cut-Through (`GET /api/v1/relay/live/:tag`) -> Single-Relay Offline Parking (`POST /api/v1/relay/frame` `202`) + Delete-on-ACK (`POST /api/v1/relay/ack`)**.
3. **Blind Blob Plane:** Attachments (`<= 25 MiB` / `26,214,400` bytes raw per message) are padded via `PADMÉ`, encrypted into uniform **`262,144`-byte (`256 KiB`)** `XChaCha20-Poly1305` chunks (`nonce(24 B) || ct(262,104 B) || tag(16 B)`), bound with 26-byte AAD `"FSMP-BLOB-CHUNK-v2" || u32_be(chunk_index) || u32_be(total_chunks)`, and content-addressed by `BLAKE3(chunk)`.

---

## 2. Exact `4096`-Byte `FSMP02` Wire Frame

Relays **MUST** reject any frame whose byte length is not strictly `4096`:

| Offset | Size | Field | Description |
| :--- | :--- | :--- | :--- |
| `0..6` | `6 B` | `magic` | ASCII `"FSMP02"` *(covered by 40B AEAD AAD)* |
| `6..38` | `32 B` | `blinded_mailbox_tag` | `mailbox_tag` or CSPRNG decoy tag (`CoverTraffic`) *(AAD)* |
| `38..40` | `2 B` | `coarse_ttl_day` | Big-endian `u16` UTC day bucket *(AAD)* |
| `40..48` | `8 B` | `anti_spam_pow_nonce` | Big-endian `u64` nonce for `FSMP-STAMP-v2` |
| `48..80` | `32 B` | `blind_contact_pass` | Single-use Blind Pass token or `0x00 * 32` (`pow` lane) |
| `80..4096` | `4016 B` | `sealed_region` | Asymmetric/PQXDH (`Model A`/`Model B`) or Symmetric CRDT block |

`FrameKind` (`0x01` MailDirect, `0x02` BlobManifest, `0x03` DeliveryReceipt, `0x04` CrdtDelta, `0xFF` CoverTraffic) and `u16_be inner_len` live strictly inside encrypted AEAD plaintext (`plaintext[0]` and `plaintext[1..3]`).

### Asymmetric Sealed Region Layout (`[80..4096]`)
- `[80..112]` `ephem_x25519_pk` (`32 B`)
- `[112..1200]` `mlkem_ct` (`1088 B`, FIPS 203 `ML-KEM-768`)
- `[1200..1224]` `key_nonce` (`24 B`; bytes `[0..4] = BLAKE3("FSMP02-PKHINT-v1" || ephem_x25519_pk || recipient_x25519_pk)[0..4]`)
- `[1224..1272]` `wrapped_content_key` (`48 B` `XChaCha20-Poly1305` under `ss_xwing`, AAD `"FSMP02-KEYWRAP"`)
- `[1272..1296]` `content_nonce` (`24 B`)
- `[1296..4096]`:
  - **Model A:** `2800 B` ciphertext (`2781 B` max inner JSON), AAD = `frame[0..40]`.
  - **Model B:** `1608 B` ciphertext (`1589 B` max inner JSON), AAD = `frame[0..40] || BLAKE3(frame[2904..4096])`, followed by `1192 B` escrow block at `[2904..4096]`.

---

## 3. IETF `X-Wing` & PQXDH Prekeys

Asymmetric frames use IETF CFRG `X-Wing` (`ML-KEM-768 + X25519`):

```text
ss_xwing = SHA3_256(mlkem768_ss || x25519_ss || ephem_x25519_pk || recipient_x25519_pk || "\.//^\")
```

All-zero `X25519` contributory shared secrets **MUST** be rejected. Signed/one-time PQXDH prekeys are published under `FSMP-PREKEY-v1|<mailboxTagHex>|<prekeyId>|<kind>|<x25519PkHex>|<mlkem768PkHex>|<expiresAtMs>` and erased immediately on decryption.

---

## 4. Relay Authentication & Stamps (`FSMP-RELAY-AUTH-v2` / `FSMP-STAMP-v2`)

- **Queue Ownership Auth:** `passes/register`, `prekeys/publish`, `presence/heartbeat`, `relay/pull`, `relay/live`, `relay/ack`, and WebSocket `subscribe` require `Ed25519` signatures over `"FSMP-RELAY-AUTH-v2|{action}|{mailboxTagHex}|{tsMs}|{scope}"` matching `FSMP-MBOX-TAG-v1(pk)` and a registered claim within ±5 minutes.
- **Frame Micro-PoW (`FSMP-STAMP-v2`):** Cold-contact `pow` frames must satisfy leading-zero difficulty on `BLAKE3("FSMP-STAMP-v2" || frame[6..48] || BLAKE3(frame[80..4096]))`. Blind-pass attachment uploads satisfy `BLAKE3("FSMP-BLOB-STAMP-v1" || locator || u64_be(nonce))`.

---

## 5. Layer 2 Digest, Auth Modes & Delivery Receipts

Canonical signing/MAC digest `FSMP-ENVELOPE-DIGEST-v2` hashes length-prefixed envelope metadata, normalized sender/recipient `.fsmp` addresses, subject, body, all attachment descriptors (`plaintext_blake3`, `k_blob`), optional `SignedDeliveryReceipt` (`FSMP-DELIVERY-RECEIPT-v2`), optional `IdentityAttestation`, and `complianceAudited`:
- **`SignedNonRepudiable`:** `64 B` strict `Ed25519` signature over the digest.
- **`DeniableConfidential`:** `32 B` keyed `BLAKE3` MAC (`FSMP-DENIABLE-2DH-v2 || xwing_ss || static_x25519_dh || sender_x_pk || recip_x_pk`), checked with `verify_sender_claim_binding`.

---

## 6. Security Considerations

1. **No Mixnet Timing Protection in `v0.9.0`:** While frame size, `FrameKind`, and attachment chunk sizes are fixed, simultaneous ISP-level packet timing correlation between sender upload and recipient pickup remains visible to a Global Passive Adversary.
2. **Prekey Exhaustion / Replay:** Relays enforce single-use erasure when serving/consuming one-time prekeys; clients still verify `epoch` and `MailboxClaim` bindings so relay-injected prekeys cannot authenticate a spoofed sender.
3. **Chunk Reordering & Substitution:** Binding `chunk_index` and `total_chunks` into `FSMP-BLOB-CHUNK-v2` AEAD AAD and hashing decoded plaintext against `plaintext_blake3` inside the signed `AttachmentPointer` prevents chunk deletion, duplication, or reordering.

---

## 7. Future Work

- Pluggable multi-hop **Sphinx / Nym mixnet** routing and randomized batch mixing delays against GPAs.
- `libp2p` Kademlia DHT fallback relay/endpoint discovery.
- Post-quantum `ML-DSA-65` hybrid signatures for `FSMP-RELAY-AUTH` and `SignedNonRepudiable` envelopes.
