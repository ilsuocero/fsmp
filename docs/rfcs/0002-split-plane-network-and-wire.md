# RFC-0002: `FSMP02` Wire Format, IETF `X-Wing` + PQXDH, Authenticated Relays & Blobs

- **Status:** Draft `v0.7.0`
- **License:** CC0 1.0 Universal (Public Domain)

## 1. Delivery Architecture (`v0.7.0`)

1. **Discovery & Prekey Plane:** `16-bit` prefix bucket lookups + RFC 6962 Key Transparency verification + PQXDH signed rotating & one-time prekey bundles (`POST /api/v1/prekeys/publish`, `GET /api/v1/prekeys/fetch/:tag`).
2. **Direct-First & Live Cut-Through Plane:** Senders inspect peer presence and prefer:
   - **Direct P2P HTTP Ingress (`:7790`)** when the recipient advertises a reachable `directEndpoint`,
   - **Zero-Disk Live Cut-Through (`/api/v1/relay/live/:tag`)** when an active authenticated recipient long-poll connection is open on the relay,
   - **Single-Relay Offline Parking + Delete-on-ACK** (`SQLite WAL` queue deleted immediately upon `POST /api/v1/relay/ack` after real decryption).
3. **Blind Blob Plane:** Attachments are padded via `PADMÉ` and split into uniform **`262,144`-byte (`256 KiB`)** `XChaCha20-Poly1305` chunks bound with per-chunk 22-byte AAD (`"FSMP-BLOB-CHUNK-v2" || u32_be chunk_index`), stored content-addressed by `BLAKE3(chunk)`. Raw binary attachments per message MUST NOT exceed **`25 MiB` (`26,214,400` bytes)**.

## 2. Exact `4096`-Byte `FSMP02` Wire Frame

Relays MUST reject any frame whose byte length is not strictly `4096`:

| Offset | Size | Field | Description |
| :--- | :--- | :--- | :--- |
| `0` | `6 B` | `magic` | ASCII `"FSMP02"` *(covered by 40B AEAD AAD)* |
| `6` | `32 B` | `blinded_mailbox_tag` | Opaque routing tag or CSPRNG decoy tag for cover traffic *(AAD)* |
| `38` | `2 B` | `coarse_ttl_day` | Big-endian `u16` UTC day bucket *(AAD)* |
| `40` | `8 B` | `anti_spam_pow_nonce` | Big-endian `u64` `FSMP-STAMP-v1` PoW nonce |
| `48` | `32 B` | `blind_contact_pass` | Single-use Blind Pass token or `0x00 * 32` when using Micro-PoW |
| `80` | `4016 B` | `sealed_region` | Asymmetric/PQXDH or Symmetric CRDT encrypted block |

`FrameKind` (`0x01` MailDirect, `0x02` BlobManifest, `0x03` DeliveryReceipt, `0x04` CrdtDelta, `0xFF` CoverTraffic) and `u16_be inner_len` live strictly inside encrypted AEAD plaintext (`plaintext[0]` and `plaintext[1..3]`), never in the cleartext header. Cover traffic (`0xFF`) is sealed to an ephemeral decoy `X-Wing` key under a random decoy tag and is computationally indistinguishable from real correspondence.

## 3. IETF `X-Wing` & PQXDH Key Encapsulation

Asymmetric `FSMP02` frames use IETF CFRG **`X-Wing` (`X25519 + ML-KEM-768`)** with `SHA3-256` and the 6-byte domain label `\.//^\`:

```text
ss_xwing = SHA3_256(mlkem768_ss || x25519_ss || ephem_x25519_pk || recipient_x25519_pk || "\.//^\")
```

All-zero `X25519` contributory shared secrets MUST be rejected. For forward secrecy, senders prefer fetching a single-use PQXDH one-time prekey (or signed rotating prekey fallback) via `GET /api/v1/prekeys/fetch/:tag`, embedding a 4-byte blinded hint `BLAKE3("FSMP02-PKHINT-v1" || recipient_x25519_pk || ephem_x25519_pk)[0..4]` inside `key_nonce[0..4]` (`[1200..1204]`) so recipients locate the matching prekey in `O(1)` time and erase one-time prekey secrets immediately after decryption.

## 4. Authenticated Relays (`FSMP-RELAY-AUTH-v2`), Anti-Spam & `Requests` Triage

- **Queue Ownership Auth:** `POST /api/v1/passes/register`, `POST /api/v1/prekeys/publish`, `POST /api/v1/presence/heartbeat`, `GET /api/v1/relay/pull/:tag`, `GET /api/v1/relay/live/:tag`, `POST /api/v1/relay/ack`, and WebSocket `subscribe` MUST present a valid `Ed25519` signature over `"FSMP-RELAY-AUTH-v2|{action}|{tag}|{ts_ms}|{scope}"` within the replay window.
- **Lane Isolation:** Relays separate `priority` frames (admitted with registered single-use Blind Passes) from `pow` cold-contact frames (`BLAKE3("FSMP-STAMP-v1" || frame[0..48] || BLAKE3(frame[80..4096]))`). Unknown senders are quarantined on the recipient client under `Folder::Requests`.

## 5. Layer 2 Content Digest, Auth Modes & Delivery Receipts

Senders compute canonical length-prefixed `FSMP-ENVELOPE-DIGEST-v2` covering metadata, body, `attachments` (including `k_blob` and `plaintext_blake3`), optional `delivery_receipt`, optional `identity_attestation`, and compliance flags:
- `SignedNonRepudiable` (default; with silent legacy auth-mode wire compatibility): `64`-byte `Ed25519` signature over `digest`.
- `DeniableConfidential` (opt-in): `32`-byte keyed `BLAKE3` MAC (`FSMP-DENIABLE-2DH-v2`) mixing `(ephem_x25519 * recv_x25519)` and `(sender_x25519 * recv_x25519)`, verified alongside `verify_sender_claim_binding`.
- `SignedDeliveryReceipt`: When requested, signed solely by the recipient bridge upon real AEAD decryption.

## 6. Future Extensions
- Pluggable multi-hop **Sphinx / Nym mixnet** routing and randomized batch mixing delays.
- Post-quantum `ML-DSA` hybrid relay & envelope signatures.
