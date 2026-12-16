# RFC-0002: Split-Plane Network, `FSMP01` 4096-Byte Wire Format & Anti-Spam

- **Status:** Draft `v0.1`
- **License:** CC0 1.0 Universal (Public Domain)

## 1. Split-Plane Network Model

1. **Discovery Plane:** `libp2p` Kademlia DHT / Ledger Seed nodes queried by **`16-bit` prefix buckets** (`GET /api/v1/ledger/bucket/:prefix4hex` where `prefix4hex` is the first 2 bytes of `BLAKE3(canonical_address)`). Clients download the entire bucket and filter locally (`k`-anonymity against curious directory nodes).
2. **Transport Plane (`MixTransport`):** Pluggable Sphinx mixnet layer supporting both the public **Nym Mixnet** and **Sovereign Sphinx Mixnodes**, carrying fixed `4096`-byte `FSMP01` frames and Poisson cover traffic (`frame_kind = 0xFF`).
3. **Blind Blob Plane:** Attachments and long payloads are padded via `PADMÉ` and split into uniform **`262,144`-byte (`256 KiB`)** `XChaCha20-Poly1305` chunks (`24B` nonce + `262104B` padded data + `16B` MAC), stored content-addressed by `BLAKE3(chunk)`. A single message's raw binary attachments MUST NOT exceed **`25 MiB` (`26,214,400` bytes = `100` chunks of `256 KiB`, ~`35 MiB` Base64 MIME stream)** to protect blind Zero-Knowledge relays from ring-buffer exhaustion.

## 2. Exact `4096`-Byte `FSMP01` Wire Frame

Relays MUST reject any frame whose byte length is not strictly `4096`:

| Offset | Size | Field | Description |
| :--- | :--- | :--- | :--- |
| `0` | `6 B` | `magic` | ASCII `"FSMP01"` |
| `6` | `1 B` | `frame_kind` | `0x01` Mail, `0x02` Blob Manifest, `0x03` SURB Ack, `0x04` CRDT Op, `0xFF` Cover Traffic |
| `7` | `32 B` | `blinded_mailbox_tag` | Opaque routing queue tag |
| `39` | `2 B` | `coarse_ttl_day` | Big-endian `u16` UTC day bucket (quantized to 24h windows) |
| `41` | `8 B` | `anti_spam_pow_nonce` | Big-endian `u64` PoW nonce |
| `49` | `32 B` | `blind_contact_pass` | Single-use Blind Pass token or `0x00 * 32` when using Micro-PoW |
| `81` | `4015 B` | `sealed_payload` | `u16_be inner_len` + `X-Wing` / `XChaCha20-Poly1305` payload + CSPRNG random padding |

## 3. Zero-Knowledge Anti-Spam Admission

A relay MUST accept a `4096`-byte frame if and only if at least one of the following holds:
1. **Micro-PoW Stamp:** `BLAKE3("FSMP-STAMP-v1" || frame[6..49] || BLAKE3(frame[81..4096]))` has at least `stamp_pow_bits` leading zero bits (`12` in testnets, `18` in production).
2. **Single-Use Blind Contact Pass:** `blind_contact_pass != 0x00*32` and `BLAKE3(blind_contact_pass)` matches an unspent commitment previously registered for `blinded_mailbox_tag`. Upon acceptance, the commitment is permanently burned in the nullifier set.

Cover traffic (`0xFF`) passes the exact same admission check and is discarded silently by the relay so passive observers cannot distinguish cover traffic from real correspondence.

## 4. Layer 2 Sealed-Sender & Post-Quantum Hybrid `X-Wing`

The `sealed_payload` encapsulates an ephemeral `X-Wing` ciphertext (`32 B` `X25519` ephemeral pk + `1088 B` `ML-KEM-768` ciphertext) deriving a 32-byte key via:

```text
shared_key = BLAKE3("FSMP-XWING-v1" || x25519_ss || mlkem768_ss || ephem_x25519_pk || mlkem_ct)
```

Inside the `SealedLayer2` compact binary layout:
- `[0]`: `flags` (`0x00` = Model A standard, `0x01` = includes 1192-byte Model B escrow wrap)
- `[1..33]`: `ephem_x25519_pk` (`32 B`)
- `[33..1121]`: `mlkem_ct` (`1088 B`, FIPS 203 ML-KEM-768)
- `[1121..1145]`: `encrypted_content_key_nonce` (`24 B`)
- `[1145..1193]`: `encrypted_content_key` (`48 B`, `XChaCha20-Poly1305` wrapping the 32-byte `content_key`)
- `[1193..1217]`: `content_nonce` (`24 B`)
- `[1217..1219]`: `ciphertext_len` (`u16` big-endian)
- `[1219..1219+ct_len]`: `ciphertext` (UTF-8 JSON `AuthenticatedEnvelope`)

Inside the `XChaCha20-Poly1305` JSON payload, the sender computes `digest = BLAKE3("FSMP-SIG-v1|" || msg_id || "|" || thread_id || "|" || sent_at_utc || "|" || sender_address || "|" || sender_ed25519_pk_hex || "|" || recipient_address || "|" || BLAKE3_hex(subject) || "|" || BLAKE3_hex(body_markdown) || "|" || ("1" | "0"))` and chooses:
- `SignedPecGrade` (default): `Ed25519` signature over `digest` (non-repudiable).
- `DeniableConfidential` (opt-in): `BLAKE3` keyed MAC using `shared_key` over `digest` (authentic to recipient, non-transferable to third parties).
