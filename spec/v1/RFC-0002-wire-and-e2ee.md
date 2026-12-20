# RFC-0002 — Wire Format (`FSM1` 4096 B) & Post-Quantum E2EE

**Status:** Draft Standard (`0.10.0`)  
**Scope:** X-Wing hybrid KEM, key-committing `FSM1` frame layout, masked key selector, per-device OTKs, Sealed Sender, opt-in receipts, and PADMÉ attachment blobs.

## 1. X-Wing Hybrid KEM

FSMP v1.0 uses IETF CFRG `X-Wing` (`ML-KEM-768` + `X25519`):

- Label: `XWING_LABEL = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c]` (`\./\^` — exact ASCII bytes `"\.//^\\"`).
- `pk_M` (`1184 B`) + `pk_X` (`32 B`) = `1216 B` public key.
- `ct_M` (`1088 B`) + `ct_X` (`32 B`) = `1120 B` ciphertext.
- `ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || XWING_LABEL)`.
- Implementations MUST reject an all-zero `ss_X` in constant time (`subtle::ConstantTimeEq`) to prevent low-order Curve25519 attacks.

## 2. Exact `4096 B` Key-Committing `FSM1` Frame Layout

Every transport frame—whether mail, control update, opt-in receipt, or cover traffic—is **exactly 4096 bytes**. No plaintext TTL, frame kind, sender identity, or unmasked prekey hint appears in the outer header.

| Offset | Length | Field | Description |
| ---: | ---: | :--- | :--- |
| `0` | `4` | `magic` | ASCII `b"FSM1"` |
| `4` | `32` | `mailbox_id` | Opaque routing identifier (`BLAKE3::derive_key("FSMP-V1-MAILBOX-ID", device_xwing_pk)`) |
| `36` | `1120` | `ephem_ct` | `ml_kem_ct[1088] \|\| ephem_x25519_pk[32]` |
| `1156` | `8` | `masked_key_selector` | `key_selector_le ^ BLAKE3::derive_key("FSMP-V1-KEYSEL", X25519(ephem_sk, target_spk_pk))[0..8]` |
| `1164` | `24` | `cek_nonce` | Random CSPRNG XChaCha20 nonce |
| `1188` | `32` | `key_commit` | `BLAKE3::derive_key("FSMP-V1-PAYLOAD-COMMIT", CEK)` |
| `1220` | `48` | `wrapped_cek` | `XChaCha20-Poly1305(xwing_ss, cek_nonce, CEK[32], AAD = frame[0..1220])` |
| `1268` | `24` | `payload_nonce` | Random CSPRNG XChaCha20 nonce |
| `1292` | `2804` | `payload_ct` | `XChaCha20-Poly1305(payload_key, payload_nonce, padded_inner[2788], AAD = b"FSM1-PAYLOAD" \|\| mailbox_id \|\| key_commit \|\| payload_nonce)` |

**Total:** `4 + 32 + 1120 + 8 + 24 + 32 + 48 + 24 + 2804 = 4096 B`.

### Cryptographic Key Derivation

- `payload_key = BLAKE3::derive_key("FSMP-V1-PAYLOAD-ENC", CEK)`
- `key_commit = BLAKE3::derive_key("FSMP-V1-PAYLOAD-COMMIT", CEK)`
- `key_commit` binds the `CEK` to `payload_ct` **and** authenticates the exact same `CEK` for Model B `ArchiveProof` verification (prevents Salamander / multi-key partitioning attacks).

### Masked Key Selector (Zero Prekey Leak)

- `key_selector == 0`: indicates the device's signed prekey (`SPK`) was used (fallback when OTKs are temporarily exhausted).
- `key_selector > 0`: indicates the specific single-use `otk_id` used.
- The selector is XOR-masked with `BLAKE3::derive_key("FSMP-V1-KEYSEL", X25519(ephem_x25519_sk, target_spk_x25519_pk))[0..8]`. Only the recipient possessing `target_spk_x25519_sk` can unmask it; observers and relays cannot distinguish `SPK` vs `OTK` vs random cover traffic.
- Cover frames use random `ephem_ct`, random `masked_key_selector`, random nonces, random `key_commit`, random `wrapped_cek`, and random `payload_ct`—statistically indistinguishable from real frames.

## 3. Inner Envelope Format (`2788 B` Padded)

`padded_inner` is encoded as:

```text
len_u16_le[2] || canonical_cbor(InnerEnvelope)[len] || zero_padding[2786 - len]
```

`InnerEnvelope` includes:
- `version`: `1`
- `msg_id`: 16-byte random UUID/ID
- `kind`: `Mail | Control | OptInReceipt`
- `auth_mode`: `SignedNonRepudiable | Deniable2DH`
- `sender_address`: exact `.fsmp.alt` address
- `sender_device_id`: 16-byte device identifier
- `sender_device_grant`: signed `DeviceGrant`
- `sender_membership`: optional stapled `MembershipAttestation` (`<= 72h`, mandatory for `org_only` domains)
- `auth_proof`:
  - `SignedNonRepudiable`: Ed25519 signature by `K_dev_sign` over `BLAKE3("FSMP-V1-INNER-DIGEST" || canonical_cbor_without_proof)`.
  - `Deniable2DH`: BLAKE3 MAC keyed with `X25519(sender_dev_x25519_sk, recipient_spk_x25519_pk)` over the same canonical digest.
- `headers`: `to: Vec<String>`, `cc: Vec<String>`, `subject: String`, `in_reply_to: Option<String>`, `references: Vec<String>`, `sent_at_s: u64`.
- `body`: `text_plain: String`, `text_html: Option<String>` (sanitized on render).
- `attachments`: `Vec<AttachmentRef>` (`blob_id`, `filename`, `mime_type`, `plain_size`, `total_chunks`, `content_key`).
- `receipt_requested`: `bool` (MUST default to `false`; receipts are **never** emitted automatically without explicit user opt-in).
- `reply_pass_token`: optional single-use `BlindPass` token reserved strictly for user replies (never burned by automatic receipts).

## 4. Per-Device Keys, Forward Secrecy & OTKs

- Every device generates its own `K_dev_sign` (Ed25519), `K_dev_spk` (X-Wing), and batch of single-use `K_dev_otk` (X-Wing, keyed by `u64` `otk_id`).
- Each device uploads its public OTKs to **exactly one authoritative Blind Dropbox** (atomic pop via SQLite transaction on `claim`). Two concurrent senders can never receive the same OTK.
- On opening a frame that unmasks `otk_id > 0`, the recipient **immediately deletes and zeroizes** that `K_dev_otk` secret key.
- **Forbidden:** Private OTK seeds, `K_dev_spk`, and `K_dev_sign` MUST NEVER be placed inside relay sync/CRDT frames or encrypted under any static `sync_key`.
- Multi-device history transfer occurs either via authenticated direct device-to-device transfer or an explicit user-managed encrypted backup vault completely separated from transport keys.

## 5. Attachment Chunks (`PADMÉ` 256 KiB)

- Attachment plaintext is encrypted into chunks of `CHUNK_PLAIN_SIZE = 256 * 1024` bytes (`PADMÉ` determines total padded length to hide exact file sizes).
- Each chunk is sealed with `XChaCha20-Poly1305` under a fresh per-attachment `content_key[32]` using:
  - `nonce = BLAKE3::derive_key("FSMP-V1-CHUNK-NONCE", content_key || chunk_index_le)[0..24]`
  - `AAD = b"FSM1-CHUNK" || blob_id[32] || msg_id[16] || chunk_index_le[4] || total_chunks_le[4]`
- Reordering, truncation, substitution, or cross-message replay of chunks fails AEAD verification immediately.
