# RFC-0004 — Enterprise Compliance (Model B) & Offline Key Custody

**Status:** Draft Standard (`0.10.0`)  
**Scope:** Verifiable multi-recipient archive escrow (`ArchiveProof`), fail-closed Org Archive Gateway, hash-chained WORM audit logs, offline Argon2id vaults, and true Feldman VSS custody.

## 1. Transparent Compliance Policy Declaration

Organizations subject to legal retention obligations (e.g., government archives, financial regulation, eDiscovery) declare compliance openly in their DNSSEC-anchored `_fsmp.<fqdn>` TXT record:

- `compliance=model_a`: End-to-end pure zero-knowledge; no archive escrow allowed.
- `compliance=archive_required; ak=<archive_pk_hex>`: Every inbound and outbound frame for `@<fqdn>.fsmp.alt` MUST include a valid, cryptographically verifiable `ArchiveProof` sealed to `ak` (`K_archive`).

Senders see this declared policy before sending. There is no covert interception or hidden backdoor.

## 2. Verifiable `ArchiveProof` Layout (`1192 B`)

To eliminate the `v0.9` fake-escrow vulnerability (where a sender could stuff 1192 random bytes and still display "Compliance Audited"), `ArchiveProof` wraps the **exact same `CEK`** bound by `key_commit` inside the `FSM1` frame:

| Offset | Length | Field | Description |
| ---: | ---: | :--- | :--- |
| `0` | `1120` | `archive_ct` | X-Wing ciphertext encapsulated to `K_archive` |
| `1120` | `24` | `archive_nonce` | Random CSPRNG XChaCha20 nonce |
| `1144` | `48` | `archive_cek_box` | `XChaCha20-Poly1305(archive_xwing_ss, archive_nonce, CEK[32], AAD = b"FSM1-ARCHIVE" \|\| frame[0..1220])` |

**Total:** `1120 + 24 + 48 = 1192 B`.

Because `frame[0..1220]` includes `key_commit = BLAKE3::derive_key("FSMP-V1-PAYLOAD-COMMIT", CEK)` and `payload_ct` is authenticated under `BLAKE3::derive_key("FSMP-V1-PAYLOAD-ENC", CEK)` with `key_commit` in its AAD, the sender **cannot** supply a random or mismatched `CEK` to the archive gateway without failing decryption.

## 3. Fail-Closed Org Archive Gateway

When `fsmp-dropbox` runs in `archive_gateway` mode for a `compliance=archive_required` domain:

1. Reject any `POST /v1/frames` deposit missing `ArchiveProof` (`400 Bad Request`).
2. Decapsulate `archive_ct` with `K_archive_sk` and open `archive_cek_box` using `AAD = b"FSM1-ARCHIVE" || frame[0..1220]`.
3. Recompute `BLAKE3::derive_key("FSMP-V1-PAYLOAD-COMMIT", CEK)` and assert constant-time equality with `frame[1188..1220]`.
4. Derive `payload_key` and AEAD-decrypt `frame[1292..4096]` using `AAD = b"FSM1-PAYLOAD" || mailbox_id || key_commit || payload_nonce`.
5. Decode `InnerEnvelope` and verify that the target org domain matches the gateway's configured `archive_fqdn` (either in `headers.to`/`headers.cc` for inbound or `sender_address` for outbound).
6. Append a signed, hash-chained `WormArchiveRecord`:
   - `record_hash = BLAKE3(prev_hash || seq_le || frame_hash || key_commit || archived_at_s || envelope_digest)`
   - Signed by the gateway's archive signing key.
7. **Only after steps 1–6 succeed** store the `4096 B` frame in the recipient's dropbox queue.

Any failure at steps 1–6 rejects the deposit immediately (fail-closed) and stores nothing.

## 4. Offline Root Key Custody (No DMZ JS)

- Organization root keys (`K_domain`) and archive keys (`K_archive`) MUST be generated and managed offline using the `fsmp-admin` CLI—**never** inside browser JavaScript served by a public relay or DMZ web portal.
- All vault files written by `fsmp-admin` are encrypted with `Argon2id` (`m=65536 KiB, t=3, p=1` minimum) + `XChaCha20-Poly1305`, atomic rename, mode `0600`.

## 5. True Feldman VSS Over Ristretto255

Replacing the broken unkeyed-hash "VSS" of `v0.9`:

- A 32-byte secret seed `S` is split into two exact 128-bit scalars `s_lo = S[0..16]`, `s_hi = S[16..32]` (both strictly `< L`, the Ristretto255 group order).
- For threshold `t` and total guardians `n` (`2 <= t <= n <= 16`), sample random polynomials $f_{\text{lo}}(x), f_{\text{hi}}(x)$ of degree `t - 1` with constant terms `s_lo`, `s_hi`.
- Publish commitments $C_{\text{lo}, j} = a_{\text{lo}, j} \cdot B$ and $C_{\text{hi}, j} = a_{\text{hi}, j} \cdot B$ for $j = 0 \dots t-1$.
- Every guardian $i \in \{1 \dots n\}$ verifies their share $(y_{\text{lo}, i}, y_{\text{hi}, i})$ independently via:
  $$y_{\text{lo}, i} \cdot B \stackrel{?}{=} \sum_{j=0}^{t-1} i^j \cdot C_{\text{lo}, j}$$
  (and identically for `hi`).
- `fsmp-admin split-vss` writes **one separately encrypted file per guardian** (mode `0600`), never a combined plaintext JSON containing all shares.

## 6. Encrypted Endpoint Storage

`fsmp-vault` encrypts all local account keys, device secrets, pinned anchors, and stored email bodies/subjects under a vault master key derived via Argon2id (or wrapped by OS Keychain / Android Keystore on platform shells). Plaintext `accounts.json` and `mailbox.json` are forbidden.
