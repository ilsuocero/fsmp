# RFC-0003: Multi-Device Synchronization via Encrypted Causal Merkle-DAG CRDT

- **Status:** Draft `v0.7.0`
- **License:** CC0 1.0 Universal (Public Domain)

## 1. Hiding Device Count & Authorized Device Governance

A user owning `K` devices MUST NOT leak `K` to external senders or relay queues:
- External senders encrypt toward the mailbox's shared identity / PQXDH prekeys derived deterministically or synchronized inside encrypted CRDT ops.
- **Master-Signed Device Registry:** The mailbox `MasterSeed` signs `DeviceGrant` (`AuthorizeDevice`) and `DeviceRevocation` (`RevokeDevice`) entries recorded inside the CRDT log. Authorized devices verify device signatures against non-revoked active grants and reject ops from unknown or revoked devices.

## 2. Encrypted `CRDT` Wire Node (`FrameKind::CrdtDelta = 0x04`)

State mutations synchronize via symmetric `XChaCha20-Poly1305` `FSMP02` frames (with encrypted `FrameKind` inside the AEAD plaintext and `40 B` header AAD) over `crdt_sync_tag = BLAKE3("FSMP-CRDT-TAG-v1" || self_sync_secret)`:

```text
EncryptedCrdtOp {
  op_id:      [u8; 32],           // BLAKE3(canonical_header || ciphertext)
  parents:    Vec<[u8; 32]>,      // Causal Merkle-DAG parent op_ids
  hlc:        HybridLogicalClock, // (wall_ms: u64, counter: u32, device_id: [u8; 8])
  epoch:      u64,
  ciphertext: Vec<u8>,            // XChaCha20-Poly1305 over CrdtMutation CBOR
  device_pk:  [u8; 32],
  device_sig: [u8; 64],           // Ed25519 signature by originating device
}
```

## 3. Deterministic Merge Semantics & PQXDH Prekey Sync

| Mailbox Concept | CRDT / State Mechanism | Conflict Rule |
| :--- | :--- | :--- |
| **Message Receipt** | `G-Set` keyed by `msg_id` | Idempotent insertion unless `msg_id` is in `shredded` tombstone set. |
| **Delivery Receipts** | Buffered / Attached Receipt | Attaches to message when present, or buffers in `pending_receipt` until `RecordMessage` arrives. |
| **Flags (`read`, `starred`)** | `LWW-Element-Register` | Highest `(wall_ms, counter, device_id)` HLC wins deterministically. |
| **Folders (`Inbox`, `Requests`, `Archive`, `Trash`, `Sent`)** | `LWW-Register` | Highest HLC wins; replies newer than `trash_hlc` resurface thread. |
| **Contact Trust** | `OR-Set` (`TrustContact`) | Promotes unknown senders out of `Requests` triage across all devices. |
| **Device Auth & PQXDH Prekeys** | `AuthorizeDevice` / `RevokeDevice` / `RegisterPrekeys` / `ConsumeOneTimePrekey` | Shares 96-byte device-namespaced prekey seeds cleanly and synchronizes one-time erasure across sibling devices. |

## 4. Cryptographic `Right-to-Shred`

When a user triggers `ShredMessage(msg_id)`:
1. All devices erase the plaintext body, subject, attachments, and per-message symmetric key from local storage.
2. A `ShredMessage` tombstone is broadcast to the CRDT DAG so late-arriving offline `RecordMessage` ops for `msg_id` are dropped immediately.

## 5. Future Extensions
- Continuous **OpenMLS (RFC 9420)** self-sync key ratcheting with post-compromise healing upon `RevokeDevice`.
- Collaborative rich-text draft CRDT (`Peritext` / `Loro`).
