# RFC-0003: Multi-Device Synchronization via Encrypted Causal Merkle-DAG CRDT

- **Status:** Implemented in `v0.9.0`
- **Date:** 2026-12-18
- **License:** CC0 1.0 Universal (Public Domain)
- **Test Vectors:** Multi-device unit/convergence coverage in [`crates/fsmp-crdt`](../../crates/fsmp-crdt/src/lib.rs) and E2E lab [`scripts/verify-lab.sh`](../../scripts/verify-lab.sh)

---

## 1. Hiding Device Count & Master-Signed Device Governance

An account's device count `K` **MUST NOT** leak to external senders:
- External senders encrypt to the mailbox's account-level identity / PQXDH keys.
- **Master-Signed Device Registry:** The mailbox `MasterSeed` signs `AuthorizeDevice` (`DeviceGrant`, with optional `expires_at_ms`) and `RevokeDevice` (`DeviceRevocation`) mutations inside the CRDT log. Authorized devices verify device signatures against active, unexpired grants and reject mutations signed by unauthorized or revoked devices.

---

## 2. Encrypted `CRDT` Wire Frame (`FrameKind::CrdtDelta = 0x04`)

State deltas synchronize across a user's authorized devices using symmetric `XChaCha20-Poly1305` `4096 B` `FSMP02` frames addressed to `crdt_sync_tag` derived from the account's `self_sync_secret` (`FSMP02-CRDT-FRAME` key derivation, `FrameKind` encrypted inside AEAD plaintext with `40 B` header AAD):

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

---

## 3. Deterministic Merge Semantics & PQXDH Prekey Sync

| State Element | CRDT Primitive | Merge / Conflict Rule |
| :--- | :--- | :--- |
| **Message Admission** | `G-Set` (`msg_id`) | Idempotent insert unless `msg_id` is in the `shredded` tombstone set. |
| **Delivery Receipts** | Buffered Receipt Map | Attaches `SignedDeliveryReceipt` immediately or buffers in `pending_receipt` until out-of-order `RecordMessage` arrives. |
| **Read / Starred Flags & Folders** | `LWW-Element-Register` | Highest `(wall_ms, counter, device_id)` HLC wins deterministically. |
| **Contact Trust** | `OR-Set` (`TrustContact`) | Promotes unknown senders from `Requests` triage to `Inbox` across devices. |
| **Device Auth & PQXDH Prekeys** | `AuthorizeDevice` / `RevokeDevice` / `RegisterPrekeys` / `ConsumeOneTimePrekey` | Syncs 96-byte device-namespaced prekey seeds and removes consumed one-time prekeys across sibling devices. |

---

## 4. Cryptographic `Right-to-Shred`

When a device issues `ShredMessage(msg_id)`:
1. It immediately scrubs local plaintext subject, body, attachment keys, and cached chunks for `msg_id`.
2. It appends a `ShredMessage` tombstone to the DAG so offline sibling devices drop retained message data on convergence and reject late-arriving `RecordMessage` ops.

---

## 5. Security Considerations

1. **Forward Secrecy on Revocation:** Removing a device via `RevokeDevice` stops future CRDT ops from that device key immediately, but historical CRDT ciphertexts already delivered to the compromised device remain readable to it until keys rotate (`epoch + 1`).
2. **Timestamp Skew Bounds:** HLC monotonic counters prevent rollback when wall clocks drift slightly, while master grant expiration compares against verified timestamps (`expires_at_ms`).

---

## 6. Future Work

- Continuous **OpenMLS (RFC 9420)** self-sync tree ratcheting for automatic post-compromise healing upon `RevokeDevice`.
- Collaborative rich-text draft CRDT (`Peritext` / `Loro`).
