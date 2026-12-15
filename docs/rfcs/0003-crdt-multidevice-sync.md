# RFC-0003: Multi-Device Synchronization via Encrypted Causal Merkle-DAG CRDT

- **Status:** Draft `v0.1`
- **License:** CC0 1.0 Universal (Public Domain)

## 1. Hiding Device Count (`Self-Sync Group`)

A user owning `K` devices MUST NOT leak `K` to external senders or directory observers:
- All personal devices participate in a private **OpenMLS Self-Sync Group** derived from the user's master sync secret (or rotated on device revocation).
- The public `NameClaim` exposes only a single active `X-Wing` inbox public key (`K_inbox_epoch`), whose private decapsulation material is shared strictly among authorized devices.

## 2. Encrypted `CRDT` Wire Node (`frame_kind = 0x04`)

State mutations synchronize over direct P2P links or through the blind relay's `crdt_sync_tag = BLAKE3("FSMP-CRDT-TAG-v1" || self_sync_secret)` inside standard `4096`-byte `FSMP01` frames:

```text
EncryptedCrdtOp {
  op_id:      [u8; 32],         // BLAKE3(canonical_header || ciphertext)
  parents:    Vec<[u8; 32]>,    // Causal Merkle-DAG parent op_ids
  hlc:        HybridLogicalClock, // (wall_ms: u64, counter: u32, device_id: [u8; 8])
  epoch:      u64,
  ciphertext: Vec<u8>,          // XChaCha20-Poly1305 over CrdtMutation CBOR
  device_sig: [u8; 64],         // Ed25519 signature by originating device
}
```

## 3. Deterministic Merge Semantics

| Mailbox Concept | CRDT Type | Conflict Rule |
| :--- | :--- | :--- |
| **Message Receipt** | `G-Set` keyed by `msg_id` | Idempotent insertion unless `msg_id` is in `shredded` tombstone set. |
| **Flags (`read`, `starred`)** | `LWW-Element-Register` | Highest `(wall_ms, counter, device_id)` HLC wins deterministically. |
| **Labels / Tags** | Add-Wins `OR-Set` | Offline concurrent add & remove preserves add. |
| **Folders (`Inbox`, `Archive`, `Trash`)** | `LWW-Register` | Highest HLC wins; replies newer than `trash_hlc` resurface thread to `Inbox`. |
| **Drafts** | `Peritext` / `Loro` RGA | Character/block-level offline merge. |

## 4. Cryptographic `Right-to-Shred`

When a user triggers `ShredMessage(msg_id)`:
1. All devices erase the plaintext body, subject, attachments, and per-message symmetric key from local storage.
2. A `ShredMessage` op is broadcast to the CRDT DAG, marking `msg_id` as permanently shredded so late-arriving offline `ReceiveMessage` ops for the same `msg_id` are ignored and dropped immediately.
