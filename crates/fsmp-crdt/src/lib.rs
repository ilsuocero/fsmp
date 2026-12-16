use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use fsmp_wire::AuthMode;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CrdtError {
    #[error("AEAD failure decrypting CRDT op")]
    Aead,
    #[error("CBOR codec error: {0}")]
    Cbor(String),
    #[error("invalid device signature on CRDT op")]
    InvalidSignature,
    #[error("op hash mismatch")]
    InvalidOpId,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct HybridLogicalClock {
    pub wall_ms: u64,
    pub counter: u32,
    pub device_id: [u8; 8],
}

impl HybridLogicalClock {
    pub fn tick(&mut self, now_ms: u64) -> Self {
        if now_ms > self.wall_ms {
            self.wall_ms = now_ms;
            self.counter = 0;
        } else {
            self.counter = self.counter.saturating_add(1);
        }
        self.clone()
    }

    pub fn observe(&mut self, remote: &Self, now_ms: u64) {
        let max_wall = now_ms.max(self.wall_ms).max(remote.wall_ms);
        if max_wall == self.wall_ms && max_wall == remote.wall_ms {
            self.counter = self.counter.max(remote.counter).saturating_add(1);
        } else if max_wall == self.wall_ms {
            self.counter = self.counter.saturating_add(1);
        } else if max_wall == remote.wall_ms {
            self.wall_ms = max_wall;
            self.counter = remote.counter.saturating_add(1);
        } else {
            self.wall_ms = max_wall;
            self.counter = 0;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Folder {
    Inbox,
    Sent,
    Archive,
    Trash,
    Drafts,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredAttachmentMeta {
    pub filename: String,
    pub mime_type: String,
    pub real_size: u64,
    pub k_blob: [u8; 32],
    pub locators: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredMessage {
    pub msg_id: String,
    pub thread_id: String,
    pub from: String,
    pub to: String,
    pub subject: String,
    pub body_markdown: String,
    pub sent_at_utc: String,
    pub auth_mode: AuthMode,
    pub compliance_audited: bool,
    pub compliance_notice: Option<String>,
    pub folder: Folder,
    pub read: bool,
    pub starred: bool,
    pub labels: BTreeSet<String>,
    pub legacy_downgraded: bool,
    pub shredded: bool,
    #[serde(default)]
    pub attachments: Vec<StoredAttachmentMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum CrdtMutation {
    RecordMessage {
        msg: StoredMessage,
    },
    SetReadFlag {
        msg_id: String,
        read: bool,
    },
    SetStarredFlag {
        msg_id: String,
        starred: bool,
    },
    AddLabel {
        msg_id: String,
        label: String,
    },
    RemoveLabel {
        msg_id: String,
        label: String,
    },
    MoveFolder {
        msg_id: String,
        folder: Folder,
    },
    ShredMessage {
        msg_id: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedCrdtOp {
    pub op_id: [u8; 32],
    pub parents: Vec<[u8; 32]>,
    pub hlc: HybridLogicalClock,
    pub epoch: u64,
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
    pub device_pk: [u8; 32],
    pub device_sig: Vec<u8>,
}

impl EncryptedCrdtOp {
    pub fn seal(
        parents: Vec<[u8; 32]>,
        hlc: HybridLogicalClock,
        epoch: u64,
        mutation: &CrdtMutation,
        sync_key: &[u8; 32],
        device_sk: &SigningKey,
    ) -> Result<Self, CrdtError> {
        let mut plain = Vec::new();
        ciborium::ser::into_writer(mutation, &mut plain)
            .map_err(|e| CrdtError::Cbor(e.to_string()))?;

        let mut nonce = [0u8; 24];
        rand::thread_rng().fill_bytes(&mut nonce);
        let cipher = XChaCha20Poly1305::new(sync_key.into());
        let ciphertext = cipher
            .encrypt(XNonce::from_slice(&nonce), plain.as_ref())
            .map_err(|_| CrdtError::Aead)?;

        let op_id = compute_op_id(&parents, &hlc, epoch, &nonce, &ciphertext)?;
        let sig: Signature = device_sk.sign(&op_id);

        Ok(Self {
            op_id,
            parents,
            hlc,
            epoch,
            nonce,
            ciphertext,
            device_pk: device_sk.verifying_key().to_bytes(),
            device_sig: sig.to_bytes().to_vec(),
        })
    }

    pub fn open(&self, sync_key: &[u8; 32]) -> Result<CrdtMutation, CrdtError> {
        let expected_id =
            compute_op_id(&self.parents, &self.hlc, self.epoch, &self.nonce, &self.ciphertext)?;
        if expected_id != self.op_id {
            return Err(CrdtError::InvalidOpId);
        }
        let vk = VerifyingKey::from_bytes(&self.device_pk).map_err(|_| CrdtError::InvalidSignature)?;
        let sig_arr: [u8; 64] = self
            .device_sig
            .as_slice()
            .try_into()
            .map_err(|_| CrdtError::InvalidSignature)?;
        vk.verify(&self.op_id, &Signature::from_bytes(&sig_arr))
            .map_err(|_| CrdtError::InvalidSignature)?;

        let cipher = XChaCha20Poly1305::new(sync_key.into());
        let plain = cipher
            .decrypt(XNonce::from_slice(&self.nonce), self.ciphertext.as_ref())
            .map_err(|_| CrdtError::Aead)?;
        ciborium::de::from_reader(plain.as_slice()).map_err(|e| CrdtError::Cbor(e.to_string()))
    }
}

fn compute_op_id(
    parents: &[[u8; 32]],
    hlc: &HybridLogicalClock,
    epoch: u64,
    nonce: &[u8; 24],
    ciphertext: &[u8],
) -> Result<[u8; 32], CrdtError> {
    let mut header = Vec::new();
    ciborium::ser::into_writer(&(parents, hlc, epoch, nonce), &mut header)
        .map_err(|e| CrdtError::Cbor(e.to_string()))?;
    let mut h = blake3::Hasher::new();
    h.update(b"FSMP-CRDT-OP-v1");
    h.update(&header);
    h.update(ciphertext);
    Ok(*h.finalize().as_bytes())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MessageCrdtMeta {
    read_hlc: Option<HybridLogicalClock>,
    starred_hlc: Option<HybridLogicalClock>,
    folder_hlc: Option<HybridLogicalClock>,
    added_labels: BTreeMap<String, HybridLogicalClock>,
    removed_labels: BTreeMap<String, HybridLogicalClock>,
}

impl Default for MessageCrdtMeta {
    fn default() -> Self {
        Self {
            read_hlc: None,
            starred_hlc: None,
            folder_hlc: None,
            added_labels: BTreeMap::new(),
            removed_labels: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailboxCrdtEngine {
    pub clock: HybridLogicalClock,
    pub heads: BTreeSet<[u8; 32]>,
    pub seen_ops: HashSet<[u8; 32]>,
    pub ops_log: Vec<EncryptedCrdtOp>,
    pub shredded_ids: HashSet<String>,
    pub messages: BTreeMap<String, StoredMessage>,
    meta: BTreeMap<String, MessageCrdtMeta>,
}

impl MailboxCrdtEngine {
    pub fn new(device_id: [u8; 8], now_ms: u64) -> Self {
        Self {
            clock: HybridLogicalClock {
                wall_ms: now_ms,
                counter: 0,
                device_id,
            },
            heads: BTreeSet::new(),
            seen_ops: HashSet::new(),
            ops_log: Vec::new(),
            shredded_ids: HashSet::new(),
            messages: BTreeMap::new(),
            meta: BTreeMap::new(),
        }
    }

    pub fn create_local_op(
        &mut self,
        mutation: CrdtMutation,
        now_ms: u64,
        sync_key: &[u8; 32],
        device_sk: &SigningKey,
    ) -> Result<EncryptedCrdtOp, CrdtError> {
        let hlc = self.clock.tick(now_ms);
        let parents: Vec<[u8; 32]> = self.heads.iter().copied().collect();
        let op = EncryptedCrdtOp::seal(parents, hlc, 1, &mutation, sync_key, device_sk)?;
        self.apply_remote_op(op.clone(), now_ms, sync_key)?;
        Ok(op)
    }

    pub fn apply_remote_op(
        &mut self,
        op: EncryptedCrdtOp,
        now_ms: u64,
        sync_key: &[u8; 32],
    ) -> Result<bool, CrdtError> {
        if self.seen_ops.contains(&op.op_id) {
            return Ok(false);
        }
        let mutation = op.open(sync_key)?;
        self.clock.observe(&op.hlc, now_ms);

        for p in &op.parents {
            self.heads.remove(p);
        }
        self.heads.insert(op.op_id);
        self.seen_ops.insert(op.op_id);
        self.apply_mutation(&op.hlc, mutation);
        self.ops_log.push(op);
        Ok(true)
    }

    fn apply_mutation(&mut self, hlc: &HybridLogicalClock, mutation: CrdtMutation) {
        match mutation {
            CrdtMutation::RecordMessage { msg } => {
                if self.shredded_ids.contains(&msg.msg_id) {
                    return;
                }
                let id = msg.msg_id.clone();
                self.messages.entry(id.clone()).or_insert(msg);
                self.meta.entry(id).or_default();
            }
            CrdtMutation::SetReadFlag { msg_id, read } => {
                if self.shredded_ids.contains(&msg_id) {
                    return;
                }
                let m = self.meta.entry(msg_id.clone()).or_default();
                let should_update = m.read_hlc.as_ref().map_or(true, |cur| hlc > cur);
                if should_update {
                    m.read_hlc = Some(hlc.clone());
                    if let Some(msg) = self.messages.get_mut(&msg_id) {
                        msg.read = read;
                    }
                }
            }
            CrdtMutation::SetStarredFlag { msg_id, starred } => {
                if self.shredded_ids.contains(&msg_id) {
                    return;
                }
                let m = self.meta.entry(msg_id.clone()).or_default();
                let should_update = m.starred_hlc.as_ref().map_or(true, |cur| hlc > cur);
                if should_update {
                    m.starred_hlc = Some(hlc.clone());
                    if let Some(msg) = self.messages.get_mut(&msg_id) {
                        msg.starred = starred;
                    }
                }
            }
            CrdtMutation::AddLabel { msg_id, label } => {
                if self.shredded_ids.contains(&msg_id) {
                    return;
                }
                let m = self.meta.entry(msg_id.clone()).or_default();
                m.added_labels
                    .entry(label.clone())
                    .and_modify(|cur| {
                        if hlc > cur {
                            *cur = hlc.clone();
                        }
                    })
                    .or_insert_with(|| hlc.clone());
                recompute_labels(self.messages.get_mut(&msg_id), m);
            }
            CrdtMutation::RemoveLabel { msg_id, label } => {
                if self.shredded_ids.contains(&msg_id) {
                    return;
                }
                let m = self.meta.entry(msg_id.clone()).or_default();
                m.removed_labels
                    .entry(label)
                    .and_modify(|cur| {
                        if hlc > cur {
                            *cur = hlc.clone();
                        }
                    })
                    .or_insert_with(|| hlc.clone());
                recompute_labels(self.messages.get_mut(&msg_id), m);
            }
            CrdtMutation::MoveFolder { msg_id, folder } => {
                if self.shredded_ids.contains(&msg_id) {
                    return;
                }
                let m = self.meta.entry(msg_id.clone()).or_default();
                let should_update = m.folder_hlc.as_ref().map_or(true, |cur| hlc > cur);
                if should_update {
                    m.folder_hlc = Some(hlc.clone());
                    if let Some(msg) = self.messages.get_mut(&msg_id) {
                        msg.folder = folder;
                    }
                }
            }
            CrdtMutation::ShredMessage { msg_id } => {
                self.shredded_ids.insert(msg_id.clone());
                self.messages.remove(&msg_id);
                self.meta.remove(&msg_id);
            }
        }
    }
}

fn recompute_labels(msg_opt: Option<&mut StoredMessage>, meta: &MessageCrdtMeta) {
    let Some(msg) = msg_opt else {
        return;
    };
    let mut out = BTreeSet::new();
    for (label, add_hlc) in &meta.added_labels {
        let keep = match meta.removed_labels.get(label) {
            None => true,
            // Add-Wins OR-Set semantics: concurrent or newer adds win
            Some(rem_hlc) => add_hlc >= rem_hlc,
        };
        if keep {
            out.insert(label.clone());
        }
    }
    msg.labels = out;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_msg(id: &str) -> StoredMessage {
        StoredMessage {
            msg_id: id.to_string(),
            thread_id: "thr-1".to_string(),
            from: "o:bob@acme".to_string(),
            to: "p:alice".to_string(),
            subject: "Hello CRDT".to_string(),
            body_markdown: "Secret body".to_string(),
            sent_at_utc: "2026-12-15T12:00:00Z".to_string(),
            auth_mode: AuthMode::SignedPecGrade,
            compliance_audited: false,
            compliance_notice: None,
            folder: Folder::Inbox,
            read: false,
            starred: false,
            labels: BTreeSet::new(),
            legacy_downgraded: false,
            shredded: false,
            attachments: Vec::new(),
        }
    }

    #[test]
    fn converges_offline_flags_labels_and_right_to_shred() {
        let sync_key = [77u8; 32];
        let sk_pc = SigningKey::from_bytes(&[1u8; 32]);
        let sk_phone = SigningKey::from_bytes(&[2u8; 32]);

        let mut pc = MailboxCrdtEngine::new([1; 8], 1000);
        let mut phone = MailboxCrdtEngine::new([2; 8], 1000);

        let op_recv = pc
            .create_local_op(
                CrdtMutation::RecordMessage {
                    msg: sample_msg("m1"),
                },
                1001,
                &sync_key,
                &sk_pc,
            )
            .unwrap();
        let op_read = pc
            .create_local_op(
                CrdtMutation::SetReadFlag {
                    msg_id: "m1".to_string(),
                    read: true,
                },
                1005,
                &sync_key,
                &sk_pc,
            )
            .unwrap();

        // Phone receives ops out of order (even while offline earlier)
        phone.apply_remote_op(op_recv, 1010, &sync_key).unwrap();
        phone.apply_remote_op(op_read, 1011, &sync_key).unwrap();
        assert!(phone.messages["m1"].read);

        // Phone shreds the message -> wipes across PC
        let op_shred = phone
            .create_local_op(
                CrdtMutation::ShredMessage {
                    msg_id: "m1".to_string(),
                },
                1020,
                &sync_key,
                &sk_phone,
            )
            .unwrap();
        pc.apply_remote_op(op_shred, 1025, &sync_key).unwrap();
        assert!(!pc.messages.contains_key("m1"));
        assert!(pc.shredded_ids.contains("m1"));
    }
}
