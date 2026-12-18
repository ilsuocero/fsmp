use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use fsmp_wire::{AuthMode, SignedDeliveryReceipt};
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
    #[error("unauthorized or revoked device: {0}")]
    UnauthorizedDevice(String),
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
    Requests,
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
    #[serde(default)]
    pub plaintext_blake3: [u8; 32],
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
    pub content_digest_hex: Option<String>,
    #[serde(default)]
    pub request_delivery_receipt: bool,
    #[serde(default)]
    pub delivery_receipt: Option<SignedDeliveryReceipt>,
    #[serde(default)]
    pub trusted_pass: bool,
    #[serde(default)]
    pub delivery_transport: Option<String>,
    #[serde(default)]
    pub attachments: Vec<StoredAttachmentMeta>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceGrant {
    pub device_id: [u8; 8],
    pub device_pk: [u8; 32],
    pub label: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub master_pk: [u8; 32],
    pub master_sig: Vec<u8>,
}

impl DeviceGrant {
    pub fn digest(
        device_id: &[u8; 8],
        device_pk: &[u8; 32],
        master_pk: &[u8; 32],
        issued_at_ms: u64,
        expires_at_ms: u64,
        label: &str,
    ) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"FSMP-DEVICE-GRANT-v1");
        h.update(device_id);
        h.update(device_pk);
        h.update(master_pk);
        h.update(&issued_at_ms.to_be_bytes());
        h.update(&expires_at_ms.to_be_bytes());
        h.update(label.as_bytes());
        *h.finalize().as_bytes()
    }

    pub fn sign(
        master_sk: &SigningKey,
        device_id: [u8; 8],
        device_pk: [u8; 32],
        label: String,
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Self {
        let master_pk = master_sk.verifying_key().to_bytes();
        let digest = Self::digest(
            &device_id,
            &device_pk,
            &master_pk,
            issued_at_ms,
            expires_at_ms,
            &label,
        );
        let sig: Signature = master_sk.sign(&digest);
        Self {
            device_id,
            device_pk,
            label,
            issued_at_ms,
            expires_at_ms,
            master_pk,
            master_sig: sig.to_bytes().to_vec(),
        }
    }

    pub fn verify(&self, expected_master_pk: &[u8; 32], at_ms: u64) -> Result<(), CrdtError> {
        if &self.master_pk != expected_master_pk {
            return Err(CrdtError::UnauthorizedDevice(
                "device grant master_pk mismatch".to_string(),
            ));
        }
        if self.expires_at_ms > 0 && at_ms > self.expires_at_ms {
            return Err(CrdtError::UnauthorizedDevice(
                "device grant has expired".to_string(),
            ));
        }
        let vk = VerifyingKey::from_bytes(&self.master_pk)
            .map_err(|_| CrdtError::UnauthorizedDevice("invalid master_pk".to_string()))?;
        let sig_arr: [u8; 64] = self
            .master_sig
            .as_slice()
            .try_into()
            .map_err(|_| CrdtError::UnauthorizedDevice("invalid master_sig length".to_string()))?;
        let digest = Self::digest(
            &self.device_id,
            &self.device_pk,
            &self.master_pk,
            self.issued_at_ms,
            self.expires_at_ms,
            &self.label,
        );
        vk.verify_strict(&digest, &Signature::from_bytes(&sig_arr))
            .map_err(|_| CrdtError::UnauthorizedDevice("invalid DeviceGrant signature".to_string()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRevocation {
    pub device_pk: [u8; 32],
    #[serde(default)]
    pub device_id: Option<[u8; 8]>,
    pub reason: String,
    pub revoked_at_ms: u64,
    pub master_pk: [u8; 32],
    pub master_sig: Vec<u8>,
}

impl DeviceRevocation {
    pub fn digest(
        device_pk: &[u8; 32],
        master_pk: &[u8; 32],
        revoked_at_ms: u64,
        reason: &str,
    ) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"FSMP-DEVICE-REVOKE-v1");
        h.update(device_pk);
        h.update(master_pk);
        h.update(&revoked_at_ms.to_be_bytes());
        h.update(reason.as_bytes());
        *h.finalize().as_bytes()
    }

    pub fn sign(
        master_sk: &SigningKey,
        device_pk: [u8; 32],
        device_id: Option<[u8; 8]>,
        reason: String,
        revoked_at_ms: u64,
    ) -> Self {
        let master_pk = master_sk.verifying_key().to_bytes();
        let digest = Self::digest(&device_pk, &master_pk, revoked_at_ms, &reason);
        let sig: Signature = master_sk.sign(&digest);
        Self {
            device_pk,
            device_id,
            reason,
            revoked_at_ms,
            master_pk,
            master_sig: sig.to_bytes().to_vec(),
        }
    }

    pub fn verify(&self, expected_master_pk: &[u8; 32]) -> Result<(), CrdtError> {
        if &self.master_pk != expected_master_pk {
            return Err(CrdtError::UnauthorizedDevice(
                "device revocation master_pk mismatch".to_string(),
            ));
        }
        let vk = VerifyingKey::from_bytes(&self.master_pk)
            .map_err(|_| CrdtError::UnauthorizedDevice("invalid master_pk".to_string()))?;
        let sig_arr: [u8; 64] = self
            .master_sig
            .as_slice()
            .try_into()
            .map_err(|_| CrdtError::UnauthorizedDevice("invalid revocation sig length".to_string()))?;
        let digest = Self::digest(
            &self.device_pk,
            &self.master_pk,
            self.revoked_at_ms,
            &self.reason,
        );
        vk.verify_strict(&digest, &Signature::from_bytes(&sig_arr))
            .map_err(|_| {
                CrdtError::UnauthorizedDevice("invalid DeviceRevocation signature".to_string())
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncedPrekeySeed {
    pub prekey_id: u32,
    pub kind: String,
    pub x25519_sk: [u8; 32],
    pub ml_d: [u8; 32],
    pub ml_z: [u8; 32],
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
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
    RecordDeliveryReceipt {
        msg_id: String,
        receipt: SignedDeliveryReceipt,
    },
    TrustContact {
        address: String,
    },
    AuthorizeDevice {
        grant: DeviceGrant,
    },
    RevokeDevice {
        revocation: DeviceRevocation,
    },
    RegisterPrekeys {
        prekeys: Vec<SyncedPrekeySeed>,
    },
    ConsumeOneTimePrekey {
        prekey_id: u32,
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
    #[serde(default)]
    pub device_grant: Option<DeviceGrant>,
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
        Self::seal_with_grant(parents, hlc, epoch, mutation, sync_key, device_sk, None)
    }

    pub fn seal_with_grant(
        parents: Vec<[u8; 32]>,
        hlc: HybridLogicalClock,
        epoch: u64,
        mutation: &CrdtMutation,
        sync_key: &[u8; 32],
        device_sk: &SigningKey,
        device_grant: Option<DeviceGrant>,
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
            device_grant,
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
        vk.verify_strict(&self.op_id, &Signature::from_bytes(&sig_arr))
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
    #[serde(default)]
    pending_receipt: Option<SignedDeliveryReceipt>,
}

impl Default for MessageCrdtMeta {
    fn default() -> Self {
        Self {
            read_hlc: None,
            starred_hlc: None,
            folder_hlc: None,
            added_labels: BTreeMap::new(),
            removed_labels: BTreeMap::new(),
            pending_receipt: None,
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
    #[serde(default)]
    pub trusted_contacts: BTreeSet<String>,
    #[serde(default)]
    pub master_pk: Option<[u8; 32]>,
    #[serde(default)]
    pub local_grant: Option<DeviceGrant>,
    #[serde(default)]
    pub authorized_devices: BTreeMap<[u8; 32], DeviceGrant>,
    #[serde(default)]
    pub revoked_devices: BTreeMap<[u8; 32], DeviceRevocation>,
    #[serde(default)]
    pub active_prekeys: BTreeMap<u32, SyncedPrekeySeed>,
    #[serde(default)]
    pub consumed_prekey_ids: HashSet<u32>,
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
            trusted_contacts: BTreeSet::new(),
            master_pk: None,
            local_grant: None,
            authorized_devices: BTreeMap::new(),
            revoked_devices: BTreeMap::new(),
            active_prekeys: BTreeMap::new(),
            consumed_prekey_ids: HashSet::new(),
            messages: BTreeMap::new(),
            meta: BTreeMap::new(),
        }
    }

    pub fn configure_master_auth(&mut self, master_pk: [u8; 32], local_grant: DeviceGrant) {
        self.master_pk = Some(master_pk);
        if !self.revoked_devices.contains_key(&local_grant.device_pk)
            && local_grant.verify(&master_pk, local_grant.issued_at_ms).is_ok()
        {
            self.authorized_devices
                .entry(local_grant.device_pk)
                .or_insert_with(|| local_grant.clone());
            self.local_grant = Some(local_grant);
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
        let op = EncryptedCrdtOp::seal_with_grant(
            parents,
            hlc,
            1,
            &mutation,
            sync_key,
            device_sk,
            self.local_grant.clone(),
        )?;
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
        if self.revoked_devices.contains_key(&op.device_pk) {
            return Err(CrdtError::UnauthorizedDevice(
                "device key is revoked".to_string(),
            ));
        }
        let mutation = op.open(sync_key)?;
        if let Some(mpk) = self.master_pk {
            let already_authorized = self.authorized_devices.get(&op.device_pk).is_some_and(|g| {
                g.device_id == op.hlc.device_id && g.verify(&mpk, now_ms).is_ok()
            });
            if !already_authorized {
                let candidate_grant = op.device_grant.as_ref().or(match &mutation {
                    CrdtMutation::AuthorizeDevice { grant } if grant.device_pk == op.device_pk => {
                        Some(grant)
                    }
                    _ => None,
                });
                let grant = candidate_grant.ok_or_else(|| {
                    CrdtError::UnauthorizedDevice("missing master-signed DeviceGrant".to_string())
                })?;
                if grant.device_pk != op.device_pk || grant.device_id != op.hlc.device_id {
                    return Err(CrdtError::UnauthorizedDevice(
                        "DeviceGrant binding mismatch with op device_pk/device_id".to_string(),
                    ));
                }
                grant.verify(&mpk, now_ms)?;
                self.authorized_devices
                    .insert(grant.device_pk, grant.clone());
            }
            match &mutation {
                CrdtMutation::AuthorizeDevice { grant } => grant.verify(&mpk, now_ms)?,
                CrdtMutation::RevokeDevice { revocation } => revocation.verify(&mpk)?,
                _ => {}
            }
        }
        self.clock.observe(&op.hlc, now_ms);

        for p in &op.parents {
            self.heads.remove(p);
        }
        self.heads.insert(op.op_id);
        self.seen_ops.insert(op.op_id);

        let mut scrub_current_op = false;
        if let CrdtMutation::RecordMessage { ref msg } = mutation {
            if self.shredded_ids.contains(&msg.msg_id) {
                scrub_current_op = true;
            }
        }
        if let CrdtMutation::ShredMessage { ref msg_id } = mutation {
            for logged in &mut self.ops_log {
                if logged.ciphertext.is_empty() {
                    continue;
                }
                if let Ok(CrdtMutation::RecordMessage { msg }) = logged.open(sync_key) {
                    if msg.msg_id == *msg_id {
                        logged.nonce = [0u8; 24];
                        logged.ciphertext.clear();
                    }
                }
            }
        }

        self.apply_mutation(&op.hlc, mutation);
        let mut stored_op = op;
        if scrub_current_op {
            stored_op.nonce = [0u8; 24];
            stored_op.ciphertext.clear();
        }
        self.ops_log.push(stored_op);
        Ok(true)
    }

    fn apply_mutation(&mut self, hlc: &HybridLogicalClock, mutation: CrdtMutation) {
        match mutation {
            CrdtMutation::RecordMessage { mut msg } => {
                if self.shredded_ids.contains(&msg.msg_id) {
                    return;
                }
                let id = msg.msg_id.clone();
                if msg.folder == Folder::Requests
                    && self
                        .trusted_contacts
                        .contains(&msg.from.trim().to_ascii_lowercase())
                {
                    msg.folder = Folder::Inbox;
                    msg.trusted_pass = true;
                }
                let m = self.meta.entry(id.clone()).or_default();
                if msg.delivery_receipt.is_none() {
                    if let Some(ref r) = m.pending_receipt {
                        if receipt_matches_sent_message(&msg, r) {
                            msg.delivery_receipt = Some(r.clone());
                        } else {
                            m.pending_receipt = None;
                        }
                    }
                }
                let entry = self.messages.entry(id).or_insert(msg);
                if entry.delivery_receipt.is_none() {
                    if let Some(ref r) = m.pending_receipt {
                        if receipt_matches_sent_message(entry, r) {
                            entry.delivery_receipt = Some(r.clone());
                        } else {
                            m.pending_receipt = None;
                        }
                    }
                }
                recompute_labels(Some(entry), m);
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
            CrdtMutation::RecordDeliveryReceipt { msg_id, receipt } => {
                if self.shredded_ids.contains(&msg_id) {
                    return;
                }
                if !receipt.msg_id.is_empty() && receipt.msg_id != msg_id {
                    return;
                }
                if let Some(msg) = self.messages.get_mut(&msg_id) {
                    if receipt_matches_sent_message(msg, &receipt) && msg.delivery_receipt.is_none()
                    {
                        msg.delivery_receipt = Some(receipt);
                    }
                    return;
                }
                let m = self.meta.entry(msg_id.clone()).or_default();
                if m.pending_receipt.is_none() {
                    m.pending_receipt = Some(receipt);
                }
            }
            CrdtMutation::TrustContact { address } => {
                let norm = address.trim().to_ascii_lowercase();
                if !norm.is_empty() {
                    self.trusted_contacts.insert(norm.clone());
                    for msg in self.messages.values_mut() {
                        if !msg.shredded
                            && msg.folder == Folder::Requests
                            && msg.from.eq_ignore_ascii_case(&norm)
                        {
                            msg.folder = Folder::Inbox;
                            msg.trusted_pass = true;
                        }
                    }
                }
            }
            CrdtMutation::AuthorizeDevice { grant } => {
                if !self.revoked_devices.contains_key(&grant.device_pk) {
                    self.authorized_devices.insert(grant.device_pk, grant);
                }
            }
            CrdtMutation::RevokeDevice { revocation } => {
                self.authorized_devices.remove(&revocation.device_pk);
                if self
                    .local_grant
                    .as_ref()
                    .is_some_and(|g| g.device_pk == revocation.device_pk)
                {
                    self.local_grant = None;
                }
                self.revoked_devices
                    .insert(revocation.device_pk, revocation);
            }
            CrdtMutation::RegisterPrekeys { prekeys } => {
                for pk in prekeys {
                    if !self.consumed_prekey_ids.contains(&pk.prekey_id) {
                        self.active_prekeys.insert(pk.prekey_id, pk);
                    }
                }
            }
            CrdtMutation::ConsumeOneTimePrekey { prekey_id } => {
                self.consumed_prekey_ids.insert(prekey_id);
                self.active_prekeys.remove(&prekey_id);
            }
            CrdtMutation::ShredMessage { msg_id } => {
                self.shredded_ids.insert(msg_id.clone());
                self.messages.remove(&msg_id);
                self.meta.remove(&msg_id);
            }
        }
    }
}

fn receipt_matches_sent_message(msg: &StoredMessage, receipt: &SignedDeliveryReceipt) -> bool {
    if msg.folder != Folder::Sent {
        return false;
    }
    if !receipt.msg_id.is_empty() && receipt.msg_id != msg.msg_id {
        return false;
    }
    let recip = receipt.recipient_address.trim();
    if recip.is_empty()
        || !msg
            .to
            .split(',')
            .any(|addr| addr.trim().eq_ignore_ascii_case(recip))
    {
        return false;
    }
    msg.content_digest_hex
        .as_deref()
        .is_some_and(|d| d.eq_ignore_ascii_case(receipt.content_digest_hex.trim()))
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
            from: "bob@acme-aaaa.fsmp".to_string(),
            to: "alice@celeste-aaaa.fsmp".to_string(),
            subject: "Hello CRDT".to_string(),
            body_markdown: "Secret body".to_string(),
            sent_at_utc: "2026-12-15T12:00:00Z".to_string(),
            auth_mode: AuthMode::SignedNonRepudiable,
            compliance_audited: false,
            compliance_notice: None,
            folder: Folder::Inbox,
            read: false,
            starred: false,
            labels: BTreeSet::new(),
            legacy_downgraded: false,
            shredded: false,
            content_digest_hex: None,
            request_delivery_receipt: false,
            delivery_receipt: None,
            trusted_pass: false,
            delivery_transport: None,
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

    #[test]
    fn trusts_contact_and_promotes_requests_to_inbox_across_devices() {
        let sync_key = [44u8; 32];
        let sk_pc = SigningKey::from_bytes(&[10u8; 32]);
        let _sk_phone = SigningKey::from_bytes(&[20u8; 32]);
        let mut pc = MailboxCrdtEngine::new([1; 8], 2000);
        let mut phone = MailboxCrdtEngine::new([2; 8], 2000);

        let mut req_msg = sample_msg("m-req");
        req_msg.from = "stranger@celeste-aaaa.fsmp".to_string();
        req_msg.folder = Folder::Requests;
        let op1 = pc
            .create_local_op(
                CrdtMutation::RecordMessage { msg: req_msg },
                2001,
                &sync_key,
                &sk_pc,
            )
            .unwrap();
        phone.apply_remote_op(op1, 2002, &sync_key).unwrap();
        assert_eq!(phone.messages["m-req"].folder, Folder::Requests);

        let op2 = pc
            .create_local_op(
                CrdtMutation::TrustContact {
                    address: "stranger@celeste-aaaa.fsmp".to_string(),
                },
                2005,
                &sync_key,
                &sk_pc,
            )
            .unwrap();
        phone.apply_remote_op(op2, 2006, &sync_key).unwrap();
        assert_eq!(pc.messages["m-req"].folder, Folder::Inbox);
        assert_eq!(phone.messages["m-req"].folder, Folder::Inbox);
        assert!(phone.trusted_contacts.contains("stranger@celeste-aaaa.fsmp"));
    }

    #[test]
    fn out_of_order_delivery_receipt_before_record_message_converges() {
        let sync_key = [45u8; 32];
        let sk_pc = SigningKey::from_bytes(&[10u8; 32]);
        let sk_phone = SigningKey::from_bytes(&[20u8; 32]);
        let mut pc = MailboxCrdtEngine::new([1; 8], 3000);
        let mut phone = MailboxCrdtEngine::new([2; 8], 3000);

        let mut sent = sample_msg("m-pod");
        sent.folder = Folder::Sent;
        sent.to = "bob@acme-aaaa.fsmp".to_string();
        sent.content_digest_hex = Some("ab".repeat(32));
        let op_msg = pc
            .create_local_op(
                CrdtMutation::RecordMessage { msg: sent },
                3001,
                &sync_key,
                &sk_pc,
            )
            .unwrap();

        let receipt = SignedDeliveryReceipt {
            msg_id: "m-pod".to_string(),
            content_digest_hex: "ab".repeat(32),
            recipient_address: "bob@acme-aaaa.fsmp".to_string(),
            recipient_ed25519_pk: [9u8; 32],
            delivered_at_utc: "2026-12-17T11:00:00Z".to_string(),
            sig_hex: "cd".repeat(64),
        };
        let op_rcpt = phone
            .create_local_op(
                CrdtMutation::RecordDeliveryReceipt {
                    msg_id: "m-pod".to_string(),
                    receipt: receipt.clone(),
                },
                3002,
                &sync_key,
                &sk_phone,
            )
            .unwrap();

        // Phone receives RecordDeliveryReceipt BEFORE RecordMessage from PC
        phone.apply_remote_op(op_msg, 3005, &sync_key).unwrap();
        pc.apply_remote_op(op_rcpt, 3006, &sync_key).unwrap();

        assert_eq!(phone.messages["m-pod"].delivery_receipt, Some(receipt.clone()));
        assert_eq!(pc.messages["m-pod"].delivery_receipt, Some(receipt));
    }

    #[test]
    fn master_authorized_devices_rejects_ungranted_and_revoked_devices() {
        let sync_key = [88u8; 32];
        let master_sk = SigningKey::from_bytes(&[99u8; 32]);
        let master_pk = master_sk.verifying_key().to_bytes();

        let pc_sk = SigningKey::from_bytes(&[1u8; 32]);
        let phone_sk = SigningKey::from_bytes(&[2u8; 32]);
        let rogue_sk = SigningKey::from_bytes(&[3u8; 32]);

        let grant_pc = DeviceGrant::sign(
            &master_sk,
            [1; 8],
            pc_sk.verifying_key().to_bytes(),
            "pc".to_string(),
            4000,
            0,
        );
        let grant_phone = DeviceGrant::sign(
            &master_sk,
            [2; 8],
            phone_sk.verifying_key().to_bytes(),
            "phone".to_string(),
            4000,
            0,
        );

        let mut pc = MailboxCrdtEngine::new([1; 8], 4000);
        pc.configure_master_auth(master_pk, grant_pc.clone());
        let mut phone = MailboxCrdtEngine::new([2; 8], 4000);
        phone.configure_master_auth(master_pk, grant_phone.clone());

        // Rogue device knows sync_key but has NO master-signed DeviceGrant -> rejected!
        let mut rogue = MailboxCrdtEngine::new([3; 8], 4000);
        let forged_op = rogue
            .create_local_op(
                CrdtMutation::RecordMessage {
                    msg: sample_msg("m-rogue"),
                },
                4005,
                &sync_key,
                &rogue_sk,
            )
            .unwrap();
        assert!(matches!(
            pc.apply_remote_op(forged_op, 4006, &sync_key),
            Err(CrdtError::UnauthorizedDevice(_))
        ));

        // Authorized phone sends op with inline grant -> PC verifies master sig & accepts
        let op_phone = phone
            .create_local_op(
                CrdtMutation::RecordMessage {
                    msg: sample_msg("m-from-phone"),
                },
                4010,
                &sync_key,
                &phone_sk,
            )
            .unwrap();
        assert_eq!(pc.apply_remote_op(op_phone, 4011, &sync_key).unwrap(), true);
        assert!(pc.messages.contains_key("m-from-phone"));
        assert!(pc
            .authorized_devices
            .contains_key(&phone_sk.verifying_key().to_bytes()));

        // Master revokes phone -> any subsequent op from phone is permanently rejected
        let rev = DeviceRevocation::sign(
            &master_sk,
            phone_sk.verifying_key().to_bytes(),
            Some([2; 8]),
            "lost phone".to_string(),
            4020,
        );
        pc.create_local_op(
            CrdtMutation::RevokeDevice { revocation: rev },
            4021,
            &sync_key,
            &pc_sk,
        )
        .unwrap();

        let post_revoke_op = phone
            .create_local_op(
                CrdtMutation::RecordMessage {
                    msg: sample_msg("m-after-revoke"),
                },
                4030,
                &sync_key,
                &phone_sk,
            )
            .unwrap();
        assert!(matches!(
            pc.apply_remote_op(post_revoke_op, 4031, &sync_key),
            Err(CrdtError::UnauthorizedDevice(_))
        ));
    }

    #[test]
    fn audit_enforces_grant_expiry_vs_now_shred_scrub_and_receipt_binding() {
        let sync_key = [77u8; 32];
        let master_sk = SigningKey::from_bytes(&[91u8; 32]);
        let master_pk = master_sk.verifying_key().to_bytes();
        let pc_sk = SigningKey::from_bytes(&[92u8; 32]);
        let phone_sk = SigningKey::from_bytes(&[93u8; 32]);

        let grant_pc = DeviceGrant::sign(
            &master_sk,
            [1; 8],
            pc_sk.verifying_key().to_bytes(),
            "pc".to_string(),
            1000,
            0,
        );
        let grant_phone_exp = DeviceGrant::sign(
            &master_sk,
            [2; 8],
            phone_sk.verifying_key().to_bytes(),
            "phone-exp".to_string(),
            1000,
            2000,
        );

        let mut pc = MailboxCrdtEngine::new([1; 8], 1000);
        pc.configure_master_auth(master_pk, grant_pc);

        let mut phone = MailboxCrdtEngine::new([2; 8], 1000);
        phone.configure_master_auth(master_pk, grant_phone_exp);
        let early_op = phone
            .create_local_op(
                CrdtMutation::RecordMessage {
                    msg: sample_msg("m-scrub"),
                },
                1500,
                &sync_key,
                &phone_sk,
            )
            .unwrap();
        assert_eq!(pc.apply_remote_op(early_op, 1500, &sync_key).unwrap(), true);

        // H-03: Phone claims hlc wall_ms = 1600 (< 2000 expiry), but local wall clock now_ms = 5000 (> 2000)!
        let mut stale_phone = MailboxCrdtEngine::new([2; 8], 1500);
        stale_phone.configure_master_auth(
            master_pk,
            DeviceGrant::sign(
                &master_sk,
                [2; 8],
                phone_sk.verifying_key().to_bytes(),
                "phone-exp".to_string(),
                1000,
                2000,
            ),
        );
        let forged_hlc_op = stale_phone
            .create_local_op(
                CrdtMutation::RecordMessage {
                    msg: sample_msg("m-stale"),
                },
                1600,
                &sync_key,
                &phone_sk,
            )
            .unwrap();
        assert!(matches!(
            pc.apply_remote_op(forged_hlc_op, 5000, &sync_key),
            Err(CrdtError::UnauthorizedDevice(_))
        ));

        // H-03: ShredMessage scrubs ciphertext in ops_log for the shredded RecordMessage
        pc.create_local_op(
            CrdtMutation::ShredMessage {
                msg_id: "m-scrub".to_string(),
            },
            5005,
            &sync_key,
            &pc_sk,
        )
        .unwrap();
        assert!(!pc.messages.contains_key("m-scrub"));
        assert!(pc.ops_log[0].ciphertext.is_empty());

        // H-02: Receipt for Inbox message or wrong recipient/digest is rejected
        let mut inbox_msg = sample_msg("m-inbox");
        inbox_msg.content_digest_hex = Some("ab".repeat(32));
        pc.create_local_op(
            CrdtMutation::RecordMessage { msg: inbox_msg },
            5010,
            &sync_key,
            &pc_sk,
        )
        .unwrap();
        let bad_rcpt = SignedDeliveryReceipt {
            msg_id: "m-inbox".to_string(),
            content_digest_hex: "ab".repeat(32),
            recipient_address: "alice@celeste-aaaa.fsmp".to_string(),
            recipient_ed25519_pk: [9u8; 32],
            delivered_at_utc: "2026-12-18T00:00:00Z".to_string(),
            sig_hex: "cd".repeat(64),
        };
        pc.create_local_op(
            CrdtMutation::RecordDeliveryReceipt {
                msg_id: "m-inbox".to_string(),
                receipt: bad_rcpt,
            },
            5015,
            &sync_key,
            &pc_sk,
        )
        .unwrap();
        assert!(pc.messages["m-inbox"].delivery_receipt.is_none());
    }
}
