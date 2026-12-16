use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::Utc;
use ed25519_dalek::SigningKey;
use fips203::{
    ml_kem_768,
    traits::{KeyGen, SerDes},
};
use fsmp_crdt::{CrdtMutation, EncryptedCrdtOp, Folder, MailboxCrdtEngine, StoredMessage};
use fsmp_identity::{
    derive_mnemonic_tag, parse_bridge_recipient, verify_merkle_proof, EnterprisePolicy,
    FsmpAddress, InclusionProof, NameClaim, RouteTarget,
};
use fsmp_recovery::{split_secret, VerifiableShare};
use fsmp_wire::{
    mine_blob_stamp, open_envelope, pack_fixed_frame, seal_envelope, unpack_fixed_frame,
    AuthMode, EnvelopeContent, FrameKind, XWingKeyPair, FRAME_SIZE, MAX_INLINE_CIPHERTEXT,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{info, warn};
use uuid::Uuid;
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret as XStaticSecret};

#[derive(Clone, Debug)]
pub struct DaemonConfig {
    pub address: FsmpAddress,
    pub relay_url: String,
    pub relay_resolve: Option<String>,
    pub data_dir: PathBuf,
    pub self_sync_seed: [u8; 32],
    pub claim_pow_bits: u32,
    pub stamp_pow_bits: u32,
    pub org_policy_mode: String,
    pub http_addr: String,
    pub imap_addr: String,
    pub smtp_addr: String,
    pub cover_traffic_secs: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelayClaimResponse {
    #[allow(dead_code)]
    status: String,
    claim_hash_hex: String,
    proof: InclusionProof,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelayBucketEntry {
    claim: NameClaim,
    claim_hash_hex: String,
    proof: InclusionProof,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelayBucketResponse {
    entries: Vec<RelayBucketEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelayPullFrame {
    #[allow(dead_code)]
    seq: u64,
    #[allow(dead_code)]
    frame_kind: u8,
    data_base64: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelayPullResponse {
    next_cursor: u64,
    frames: Vec<RelayPullFrame>,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedDevice {
    device_id: [u8; 8],
    device_sk: [u8; 32],
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedSyncState {
    mail_cursor: u64,
    crdt_cursor: u64,
    crdt: MailboxCrdtEngine,
    legacy_outbox: Vec<LegacyOutboxItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LegacyOutboxItem {
    pub msg_id: String,
    pub to: String,
    pub subject: String,
    pub queued_at_utc: String,
}

pub struct AppState {
    pub config: DaemonConfig,
    pub http: reqwest::Client,
    pub master_sk: SigningKey,
    pub xwing_kp: XWingKeyPair,
    pub policy: EnterprisePolicy,
    pub model_b_trustee_shares: Vec<VerifiableShare>,
    pub sync_key: [u8; 32],
    pub mailbox_tag: [u8; 32],
    pub crdt_sync_tag: [u8; 32],
    pub device_id: [u8; 8],
    pub device_sk: SigningKey,
    pub mnemonic_tag: String,
    pub merkle_root: RwLock<Option<String>>,
    pub crdt: RwLock<MailboxCrdtEngine>,
    pub mail_cursor: RwLock<u64>,
    pub crdt_cursor: RwLock<u64>,
    pub contact_passes: RwLock<HashMap<String, Vec<[u8; 32]>>>,
    pub legacy_outbox: RwLock<Vec<LegacyOutboxItem>>,
}

impl AppState {
    pub async fn init(config: DaemonConfig) -> Result<Arc<Self>, Box<dyn std::error::Error + Send + Sync>> {
        std::fs::create_dir_all(&config.data_dir)?;

        let master_sk_bytes = derive_key(b"FSMP-MASTER-SK-v1", &config.self_sync_seed);
        let master_sk = SigningKey::from_bytes(&master_sk_bytes);
        let x25519_sk = derive_key(b"FSMP-X25519-SK-v1", &config.self_sync_seed);
        let ml_d = derive_key(b"FSMP-MLKEM-D-v1", &config.self_sync_seed);
        let ml_z = derive_key(b"FSMP-MLKEM-Z-v1", &config.self_sync_seed);
        let (ek, dk) = ml_kem_768::KG::keygen_from_seed(ml_d, ml_z);
        let xwing_kp =
            XWingKeyPair::from_bytes(x25519_sk, dk.into_bytes().to_vec(), ek.into_bytes().to_vec())?;

        let sync_key = derive_key(b"FSMP-SYNC-KEY-v1", &config.self_sync_seed);
        let mailbox_tag = derive_key(
            b"FSMP-MBOX-TAG-v1",
            &master_sk.verifying_key().to_bytes(),
        );
        let crdt_sync_tag = derive_key(b"FSMP-CRDT-TAG-v1", &sync_key);
        let mnemonic_tag = derive_mnemonic_tag(&master_sk.verifying_key().to_bytes());

        let (policy, model_b_trustee_shares) = if config.org_policy_mode == "model-b" {
            let escrow_seed = derive_key(b"FSMP-MODEL-B-ESCROW", &config.self_sync_seed);
            let ex_sk = XStaticSecret::from(derive_key(b"FSMP-ESCROW-X", &escrow_seed));
            let ex_pk = XPublicKey::from(&ex_sk);
            let (e_ek, _) = ml_kem_768::KG::keygen_from_seed(
                derive_key(b"FSMP-ESCROW-MLD", &escrow_seed),
                derive_key(b"FSMP-ESCROW-MLZ", &escrow_seed),
            );
            let shares = split_secret(&escrow_seed, 2, 3)?;
            (
                EnterprisePolicy::ModelBThresholdEscrow {
                    threshold: 2,
                    total: 3,
                    escrow_x25519_pk_hex: hex::encode(ex_pk.to_bytes()),
                    escrow_mlkem768_pk_hex: hex::encode(e_ek.into_bytes()),
                },
                shares,
            )
        } else {
            (EnterprisePolicy::ModelAPureZk, vec![])
        };

        let device_path = config.data_dir.join("device.json");
        let persisted_dev: PersistedDevice = if device_path.exists() {
            serde_json::from_slice(&std::fs::read(&device_path)?)?
        } else {
            let mut rng = rand::thread_rng();
            let mut device_id = [0u8; 8];
            let mut device_sk = [0u8; 32];
            rng.fill_bytes(&mut device_id);
            rng.fill_bytes(&mut device_sk);
            let d = PersistedDevice {
                device_id,
                device_sk,
            };
            std::fs::write(&device_path, serde_json::to_vec_pretty(&d)?)?;
            d
        };

        let state_path = config.data_dir.join("mailbox.json");
        let now_ms = Utc::now().timestamp_millis().max(0) as u64;
        let persisted_state: PersistedSyncState = if state_path.exists() {
            serde_json::from_slice(&std::fs::read(&state_path)?)?
        } else {
            PersistedSyncState {
                mail_cursor: 0,
                crdt_cursor: 0,
                crdt: MailboxCrdtEngine::new(persisted_dev.device_id, now_ms),
                legacy_outbox: Vec::new(),
            }
        };

        let mut client_builder = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(6))
            .timeout(std::time::Duration::from_secs(25));
        if let Some(ref res_spec) = config.relay_resolve {
            let parts: Vec<&str> = res_spec.split(':').collect();
            if parts.len() == 3 {
                if let Ok(sock) =
                    format!("{}:{}", parts[1], parts[2]).parse::<std::net::SocketAddr>()
                {
                    client_builder = client_builder.resolve(parts[0], sock);
                }
            }
        }
        let http = client_builder.build()?;

        let app = Arc::new(Self {
            config,
            http,
            master_sk,
            xwing_kp,
            policy,
            model_b_trustee_shares,
            sync_key,
            mailbox_tag,
            crdt_sync_tag,
            device_id: persisted_dev.device_id,
            device_sk: SigningKey::from_bytes(&persisted_dev.device_sk),
            mnemonic_tag,
            merkle_root: RwLock::new(None),
            crdt: RwLock::new(persisted_state.crdt),
            mail_cursor: RwLock::new(persisted_state.mail_cursor),
            crdt_cursor: RwLock::new(persisted_state.crdt_cursor),
            contact_passes: RwLock::new(HashMap::new()),
            legacy_outbox: RwLock::new(persisted_state.legacy_outbox),
        });

        Ok(app)
    }

    pub async fn persist_state(&self) {
        let crdt = self.crdt.read().await.clone();
        let mail_cursor = *self.mail_cursor.read().await;
        let crdt_cursor = *self.crdt_cursor.read().await;
        let legacy_outbox = self.legacy_outbox.read().await.clone();
        let snapshot = PersistedSyncState {
            mail_cursor,
            crdt_cursor,
            crdt,
            legacy_outbox,
        };
        if let Ok(bytes) = serde_json::to_vec(&snapshot) {
            let tmp = self.config.data_dir.join("mailbox.json.tmp");
            let dst = self.config.data_dir.join("mailbox.json");
            if std::fs::write(&tmp, bytes).is_ok() {
                let _ = std::fs::rename(tmp, dst);
            }
        }
    }

    pub async fn register_claim_with_retry(&self) {
        let claim = match NameClaim::mine_and_sign(
            &self.config.address,
            &self.master_sk,
            &self.xwing_kp.x25519_pk,
            &self.xwing_kp.mlkem_ek,
            &self.mailbox_tag,
            &self.policy,
            1,
            self.config.claim_pow_bits,
        ) {
            Ok(c) => c,
            Err(e) => {
                warn!("failed mining NameClaim: {e}");
                return;
            }
        };

        let url = format!("{}/api/v1/ledger/claim", self.config.relay_url);
        for attempt in 1..=15 {
            match self.http.post(&url).json(&claim).send().await {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(body) = resp.json::<RelayClaimResponse>().await {
                        if verify_merkle_proof(
                            &self.config.address.canonical(),
                            &body.claim_hash_hex,
                            &body.proof,
                        )
                        .is_ok()
                        {
                            *self.merkle_root.write().await = Some(body.proof.root_hex);
                            info!(
                                "Registered {} on PoW ledger (mnemonic tag #{})",
                                self.config.address, self.mnemonic_tag
                            );
                            return;
                        }
                    }
                }
                Ok(resp) => {
                    let status = resp.status();
                    let text = resp.text().await.unwrap_or_default();
                    warn!("ledger claim attempt {attempt} status {status}: {text}");
                }
                Err(e) => {
                    warn!("ledger claim attempt {attempt} waiting for relay: {e}");
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    }

    /// Resolves a recipient using 16-bit prefix-bucket k-anonymity + Merkle inclusion proof check.
    pub async fn resolve_k_anon(
        &self,
        target: &FsmpAddress,
    ) -> Result<(NameClaim, EnterprisePolicy), String> {
        let prefix = target.prefix_bucket_hex();
        let url = format!("{}/api/v1/ledger/bucket/{prefix}", self.config.relay_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("relay lookup failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("ledger lookup error: {}", resp.status()));
        }
        let bucket: RelayBucketResponse = resp
            .json()
            .await
            .map_err(|e| format!("invalid bucket json: {e}"))?;

        let canonical = target.canonical();
        let entry = bucket
            .entries
            .into_iter()
            .find(|e| e.claim.address == canonical)
            .ok_or_else(|| format!("address {canonical} not found in ledger"))?;

        entry
            .claim
            .verify(self.config.claim_pow_bits)
            .map_err(|e| format!("claim signature/PoW invalid: {e}"))?;
        verify_merkle_proof(&entry.claim.address, &entry.claim_hash_hex, &entry.proof)
            .map_err(|e| format!("Merkle inclusion proof invalid: {e}"))?;

        let policy = EnterprisePolicy::from_policy_tag(&entry.claim.policy_tag)
            .map_err(|e| format!("invalid enterprise policy: {e}"))?;
        Ok((entry.claim, policy))
    }

    pub async fn send_message(
        &self,
        raw_recipient: &str,
        subject: &str,
        body_markdown: &str,
        auth_mode: AuthMode,
    ) -> Result<StoredMessage, String> {
        let route = parse_bridge_recipient(raw_recipient).map_err(|e| e.to_string())?;
        let now_str = Utc::now().to_rfc3339();
        let msg_id = format!("msg-{}", Uuid::new_v4());
        let thread_id = format!("thr-{}", Uuid::new_v4());

        match route {
            RouteTarget::LegacySmtpBridge(legacy_addr) => {
                let item = LegacyOutboxItem {
                    msg_id: msg_id.clone(),
                    to: legacy_addr.clone(),
                    subject: subject.to_string(),
                    queued_at_utc: now_str.clone(),
                };
                self.legacy_outbox.write().await.push(item);

                let stored = StoredMessage {
                    msg_id,
                    thread_id,
                    from: self.config.address.canonical(),
                    to: legacy_addr,
                    subject: subject.to_string(),
                    body_markdown: body_markdown.to_string(),
                    sent_at_utc: now_str,
                    auth_mode,
                    compliance_audited: false,
                    compliance_notice: Some(
                        "Queued for Legacy SMTP Bridge (trust downgrade outside FSMP)".to_string(),
                    ),
                    folder: Folder::Sent,
                    read: true,
                    starred: false,
                    labels: BTreeSet::new(),
                    legacy_downgraded: true,
                    shredded: false,
                };
                self.apply_and_broadcast_mutation(CrdtMutation::RecordMessage {
                    msg: stored.clone(),
                })
                .await?;
                Ok(stored)
            }
            RouteTarget::Native(target_addr) => {
                let (claim, policy) = self.resolve_k_anon(&target_addr).await?;
                let x_pk: [u8; 32] = hex::decode(&claim.x25519_pk_hex)
                    .map_err(|e| e.to_string())?
                    .try_into()
                    .map_err(|_| "invalid x25519 pk len".to_string())?;
                let ml_pk = hex::decode(&claim.mlkem768_pk_hex).map_err(|e| e.to_string())?;
                let dest_mailbox_tag: [u8; 32] = hex::decode(&claim.mailbox_tag_hex)
                    .map_err(|e| e.to_string())?
                    .try_into()
                    .map_err(|_| "invalid mailbox tag len".to_string())?;

                // Generate and pre-register a single-use Blind Contact Pass for Bob's reply
                let mut reply_pass = [0u8; 32];
                rand::thread_rng().fill_bytes(&mut reply_pass);
                let reply_commit = hex::encode(blake3::hash(&reply_pass).as_bytes());
                let _ = self
                    .http
                    .post(format!("{}/api/v1/passes/register", self.config.relay_url))
                    .json(&serde_json::json!({
                        "mailboxTagHex": hex::encode(self.mailbox_tag),
                        "commitmentsHex": [reply_commit],
                    }))
                    .send()
                    .await;

                let mut env_content = EnvelopeContent {
                    msg_id: msg_id.clone(),
                    thread_id: thread_id.clone(),
                    in_reply_to: None,
                    sent_at_utc: now_str.clone(),
                    sender_address: self.config.address.canonical(),
                    sender_ed25519_pk: self.master_sk.verifying_key().to_bytes(),
                    recipient_address: target_addr.canonical(),
                    subject: subject.to_string(),
                    body_markdown: body_markdown.to_string(),
                    reply_pass_token: Some(reply_pass),
                    attachments: Vec::new(),
                    compliance_audited: false,
                    compliance_notice: None,
                };

                let mut sealed = seal_envelope(
                    env_content.clone(),
                    auth_mode,
                    &self.master_sk,
                    &x_pk,
                    &ml_pk,
                    &policy,
                )
                .map_err(|e| e.to_string())?;

                let mut frame_kind = FrameKind::MailEnvelope;
                // Automatically offload oversized payloads into PADMÉ 256 KiB blind blob chunks
                if sealed.len() > MAX_INLINE_CIPHERTEXT {
                    let (k_blob, chunks) = fsmp_wire::encrypt_blob_chunks(body_markdown.as_bytes())
                        .map_err(|e| e.to_string())?;
                    let mut locators = Vec::with_capacity(chunks.len());
                    for (loc, chunk) in chunks {
                        let nonce = mine_blob_stamp(&loc, self.config.stamp_pow_bits);
                        let loc_hex = hex::encode(loc);
                        let res = self
                            .http
                            .post(format!("{}/api/v1/blobs", self.config.relay_url))
                            .header("X-FSMP-Blob-Nonce", nonce.to_string())
                            .body(chunk)
                            .send()
                            .await
                            .map_err(|e| format!("blob upload failed: {e}"))?;
                        if !res.status().is_success() {
                            return Err(format!("blob upload rejected: {}", res.status()));
                        }
                        locators.push(loc_hex);
                    }
                    env_content.body_markdown = String::new();
                    env_content.attachments.push(fsmp_wire::AttachmentPointer {
                        filename: "body.md".to_string(),
                        mime_type: "text/markdown".to_string(),
                        real_size: body_markdown.len() as u64,
                        k_blob,
                        locators,
                    });
                    sealed = seal_envelope(
                        env_content.clone(),
                        auth_mode,
                        &self.master_sk,
                        &x_pk,
                        &ml_pk,
                        &policy,
                    )
                    .map_err(|e| e.to_string())?;
                    frame_kind = FrameKind::BlobManifest;
                }

                // Use stored single-use Blind Contact Pass if available, otherwise Micro-PoW stamp
                let maybe_pass = {
                    let mut passes = self.contact_passes.write().await;
                    passes
                        .get_mut(&target_addr.canonical())
                        .and_then(|q| if q.is_empty() { None } else { Some(q.remove(0)) })
                };

                let coarse_ttl_day = ((Utc::now().timestamp() / 86_400) + 14) as u16;
                let frame = pack_fixed_frame(
                    frame_kind,
                    &dest_mailbox_tag,
                    coarse_ttl_day,
                    maybe_pass,
                    &sealed,
                    self.config.stamp_pow_bits,
                )
                .map_err(|e| e.to_string())?;

                self.post_frame(&frame).await?;

                let stored = StoredMessage {
                    msg_id,
                    thread_id,
                    from: self.config.address.canonical(),
                    to: target_addr.canonical(),
                    subject: subject.to_string(),
                    body_markdown: body_markdown.to_string(),
                    sent_at_utc: now_str,
                    auth_mode,
                    compliance_audited: env_content.compliance_audited,
                    compliance_notice: env_content.compliance_notice,
                    folder: Folder::Sent,
                    read: true,
                    starred: false,
                    labels: BTreeSet::new(),
                    legacy_downgraded: false,
                    shredded: false,
                };
                self.apply_and_broadcast_mutation(CrdtMutation::RecordMessage {
                    msg: stored.clone(),
                })
                .await?;
                Ok(stored)
            }
        }
    }

    pub async fn post_frame(&self, frame: &[u8; FRAME_SIZE]) -> Result<(), String> {
        let resp = self
            .http
            .post(format!("{}/api/v1/relay/frame", self.config.relay_url))
            .header("Content-Type", "application/octet-stream")
            .body(frame.to_vec())
            .send()
            .await
            .map_err(|e| format!("relay post failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("relay rejected frame ({status}): {text}"));
        }
        Ok(())
    }

    pub async fn apply_and_broadcast_mutation(&self, mutation: CrdtMutation) -> Result<(), String> {
        let now_ms = Utc::now().timestamp_millis().max(0) as u64;
        let op = {
            let mut crdt = self.crdt.write().await;
            crdt.create_local_op(mutation, now_ms, &self.sync_key, &self.device_sk)
                .map_err(|e| e.to_string())?
        };
        self.persist_state().await;

        let mut op_cbor = Vec::new();
        ciborium::ser::into_writer(&op, &mut op_cbor).map_err(|e| e.to_string())?;
        if op_cbor.len() <= MAX_INLINE_CIPHERTEXT {
            let coarse_ttl_day = ((Utc::now().timestamp() / 86_400) + 14) as u16;
            let frame = pack_fixed_frame(
                FrameKind::CrdtSync,
                &self.crdt_sync_tag,
                coarse_ttl_day,
                None,
                &op_cbor,
                self.config.stamp_pow_bits,
            )
            .map_err(|e| e.to_string())?;
            let _ = self.post_frame(&frame).await;
        }
        Ok(())
    }

    pub async fn poll_once(&self) {
        self.poll_mail_queue().await;
        self.poll_crdt_queue().await;
    }

    async fn poll_mail_queue(&self) {
        let after = *self.mail_cursor.read().await;
        let url = format!(
            "{}/api/v1/relay/pull/{}?after={after}",
            self.config.relay_url,
            hex::encode(self.mailbox_tag)
        );
        let Ok(resp) = self.http.get(&url).send().await else {
            return;
        };
        let Ok(pull) = resp.json::<RelayPullResponse>().await else {
            return;
        };

        let mut updated = false;
        for f in pull.frames {
            let Ok(raw) = B64.decode(&f.data_base64) else {
                continue;
            };
            let Ok((kind, _, payload)) = unpack_fixed_frame(&raw) else {
                continue;
            };
            if !matches!(kind, FrameKind::MailEnvelope | FrameKind::BlobManifest) {
                continue;
            }
            let Ok((authed, _)) = open_envelope(&payload, &self.xwing_kp) else {
                continue;
            };

            let mut body_text = authed.content.body_markdown.clone();
            if body_text.is_empty() && !authed.content.attachments.is_empty() {
                let att = &authed.content.attachments[0];
                let mut chunks = Vec::new();
                for loc in &att.locators {
                    if let Ok(r) = self
                        .http
                        .get(format!("{}/api/v1/blobs/{loc}", self.config.relay_url))
                        .send()
                        .await
                    {
                        if let Ok(bytes) = r.bytes().await {
                            chunks.push(bytes.to_vec());
                        }
                    }
                }
                if chunks.len() == att.locators.len() {
                    if let Ok(plain) = fsmp_wire::decrypt_blob_chunks(&att.k_blob, &chunks) {
                        body_text = String::from_utf8_lossy(&plain).to_string();
                    }
                }
            }

            if let Some(pass) = authed.content.reply_pass_token {
                let mut map = self.contact_passes.write().await;
                map.entry(authed.content.sender_address.clone())
                    .or_default()
                    .push(pass);
            }

            // Skip recording if another of our own devices already recorded this msg_id
            let already_known = {
                let crdt = self.crdt.read().await;
                crdt.messages.contains_key(&authed.content.msg_id)
                    || crdt.shredded_ids.contains(&authed.content.msg_id)
            };

            if !already_known {
                let stored = StoredMessage {
                    msg_id: authed.content.msg_id,
                    thread_id: authed.content.thread_id,
                    from: authed.content.sender_address,
                    to: authed.content.recipient_address,
                    subject: authed.content.subject,
                    body_markdown: body_text,
                    sent_at_utc: authed.content.sent_at_utc,
                    auth_mode: authed.auth_mode,
                    compliance_audited: authed.content.compliance_audited,
                    compliance_notice: authed.content.compliance_notice,
                    folder: Folder::Inbox,
                    read: false,
                    starred: false,
                    labels: BTreeSet::new(),
                    legacy_downgraded: false,
                    shredded: false,
                };
                let _ = self
                    .apply_and_broadcast_mutation(CrdtMutation::RecordMessage { msg: stored })
                    .await;
                updated = true;
            }
        }

        if pull.next_cursor > after {
            *self.mail_cursor.write().await = pull.next_cursor;
            updated = true;
        }
        if updated {
            self.persist_state().await;
        }
    }

    async fn poll_crdt_queue(&self) {
        let after = *self.crdt_cursor.read().await;
        let url = format!(
            "{}/api/v1/relay/pull/{}?after={after}",
            self.config.relay_url,
            hex::encode(self.crdt_sync_tag)
        );
        let Ok(resp) = self.http.get(&url).send().await else {
            return;
        };
        let Ok(pull) = resp.json::<RelayPullResponse>().await else {
            return;
        };

        let now_ms = Utc::now().timestamp_millis().max(0) as u64;
        let mut applied_any = false;
        for f in pull.frames {
            let Ok(raw) = B64.decode(&f.data_base64) else {
                continue;
            };
            let Ok((kind, _, payload)) = unpack_fixed_frame(&raw) else {
                continue;
            };
            if kind != FrameKind::CrdtSync {
                continue;
            }
            let Ok(op) = ciborium::de::from_reader::<EncryptedCrdtOp, _>(payload.as_slice()) else {
                continue;
            };
            let mut crdt = self.crdt.write().await;
            if let Ok(true) = crdt.apply_remote_op(op, now_ms, &self.sync_key) {
                applied_any = true;
            }
        }

        if pull.next_cursor > after {
            *self.crdt_cursor.write().await = pull.next_cursor;
            applied_any = true;
        }
        if applied_any {
            self.persist_state().await;
        }
    }

    pub async fn send_cover_traffic_once(&self) {
        let mut dummy_tag = [0u8; 32];
        let mut dummy_payload = vec![0u8; 64];
        rand::rngs::OsRng.fill_bytes(&mut dummy_tag);
        rand::rngs::OsRng.fill_bytes(&mut dummy_payload);
        let coarse_ttl_day = ((Utc::now().timestamp() / 86_400) + 1) as u16;
        if let Ok(frame) = pack_fixed_frame(
            FrameKind::CoverTraffic,
            &dummy_tag,
            coarse_ttl_day,
            None,
            &dummy_payload,
            self.config.stamp_pow_bits,
        ) {
            let _ = self.post_frame(&frame).await;
        }
    }
}

fn derive_key(domain_sep: &[u8], seed: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(domain_sep);
    h.update(seed);
    *h.finalize().as_bytes()
}
