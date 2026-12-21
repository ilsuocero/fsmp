//! Encrypted-at-rest asynchronous Outbox queue ("Posta in uscita").
//! Frees the UI immediately while delivering E2EE frames and PADMÉ attachments in background.

use std::io::Write;
use std::path::{Path, PathBuf};

use fsmp_crypto::{
    derive_key, open_xchacha, random_bytes, seal_xchacha, DEFAULT_POW_BITS, DEFAULT_POW_M_KIB,
    DEFAULT_POW_T_COST, MAX_ATTACHMENT_BYTES, NONCE_SIZE,
};
use fsmp_identity::{DohResolver, FsmpAddress, SenderTrustStatus};
use fsmp_transport::{OhttpTransport, SsrfPolicy};
use fsmp_vault::{StoredAttachment, StoredMessage};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    app_state::AppRuntime,
    attachments::save_cached_blob,
    config::BridgeProfile,
    outbound::{deliver_mail_frames, OutboundMailRequest},
    serve::DEFAULT_DOH_ENDPOINTS,
    ui_api::now_s,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueuedOutboxJob {
    pub msg_id: [u8; 16],
    pub req: OutboundMailRequest,
}

fn outbox_job_path(data_dir: &Path, account: &str, uid: i64) -> PathBuf {
    data_dir
        .join("outbox")
        .join(format!("{}_{}.enc", AppRuntime::account_hash(account), uid))
}

fn save_outbox_job(
    data_dir: &Path,
    vault_mk: &[u8; 32],
    account: &str,
    uid: i64,
    job: &QueuedOutboxJob,
) -> Result<(), String> {
    let dir = data_dir.join("outbox");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let plain = Zeroizing::new(serde_json::to_vec(job).map_err(|e| e.to_string())?);
    let key = derive_key("FSMP-V1-OUTBOX-JOB", vault_mk);
    let nonce = random_bytes::<NONCE_SIZE>();
    let aad = format!("{account}:{uid}");
    let ct = seal_xchacha(&key, &nonce, &plain, aad.as_bytes()).map_err(|e| e.to_string())?;
    let mut buf = Vec::with_capacity(NONCE_SIZE + ct.len());
    buf.extend_from_slice(&nonce);
    buf.extend_from_slice(&ct);

    let path = outbox_job_path(data_dir, account, uid);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&path).map_err(|e| e.to_string())?;
    f.write_all(&buf).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())
}

fn load_outbox_job(
    data_dir: &Path,
    vault_mk: &[u8; 32],
    account: &str,
    uid: i64,
) -> Result<Option<QueuedOutboxJob>, String> {
    let path = outbox_job_path(data_dir, account, uid);
    if !path.exists() {
        return Ok(None);
    }
    let buf = std::fs::read(&path).map_err(|e| e.to_string())?;
    if buf.len() < NONCE_SIZE + 16 {
        return Err("outbox job truncated".to_string());
    }
    let nonce: [u8; NONCE_SIZE] = buf[..NONCE_SIZE]
        .try_into()
        .map_err(|_| "invalid outbox nonce".to_string())?;
    let key = derive_key("FSMP-V1-OUTBOX-JOB", vault_mk);
    let aad = format!("{account}:{uid}");
    let plain = Zeroizing::new(
        open_xchacha(&key, &nonce, &buf[NONCE_SIZE..], aad.as_bytes())
            .map_err(|_| "outbox job decryption failed".to_string())?,
    );
    serde_json::from_slice(&plain)
        .map(Some)
        .map_err(|e| e.to_string())
}

/// Best-effort deletion of a persisted encrypted Outbox job.
pub fn cleanup_outbox_job(data_dir: &Path, account: &str, uid: i64) {
    let _ = std::fs::remove_file(outbox_job_path(data_dir, account, uid));
}

/// Validates recipients & attachment quota, saves message in `Outbox`, persists encrypted job,
/// and spawns async background delivery so the UI returns immediately.
pub fn enqueue_outbox_send(
    rt: AppRuntime,
    prof: BridgeProfile,
    req: OutboundMailRequest,
) -> Result<i64, String> {
    let mut valid_count = 0usize;
    for raw in req.to.iter().chain(req.cc.iter()).chain(req.bcc.iter()) {
        FsmpAddress::parse(raw).map_err(|e| e.to_string())?;
        valid_count += 1;
    }
    if valid_count == 0 {
        return Err("enter at least one valid .fsmp.alt recipient".to_string());
    }
    let total_att_bytes: usize = req.attachments.iter().map(|a| a.bytes.len()).sum();
    if total_att_bytes > MAX_ATTACHMENT_BYTES {
        return Err(format!(
            "total attachment size ({total_att_bytes} B) exceeds 25 MiB limit"
        ));
    }

    let msg_id = random_bytes::<16>();
    let placeholders: Vec<StoredAttachment> = req
        .attachments
        .iter()
        .map(|a| StoredAttachment {
            blob_id: [0u8; 32],
            filename: a.filename.clone(),
            mime_type: a.mime_type.clone(),
            plain_size: a.bytes.len() as u64,
            total_chunks: 0,
            content_key: [0u8; 32],
            dropbox_url: String::new(),
        })
        .collect();
    let msg = StoredMessage {
        msg_id,
        folder: "Outbox".to_string(),
        from: prof.address.clone(),
        to: req.to.clone(),
        cc: req.cc.clone(),
        subject: req.subject.clone(),
        in_reply_to: req.in_reply_to.clone(),
        references: req.references.clone(),
        body_text: req.text_plain.clone(),
        body_html: req.text_html.clone(),
        attachments: placeholders,
        sent_at_s: now_s(),
        trust_status: SenderTrustStatus::Unverified {
            reason: "outbox-sending".to_string(),
        },
        read: true,
    };

    let db = rt.open_account_db(&prof)?;
    let uid = db.insert_message(&msg).map_err(|e| e.to_string())?;
    let mk = prof.vault_master_key().map_err(|e| e.to_string())?;
    let job = QueuedOutboxJob { msg_id, req };
    if let Err(e) = save_outbox_job(&rt.data_dir, &mk, &prof.address, uid, &job) {
        let _ = db.delete_by_uid(uid);
        return Err(e);
    }
    spawn_outbox_delivery(rt, prof, uid, job);
    Ok(uid)
}

/// Re-queues a message currently in `Outbox` for background delivery.
pub fn retry_outbox_message(rt: AppRuntime, prof: BridgeProfile, uid: i64) -> Result<(), String> {
    let db = rt.open_account_db(&prof)?;
    let (msg, _) = db
        .get_message_by_uid(uid)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "message not found".to_string())?;
    if msg.folder != "Outbox" {
        return Err("message is not in Outbox".to_string());
    }
    let mk = prof.vault_master_key().map_err(|e| e.to_string())?;
    let job = match load_outbox_job(&rt.data_dir, &mk, &prof.address, uid)? {
        Some(j) => j,
        None if msg.attachments.is_empty() => QueuedOutboxJob {
            msg_id: msg.msg_id,
            req: OutboundMailRequest {
                to: msg.to,
                cc: msg.cc,
                bcc: Vec::new(),
                subject: msg.subject,
                in_reply_to: msg.in_reply_to,
                references: msg.references,
                text_plain: msg.body_text,
                text_html: msg.body_html,
                attachments: Vec::new(),
                blind_pass: None,
                pow_m_kib: DEFAULT_POW_M_KIB,
                pow_t_cost: DEFAULT_POW_T_COST,
                pow_bits: DEFAULT_POW_BITS,
            },
        },
        None => {
            return Err("queued attachment payload missing; compose and send again".to_string());
        }
    };
    let _ = db.update_message_status(
        uid,
        "Outbox",
        SenderTrustStatus::Unverified {
            reason: "outbox-sending".to_string(),
        },
        None,
    );
    spawn_outbox_delivery(rt, prof, uid, job);
    Ok(())
}

fn spawn_outbox_delivery(rt: AppRuntime, prof: BridgeProfile, uid: i64, job: QueuedOutboxJob) {
    let plain_att_bytes: Vec<Vec<u8>> = job
        .req
        .attachments
        .iter()
        .map(|a| a.bytes.clone())
        .collect();
    tokio::task::spawn_blocking(move || {
        let Ok(local_rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        local_rt.block_on(async move {
            let result: Result<(usize, Vec<StoredAttachment>), String> = async {
                let ssrf = if rt.allow_local {
                    SsrfPolicy::for_local_tests()
                } else {
                    SsrfPolicy::default()
                };
                let doh: Vec<String> = DEFAULT_DOH_ENDPOINTS
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect();
                let resolver =
                    DohResolver::new(doh, rt.strict_dnssec).map_err(|e| e.to_string())?;
                let ohttp_cfg = OhttpTransport::fetch_config(&prof.ohttp_relay_url, ssrf)
                    .await
                    .map_err(|e| e.to_string())?;
                let transport = OhttpTransport::new(prof.ohttp_relay_url.clone(), ohttp_cfg, ssrf)
                    .map_err(|e| e.to_string())?;
                let dev = prof.device_state().map_err(|e| e.to_string())?;
                let db = rt.open_account_db(&prof)?;
                deliver_mail_frames(
                    &prof, &dev, &db, &resolver, &transport, &job.req, job.msg_id,
                )
                .await
            }
            .await;

            let Ok(db) = rt.open_account_db(&prof) else {
                return;
            };
            match result {
                Ok((frames, sent_atts)) => {
                    if !plain_att_bytes.is_empty() {
                        if let Ok(mk) = prof.vault_master_key() {
                            for (att, bytes) in sent_atts.iter().zip(plain_att_bytes.iter()) {
                                let _ = save_cached_blob(&rt.data_dir, &mk, &att.blob_id, bytes);
                            }
                        }
                    }
                    let _ = db.update_message_status(
                        uid,
                        "Sent",
                        SenderTrustStatus::Unverified {
                            reason: "local-sent".to_string(),
                        },
                        Some(sent_atts),
                    );
                    cleanup_outbox_job(&rt.data_dir, &prof.address, uid);
                    rt.mail_changed_notify.notify_waiters();
                    tracing::info!(
                        account = %prof.address,
                        uid,
                        frames,
                        "outbox message delivered to Sent"
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        account = %prof.address,
                        uid,
                        error = %e,
                        "outbox delivery failed"
                    );
                    let _ = db.update_message_status(
                        uid,
                        "Outbox",
                        SenderTrustStatus::Unverified {
                            reason: format!("outbox-failed: {e}"),
                        },
                        None,
                    );
                }
            }
        });
    });
}
