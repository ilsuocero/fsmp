//! Inbound polling, timestamped ACK/delete, and encrypted local OTK refill.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD, Engine};
use fsmp_crypto::XWingKeypair;
use fsmp_envelope::{open_frame, DeviceKeyState, PublicOtk};
use fsmp_identity::{DnsResolver, FsmpAddress};
use fsmp_transport::TransportAdapter;
use fsmp_vault::{MailboxDb, StoredAttachment};
use serde::Deserialize;

use crate::{
    attachments::{download_attachment_chunks, OverflowManifest, OVERFLOW_MANIFEST_MIME},
    config::BridgeProfile,
    engine::process_inbound_frame,
    outbound::resolve_verified_domain_recipient,
};

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn sign_owner_action(
    device: &DeviceKeyState,
    action: &str,
    extra: &[u8],
    timestamp_s: u64,
) -> fsmp_crypto::Ed25519Signature {
    let mut h = blake3::Hasher::new();
    h.update(b"FSMP-V1-DROPBOX-OWNER-AUTH");
    h.update(&(action.len() as u32).to_le_bytes());
    h.update(action.as_bytes());
    h.update(&device.mailbox_id);
    h.update(&(extra.len() as u32).to_le_bytes());
    h.update(extra);
    h.update(&timestamp_s.to_le_bytes());
    device.sign_kp.sign(h.finalize().as_bytes())
}

#[derive(Debug, Deserialize)]
struct PolledFrame {
    frame_hash_hex: String,
    frame_b64: String,
}

#[derive(Debug, Deserialize)]
struct PollResponse {
    frames: Vec<PolledFrame>,
}

/// Ensures at least `min_otks` single-use OTKs exist locally (encrypted in SQLite)
/// and uploads the public keys to the device's single authoritative Blind Dropbox.
pub async fn refill_otks_if_needed(
    profile: &mut BridgeProfile,
    device: &mut DeviceKeyState,
    db: &MailboxDb,
    transport: &dyn TransportAdapter,
    min_otks: usize,
) -> Result<usize, String> {
    let current = db.list_otk_ids().map_err(|e| e.to_string())?.len();
    if current >= min_otks {
        return Ok(0);
    }
    let needed = min_otks - current;
    let mut batch = Vec::with_capacity(needed);
    for _ in 0..needed {
        let otk_id = profile.next_otk_id;
        profile.next_otk_id = profile.next_otk_id.saturating_add(1);
        let kp = XWingKeypair::generate().map_err(|e| e.to_string())?;
        db.put_otk_secret(otk_id, &kp.to_secret_bytes())
            .map_err(|e| e.to_string())?;
        batch.push(PublicOtk {
            otk_id,
            xwing_pk: kp.public_key(),
        });
        device.insert_otk(otk_id, kp);
    }

    let ts = now_s();
    let sig = sign_owner_action(device, "otk-upload", &[], ts);
    let body = serde_json::to_vec(&serde_json::json!({
        "mailbox_id_hex": hex::encode(device.mailbox_id),
        "auth_pk": device.sign_kp.public_key(),
        "otks": batch,
        "timestamp_s": ts,
        "sig": sig
    }))
    .map_err(|e| e.to_string())?;
    let url = format!(
        "{}/v1/otk/upload",
        profile.dropbox_url.trim_end_matches('/')
    );
    let resp = transport
        .post_json(&url, &body)
        .await
        .map_err(|e| e.to_string())?;
    if resp.status != 200 {
        return Err(format!("otk upload rejected with HTTP {}", resp.status));
    }
    Ok(batch.len())
}

/// Polls queued frames from the Blind Dropbox, verifies sender DNSSEC/KT/Witness,
/// saves decrypted mail encrypted in `MailboxDb`, deletes consumed OTKs, and ACKs frames.
pub async fn poll_once(
    profile: &BridgeProfile,
    device: &mut DeviceKeyState,
    db: &MailboxDb,
    resolver: &dyn DnsResolver,
    transport: &dyn TransportAdapter,
) -> Result<usize, String> {
    let ts = now_s();
    let sig = sign_owner_action(device, "poll", &[], ts);
    let poll_body = serde_json::to_vec(&serde_json::json!({
        "mailbox_id_hex": hex::encode(device.mailbox_id),
        "auth_pk": device.sign_kp.public_key(),
        "timestamp_s": ts,
        "sig": sig
    }))
    .map_err(|e| e.to_string())?;
    let dbx_base = profile.dropbox_url.trim_end_matches('/');
    let resp = transport
        .post_json(&format!("{dbx_base}/v1/frames/poll"), &poll_body)
        .await
        .map_err(|e| e.to_string())?;
    if resp.status != 200 {
        return Err(format!("dropbox poll failed HTTP {}", resp.status));
    }
    let parsed: PollResponse = serde_json::from_slice(&resp.body).map_err(|e| e.to_string())?;

    let mut processed = 0usize;
    for pf in parsed.frames {
        let frame = STANDARD
            .decode(pf.frame_b64.trim())
            .map_err(|e| e.to_string())?;
        // Peek sender address using a cloned non-mutating device loaded with persisted OTKs.
        let mut peek_dev = load_device_with_otks(profile, db)?;
        let Ok((env_preview, used_sel)) = open_frame(&mut peek_dev, &frame) else {
            continue;
        };
        // Ensure active device also has the matched OTK loaded before final consume/zeroize.
        if used_sel > 0 && !device.has_otk(used_sel) {
            if let Some(sk) = db.peek_otk_secret(used_sel).map_err(|e| e.to_string())? {
                if let Ok(kp) = XWingKeypair::from_secret_bytes(&sk) {
                    device.insert_otk(used_sel, kp);
                }
            }
        }
        finish_frame(
            profile,
            device,
            db,
            resolver,
            transport,
            &pf.frame_hash_hex,
            &frame,
            &env_preview.sender_address,
            used_sel,
            ts,
        )
        .await?;
        processed += 1;
    }
    Ok(processed)
}

fn load_device_with_otks(
    profile: &BridgeProfile,
    db: &MailboxDb,
) -> Result<DeviceKeyState, String> {
    let mut temp = profile.device_state().map_err(|e| e.to_string())?;
    for otk_id in db.list_otk_ids().map_err(|e| e.to_string())? {
        if let Some(sk) = db.peek_otk_secret(otk_id).map_err(|e| e.to_string())? {
            if let Ok(kp) = XWingKeypair::from_secret_bytes(&sk) {
                temp.insert_otk(otk_id, kp);
            }
        }
    }
    Ok(temp)
}

#[allow(clippy::too_many_arguments)]
async fn finish_frame(
    _profile: &BridgeProfile,
    device: &mut DeviceKeyState,
    db: &MailboxDb,
    resolver: &dyn DnsResolver,
    transport: &dyn TransportAdapter,
    frame_hash_hex: &str,
    frame: &[u8],
    sender_addr_str: &str,
    used_sel: u64,
    now: u64,
) -> Result<(), String> {
    let parsed_sender = FsmpAddress::parse(sender_addr_str).map_err(|e| e.to_string())?;
    let outcome = match parsed_sender {
        FsmpAddress::DomainAnchored { ref fqdn, .. } => {
            let (pin, view) = resolve_verified_domain_recipient(
                &parsed_sender,
                fqdn,
                resolver,
                transport,
                db,
                now,
            )
            .await?;
            let resolved_anchor = resolver
                .resolve_anchor(fqdn)
                .await
                .map_err(|e| e.to_string())?;
            process_inbound_frame(
                device,
                db,
                frame,
                Some(&pin),
                Some(resolved_anchor.anchor.policy),
                Some(&view.user_root_pk),
                now,
            )
            .map_err(|e| e.to_string())?
        }
        FsmpAddress::SelfCertifying { ref key_id, .. } => {
            let card = db
                .get_contact_card(key_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("unknown self-certifying contact {key_id}"))?;
            process_inbound_frame(device, db, frame, None, None, Some(&card.user_root_pk), now)
                .map_err(|e| e.to_string())?
        }
    };

    let dbx_base = _profile.dropbox_url.trim_end_matches('/');
    if !outcome.message.attachments.is_empty() {
        let mut full_body = outcome.message.body_text.clone();
        let mut resolved = Vec::new();
        for mut att in outcome.message.attachments {
            att.dropbox_url = dbx_base.to_string();
            if att.mime_type == OVERFLOW_MANIFEST_MIME {
                match download_attachment_chunks(transport, dbx_base, outcome.message.msg_id, &att)
                    .await
                {
                    Ok(bytes) => {
                        if let Ok(manifest) = serde_json::from_slice::<OverflowManifest>(&bytes) {
                            full_body = manifest.body_text;
                            for r in manifest.attachments {
                                resolved.push(StoredAttachment {
                                    blob_id: r.blob_id,
                                    filename: r.filename,
                                    mime_type: r.mime_type,
                                    plain_size: r.plain_size,
                                    total_chunks: r.total_chunks,
                                    content_key: r.content_key,
                                    dropbox_url: dbx_base.to_string(),
                                });
                            }
                        } else {
                            tracing::warn!("invalid overflow manifest json");
                        }
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "failed fetching overflow manifest");
                        resolved.push(att);
                    }
                }
            } else {
                resolved.push(att);
            }
        }
        let _ = db.update_message_content(outcome.imap_uid, full_body, resolved);
    }

    if used_sel > 0 {
        let _ = db.delete_otk_secret(used_sel);
    }

    let hash_bytes = hex::decode(frame_hash_hex.trim()).map_err(|e| e.to_string())?;
    let ack_ts = now_s();
    let ack_sig = sign_owner_action(device, "ack", &hash_bytes, ack_ts);
    let ack_body = serde_json::to_vec(&serde_json::json!({
        "mailbox_id_hex": hex::encode(device.mailbox_id),
        "frame_hash_hex": frame_hash_hex,
        "auth_pk": device.sign_kp.public_key(),
        "timestamp_s": ack_ts,
        "sig": ack_sig
    }))
    .map_err(|e| e.to_string())?;
    let _ = transport
        .post_json(&format!("{dbx_base}/v1/frames/ack"), &ack_body)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}
