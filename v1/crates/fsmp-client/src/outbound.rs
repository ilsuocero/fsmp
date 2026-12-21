//! Complete outbound send pipeline: DNSSEC DoH -> OHTTP Directory Lookup ->
//! KT + Witness Quorum Verification -> Atomic OTK Claim -> FSM1 (+ ArchiveProof) -> Deposit.

use std::collections::{HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD, Engine};
use fsmp_crypto::{
    derive_mailbox_id, solve_pow, BlindPassToken, Ed25519PublicKey, MAX_ATTACHMENT_BYTES,
};
use fsmp_envelope::{
    build_archive_proof, seal_frame, AttachmentRef, AuthMode, DeviceKeyState, EnvelopeKind,
    InnerEnvelope, MailBody, MailHeaders, PublicOtk,
};
use fsmp_identity::{
    derive_subject_hash, ComplianceMode, DeviceGrant, DnsResolver, DomainPolicy, FsmpAddress,
    PinnedDomainAnchor, SenderTrustStatus,
};
use fsmp_kt::{
    leaf_hash, verify_inclusion, verify_witness_quorum, InclusionProof, KtEntry, KtEntryKind,
    SignedTreeHead, WitnessCosignature,
};
use fsmp_transport::TransportAdapter;
use fsmp_vault::{MailboxDb, StoredAttachment, StoredMessage};
use serde::{Deserialize, Serialize};

use crate::{
    attachments::{
        upload_attachment_chunks, OutboundAttachment, OverflowManifest, INLINE_BODY_SOFT_LIMIT,
        OVERFLOW_MANIFEST_FILENAME, OVERFLOW_MANIFEST_MIME,
    },
    config::BridgeProfile,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundMailRequest {
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    pub subject: String,
    pub in_reply_to: Option<String>,
    pub references: Vec<String>,
    pub text_plain: String,
    pub text_html: Option<String>,
    pub attachments: Vec<OutboundAttachment>,
    pub blind_pass: Option<BlindPassToken>,
    pub pow_m_kib: u32,
    pub pow_t_cost: u32,
    pub pow_bits: u8,
}

#[derive(Debug, Deserialize)]
pub struct DirectoryLookupView {
    pub user_root_pk: Ed25519PublicKey,
    pub devices: Vec<DeviceGrant>,
    pub revoked: bool,
    pub kt_entry: KtEntry,
    pub inclusion_proof: InclusionProof,
    pub sth: SignedTreeHead,
    pub witness_cosigs: Vec<WitnessCosignature>,
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Resolves & verifies a domain-anchored recipient via DNSSEC + OHTTP + KT + Witness quorum.
pub async fn resolve_verified_domain_recipient(
    address: &FsmpAddress,
    fqdn: &str,
    resolver: &dyn DnsResolver,
    transport: &dyn TransportAdapter,
    db: &MailboxDb,
    now: u64,
) -> Result<(PinnedDomainAnchor, DirectoryLookupView), String> {
    let resolved = resolver
        .resolve_anchor(fqdn)
        .await
        .map_err(|e| format!("dns resolution failed for {fqdn}: {e}"))?;

    let anchor = match db
        .get_pinned_anchor(fqdn)
        .map_err(|e| format!("vault anchor read error: {e}"))?
    {
        Some(existing) => {
            existing
                .check_matches_resolved(&resolved.anchor.domain_root_pk, resolved.dnssec_validated)
                .map_err(|e| format!("pinned root mismatch for {fqdn}: {e}"))?;
            if !existing.dnssec_verified && resolved.dnssec_validated {
                let mut upgraded = existing;
                upgraded.dnssec_verified = true;
                db.put_pinned_anchor(&upgraded)
                    .map_err(|e| format!("vault anchor upgrade error: {e}"))?;
                upgraded
            } else {
                existing
            }
        }
        None => {
            let new_pin = PinnedDomainAnchor {
                fqdn: fqdn.to_string(),
                root_pk: resolved.anchor.domain_root_pk,
                compliance: resolved.anchor.compliance,
                archive_pk: resolved.anchor.archive_pk.clone(),
                dnssec_verified: resolved.dnssec_validated,
                pinned_at_s: now,
            };
            db.put_pinned_anchor(&new_pin)
                .map_err(|e| format!("vault anchor pin error: {e}"))?;
            new_pin
        }
    };

    let subject_hash = derive_subject_hash(address);
    let lookup_url = format!(
        "{}/v1/lookup",
        resolved.anchor.directory_url.trim_end_matches('/')
    );
    let body = serde_json::to_vec(&serde_json::json!({
        "subject_hash_hex": hex::encode(subject_hash)
    }))
    .map_err(|e| e.to_string())?;
    let resp = transport
        .post_json(&lookup_url, &body)
        .await
        .map_err(|e| format!("ohttp lookup failed: {e}"))?;
    if resp.status != 200 {
        return Err(format!("directory lookup returned HTTP {}", resp.status));
    }
    let view: DirectoryLookupView =
        serde_json::from_slice(&resp.body).map_err(|e| format!("invalid lookup json: {e}"))?;
    if view.revoked {
        return Err(format!("recipient {} is revoked", address.canonical()));
    }

    view.sth
        .verify(&anchor.root_pk)
        .map_err(|e| format!("invalid directory STH: {e}"))?;
    let lh = leaf_hash(&view.kt_entry).map_err(|e| e.to_string())?;
    verify_inclusion(&lh, &view.inclusion_proof, &view.sth.root_hash)
        .map_err(|e| format!("invalid KT inclusion proof: {e}"))?;
    if resolved.anchor.witness_quorum > 0 {
        verify_witness_quorum(
            &view.sth,
            &view.witness_cosigs,
            &resolved.anchor.witnesses,
            resolved.anchor.witness_quorum as usize,
        )
        .map_err(|e| format!("witness quorum check failed: {e}"))?;
    }

    // Bind the KT leaf directly to (subject_hash, view.user_root_pk) so a malicious
    // Directory cannot pair a valid inclusion proof for another user with a forged key.
    let kt_bound = matches!(
        &view.kt_entry.kind,
        KtEntryKind::UserRegistration {
            subject_hash: h,
            user_root_pk: pk,
        } if fsmp_crypto::ct_eq(h, &subject_hash) && pk == &view.user_root_pk
    );
    if !kt_bound {
        return Err("KT entry does not match requested subject_hash and user_root_pk".to_string());
    }

    // Prevent silent user_root_pk swaps once pinned locally.
    if let Some(pinned_user_pk) = db
        .get_user_root_pin(&subject_hash)
        .map_err(|e| format!("user root pin read failed: {e}"))?
    {
        if pinned_user_pk != view.user_root_pk {
            return Err(format!(
                "pinned user_root_pk mismatch for {}",
                address.canonical()
            ));
        }
    }

    // Cryptographically verify every DeviceGrant under view.user_root_pk before sealing.
    for grant in &view.devices {
        grant
            .verify(&view.user_root_pk, now)
            .map_err(|e| format!("invalid device grant for {}: {e}", address.canonical()))?;
    }

    db.put_user_root_pin(&subject_hash, &view.user_root_pk)
        .map_err(|e| format!("user root pin save failed: {e}"))?;
    Ok((anchor, view))
}

async fn resolve_dropbox_pow(
    transport: &dyn TransportAdapter,
    dbx_base: &str,
    fallback: (u32, u32, u8),
) -> (u32, u32, u8) {
    let Ok(resp) = transport.get_bytes(&format!("{dbx_base}/v1/health")).await else {
        return fallback;
    };
    if resp.status != 200 {
        return fallback;
    }
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&resp.body) else {
        return fallback;
    };
    let pow = &v["pow"];
    let (Some(m), Some(t), Some(b)) = (
        pow["m_cost_kib"].as_u64(),
        pow["t_cost"].as_u64(),
        pow["difficulty_bits"].as_u64(),
    ) else {
        return fallback;
    };
    if (1_024..=32_768).contains(&m) && (1..=4).contains(&t) && (4..=14).contains(&b) {
        (m as u32, t as u32, b as u8)
    } else {
        fallback
    }
}

/// Delivers E2EE frames and attachments for an existing `msg_id` via OHTTP + Blind Dropbox.
pub async fn deliver_mail_frames(
    profile: &BridgeProfile,
    sender_dev: &DeviceKeyState,
    db: &MailboxDb,
    resolver: &dyn DnsResolver,
    transport: &dyn TransportAdapter,
    req: &OutboundMailRequest,
    msg_id: [u8; 16],
) -> Result<(usize, Vec<StoredAttachment>), String> {
    let now = now_s();
    let mut seen = HashSet::new();
    let mut envelope_rcpts = Vec::new();
    for raw in req.to.iter().chain(req.cc.iter()).chain(req.bcc.iter()) {
        let parsed = FsmpAddress::parse(raw).map_err(|e| e.to_string())?;
        if seen.insert(parsed.canonical()) {
            envelope_rcpts.push(parsed);
        }
    }
    if envelope_rcpts.is_empty() {
        return Err("no valid .fsmp.alt recipients".to_string());
    }
    let total_att_bytes: usize = req.attachments.iter().map(|a| a.bytes.len()).sum();
    if total_att_bytes > MAX_ATTACHMENT_BYTES {
        return Err(format!(
            "total attachment size ({total_att_bytes} B) exceeds 25 MiB limit"
        ));
    }
    let use_manifest = !req.attachments.is_empty() || req.text_plain.len() > INLINE_BODY_SOFT_LIMIT;
    let inline_body = if use_manifest {
        String::new()
    } else {
        req.text_plain.clone()
    };
    let mut deposited_frames = 0usize;
    let mut sent_attachments: Vec<StoredAttachment> = Vec::new();
    let mut uploaded_by_dbx: HashMap<String, Vec<AttachmentRef>> = HashMap::new();
    let mut pow_by_dbx: HashMap<String, (u32, u32, u8)> = HashMap::new();

    for rcpt in &envelope_rcpts {
        let (devices, archive_pk_opt) = match rcpt {
            FsmpAddress::DomainAnchored { fqdn, .. } => {
                let (anchor, view) =
                    resolve_verified_domain_recipient(rcpt, fqdn, resolver, transport, db, now)
                        .await?;
                let ak = if anchor.compliance == ComplianceMode::ArchiveRequired {
                    anchor.archive_pk
                } else {
                    None
                };
                (view.devices, ak)
            }
            FsmpAddress::SelfCertifying { key_id, .. } => {
                let card = db
                    .get_contact_card(key_id)
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| format!("missing pinned ContactCard for {key_id}"))?;
                card.verify(now).map_err(|e| e.to_string())?;
                (card.devices, None)
            }
        };

        for grant in &devices {
            let dbx_base = grant.dropbox_url.trim_end_matches('/');
            let env_atts = if !use_manifest {
                Vec::new()
            } else if let Some(cached) = uploaded_by_dbx.get(dbx_base) {
                cached.clone()
            } else {
                let mut user_refs = Vec::with_capacity(req.attachments.len());
                for att in &req.attachments {
                    let r = upload_attachment_chunks(transport, dbx_base, msg_id, att).await?;
                    if sent_attachments.len() < req.attachments.len() {
                        sent_attachments.push(StoredAttachment {
                            blob_id: r.blob_id,
                            filename: r.filename.clone(),
                            mime_type: r.mime_type.clone(),
                            plain_size: r.plain_size,
                            total_chunks: r.total_chunks,
                            content_key: r.content_key,
                            dropbox_url: dbx_base.to_string(),
                        });
                    }
                    user_refs.push(r);
                }
                let manifest = OverflowManifest {
                    body_text: req.text_plain.clone(),
                    attachments: user_refs,
                };
                let manifest_bytes = serde_json::to_vec(&manifest).map_err(|e| e.to_string())?;
                let manifest_att = OutboundAttachment {
                    filename: OVERFLOW_MANIFEST_FILENAME.to_string(),
                    mime_type: OVERFLOW_MANIFEST_MIME.to_string(),
                    bytes: manifest_bytes,
                };
                let mref =
                    upload_attachment_chunks(transport, dbx_base, msg_id, &manifest_att).await?;
                let refs = vec![mref];
                uploaded_by_dbx.insert(dbx_base.to_string(), refs.clone());
                refs
            };
            let mailbox_id = derive_mailbox_id(&grant.device_xwing_pk);
            let claim_body = serde_json::to_vec(&serde_json::json!({
                "mailbox_id_hex": hex::encode(mailbox_id)
            }))
            .map_err(|e| e.to_string())?;
            let claimed_otk: Option<PublicOtk> = transport
                .post_json(&format!("{dbx_base}/v1/otk/claim"), &claim_body)
                .await
                .ok()
                .filter(|r| r.status == 200)
                .and_then(|r| serde_json::from_slice::<serde_json::Value>(&r.body).ok())
                .and_then(|v| serde_json::from_value(v["otk"].clone()).ok());

            let mut env = InnerEnvelope {
                version: 1,
                msg_id,
                kind: EnvelopeKind::Mail,
                auth_mode: AuthMode::SignedNonRepudiable,
                sender_address: profile.address.clone(),
                sender_device_id: sender_dev.device_id,
                sender_device_grant: profile.device_grant.clone(),
                sender_membership: if profile.domain_policy == Some(DomainPolicy::OrgOnly) {
                    profile.membership_attestation.clone()
                } else {
                    None
                },
                auth_proof: Vec::new(),
                headers: MailHeaders {
                    to: req.to.clone(),
                    cc: req.cc.clone(),
                    subject: req.subject.clone(),
                    in_reply_to: req.in_reply_to.clone(),
                    references: req.references.clone(),
                    sent_at_s: now,
                },
                body: MailBody {
                    text_plain: inline_body.clone(),
                    text_html: req.text_html.clone(),
                },
                attachments: env_atts,
                receipt_requested: false,
                reply_pass_token: None,
            };
            env.sign_non_repudiable(&sender_dev.sign_kp)
                .map_err(|e| e.to_string())?;

            let otk_ref = claimed_otk.as_ref().map(|o| (o.otk_id, &o.xwing_pk));
            let sealed = seal_frame(&mailbox_id, &grant.device_xwing_pk, otk_ref, &env)
                .map_err(|e| e.to_string())?;
            let archive_proof_b64 = match &archive_pk_opt {
                Some(ak) => {
                    let p = build_archive_proof(ak, &sealed.frame, &sealed.cek)
                        .map_err(|e| e.to_string())?;
                    Some(STANDARD.encode(&p.bytes))
                }
                None => None,
            };

            let mut deposit = serde_json::json!({
                "mailbox_id_hex": hex::encode(mailbox_id),
                "frame_b64": STANDARD.encode(sealed.frame),
                "archive_proof_b64": archive_proof_b64
            });
            if let Some(pass) = &req.blind_pass {
                deposit["blind_pass"] = serde_json::to_value(pass).map_err(|e| e.to_string())?;
            } else {
                let (pow_m, pow_t, pow_b) = if let Some(&cached) = pow_by_dbx.get(dbx_base) {
                    cached
                } else {
                    let p = resolve_dropbox_pow(
                        transport,
                        dbx_base,
                        (req.pow_m_kib, req.pow_t_cost, req.pow_bits),
                    )
                    .await;
                    pow_by_dbx.insert(dbx_base.to_string(), p);
                    p
                };
                let mut challenge = Vec::with_capacity(64);
                challenge.extend_from_slice(&mailbox_id);
                challenge.extend_from_slice(blake3::hash(&sealed.frame).as_bytes());
                let pow = solve_pow(&challenge, pow_m, pow_t, pow_b).map_err(|e| e.to_string())?;
                deposit["pow"] = serde_json::to_value(pow).map_err(|e| e.to_string())?;
            }

            let dep_body = serde_json::to_vec(&deposit).map_err(|e| e.to_string())?;
            let dep_resp = transport
                .post_json(&format!("{dbx_base}/v1/frames"), &dep_body)
                .await
                .map_err(|e| format!("dropbox deposit failed: {e}"))?;
            let is_retry_dup = dep_resp.status == 409
                && String::from_utf8_lossy(&dep_resp.body).contains("duplicate frame");
            if dep_resp.status != 200 && !is_retry_dup {
                return Err(format!(
                    "dropbox deposit rejected with HTTP {}: {}",
                    dep_resp.status,
                    String::from_utf8_lossy(&dep_resp.body)
                ));
            }
            deposited_frames += 1;
        }
    }

    Ok((deposited_frames, sent_attachments))
}

/// Sends an E2EE mail to all deduplicated `To`/`Cc`/`Bcc` recipients via OHTTP + Blind Dropbox.
/// `Bcc` recipients receive sealed frames but are NEVER written into `headers.to`/`headers.cc`.
pub async fn send_mail(
    profile: &BridgeProfile,
    sender_dev: &DeviceKeyState,
    db: &MailboxDb,
    resolver: &dyn DnsResolver,
    transport: &dyn TransportAdapter,
    req: &OutboundMailRequest,
) -> Result<(i64, usize), String> {
    let msg_id = fsmp_crypto::random_bytes::<16>();
    let (deposited_frames, sent_attachments) =
        deliver_mail_frames(profile, sender_dev, db, resolver, transport, req, msg_id).await?;
    let sent_msg = StoredMessage {
        msg_id,
        folder: "Sent".to_string(),
        from: profile.address.clone(),
        to: req.to.clone(),
        cc: req.cc.clone(),
        subject: req.subject.clone(),
        in_reply_to: req.in_reply_to.clone(),
        references: req.references.clone(),
        body_text: req.text_plain.clone(),
        body_html: req.text_html.clone(),
        attachments: sent_attachments,
        sent_at_s: now_s(),
        trust_status: SenderTrustStatus::Unverified {
            reason: "local-sent".to_string(),
        },
        read: true,
    };
    let uid = db.insert_message(&sent_msg).map_err(|e| e.to_string())?;
    Ok((uid, deposited_frames))
}
