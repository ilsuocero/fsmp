//! Inbound envelope verification enforcing short-lived attestations,
//! opt-in delivery receipts, and cryptographic `SenderTrustStatus`.

use fsmp_crypto::Ed25519PublicKey;
use fsmp_envelope::{open_frame, AuthMode, DeviceKeyState, EnvelopeKind, InnerEnvelope};
use fsmp_identity::{DomainPolicy, FsmpAddress, PinnedDomainAnchor, SenderTrustStatus};
use fsmp_vault::{MailboxDb, StoredAttachment, StoredMessage};

#[derive(Debug, thiserror::Error)]
pub enum BridgeEngineError {
    #[error("envelope: {0}")]
    Envelope(#[from] fsmp_envelope::EnvelopeError),
    #[error("identity: {0}")]
    Identity(#[from] fsmp_identity::IdentityError),
    #[error("vault: {0}")]
    Vault(#[from] fsmp_vault::VaultError),
    #[error("rejected unverified or revoked sender: {0}")]
    Rejected(String),
}

pub struct InboundOutcome {
    pub imap_uid: i64,
    pub message: StoredMessage,
    /// Always `None` unless the sender explicitly opted in AND the user consented.
    pub emitted_receipt: Option<InnerEnvelope>,
    /// Preserved intact when no automatic receipt is emitted.
    pub preserved_reply_pass: Option<Vec<u8>>,
}

/// Opens a `4096 B` frame, verifies sender identity strictly (no infinite cache!),
/// enforces `<= 72h` `MembershipAttestation` on `org_only` domains, never emits
/// automatic receipts, and persists the message encrypted with a stable IMAP UID.
pub fn process_inbound_frame(
    device: &mut DeviceKeyState,
    db: &MailboxDb,
    frame: &[u8],
    pinned_domain: Option<&PinnedDomainAnchor>,
    domain_policy: Option<DomainPolicy>,
    expected_sender_root: Option<&Ed25519PublicKey>,
    now_s: u64,
) -> Result<InboundOutcome, BridgeEngineError> {
    let (env, _selector) = open_frame(device, frame)?;
    let parsed_sender = FsmpAddress::parse(&env.sender_address)?;

    if env.sender_device_id != env.sender_device_grant.device_id {
        return Err(BridgeEngineError::Rejected(
            "sender_device_id does not match DeviceGrant.device_id".to_string(),
        ));
    }

    let trust_status = match parsed_sender {
        FsmpAddress::DomainAnchored { fqdn, .. } => {
            let anchor = pinned_domain.ok_or_else(|| {
                BridgeEngineError::Rejected(format!("missing pinned domain anchor for {fqdn}"))
            })?;
            if anchor.fqdn != fqdn {
                return Err(BridgeEngineError::Rejected(format!(
                    "anchor domain mismatch for {fqdn}"
                )));
            }
            let grant = &env.sender_device_grant;
            if domain_policy == Some(DomainPolicy::OrgOnly) {
                let att = env.sender_membership.as_ref().ok_or_else(|| {
                    BridgeEngineError::Rejected("org_only sender missing attestation".to_string())
                })?;
                att.verify(&anchor.root_pk, &env.sender_address, now_s)?;
                if let Some(expected_root) = expected_sender_root {
                    if att.user_root_pk != *expected_root {
                        return Err(BridgeEngineError::Rejected(
                            "attestation user_root_pk does not match expected_sender_root"
                                .to_string(),
                        ));
                    }
                }
                grant.verify(&att.user_root_pk, now_s)?;
                verify_envelope_auth(device, &env)?;
                if anchor.dnssec_verified {
                    SenderTrustStatus::VerifiedOrgDnssec {
                        fqdn,
                        attestation_expires_at_s: att.expires_at_s,
                    }
                } else {
                    SenderTrustStatus::VerifiedOrgTofu {
                        fqdn,
                        attestation_expires_at_s: att.expires_at_s,
                    }
                }
            } else {
                let expected_root = expected_sender_root.ok_or_else(|| {
                    BridgeEngineError::Rejected(
                        "missing KT-verified user_root_pk for open_provider sender".to_string(),
                    )
                })?;
                grant.verify(expected_root, now_s)?;
                verify_envelope_auth(device, &env)?;
                if anchor.dnssec_verified {
                    SenderTrustStatus::VerifiedOpenProvider { fqdn }
                } else {
                    SenderTrustStatus::VerifiedOpenProviderTofu { fqdn }
                }
            }
        }
        FsmpAddress::SelfCertifying { key_id, .. } => {
            let root = expected_sender_root.ok_or_else(|| {
                BridgeEngineError::Rejected("unknown self-certifying contact".to_string())
            })?;
            env.sender_device_grant.verify(root, now_s)?;
            verify_envelope_auth(device, &env)?;
            SenderTrustStatus::VerifiedSelfCertifying { key_id }
        }
    };

    let stored_atts: Vec<StoredAttachment> = env
        .attachments
        .into_iter()
        .map(|a| StoredAttachment {
            blob_id: a.blob_id,
            filename: a.filename,
            mime_type: a.mime_type,
            plain_size: a.plain_size,
            total_chunks: a.total_chunks,
            content_key: a.content_key,
            dropbox_url: String::new(),
        })
        .collect();
    let stored = StoredMessage {
        msg_id: env.msg_id,
        folder: if env.kind == EnvelopeKind::Mail {
            "INBOX".to_string()
        } else {
            "Control".to_string()
        },
        from: env.sender_address,
        to: env.headers.to,
        cc: env.headers.cc,
        subject: env.headers.subject,
        in_reply_to: env.headers.in_reply_to,
        references: env.headers.references,
        body_text: env.body.text_plain,
        body_html: env.body.text_html,
        attachments: stored_atts,
        sent_at_s: env.headers.sent_at_s,
        trust_status,
        read: false,
    };
    let imap_uid = db.insert_message(&stored)?;

    // Level 2 privacy invariant: NEVER emit automatic delivery receipts on decrypt
    // and NEVER burn `reply_pass_token` on automatic receipts.
    Ok(InboundOutcome {
        imap_uid,
        message: stored,
        emitted_receipt: None,
        preserved_reply_pass: env.reply_pass_token,
    })
}

fn verify_envelope_auth(
    device: &DeviceKeyState,
    env: &InnerEnvelope,
) -> Result<(), BridgeEngineError> {
    let grant = &env.sender_device_grant;
    match env.auth_mode {
        AuthMode::SignedNonRepudiable => {
            env.verify_non_repudiable(&grant.device_sign_pk)?;
        }
        AuthMode::Deniable2DH => {
            let mut ok = env
                .verify_deniable_2dh(&device.spk, &grant.device_xwing_pk)
                .is_ok();
            if !ok {
                for grace in &device.grace_spks {
                    if env
                        .verify_deniable_2dh(grace, &grant.device_xwing_pk)
                        .is_ok()
                    {
                        ok = true;
                        break;
                    }
                }
            }
            if !ok {
                return Err(BridgeEngineError::Rejected(
                    "invalid deniable 2-DH proof".to_string(),
                ));
            }
        }
    }
    Ok(())
}
