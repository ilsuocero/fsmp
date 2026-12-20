//! Timestamped replay-protected mailbox owner authentication for `fsmp-dropbox`.

use fsmp_crypto::{Ed25519PublicKey, Ed25519Signature};

/// Maximum clock skew accepted for mailbox owner API signatures (5 minutes).
pub const MAX_OWNER_AUTH_SKEW_S: u64 = 300;

/// Domain-separated canonical digest binding action, mailbox, extra payload, and timestamp.
pub fn owner_auth_digest(
    action: &str,
    mailbox_id: &[u8; 32],
    extra: &[u8],
    timestamp_s: u64,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"FSMP-V1-DROPBOX-OWNER-AUTH");
    h.update(&(action.len() as u32).to_le_bytes());
    h.update(action.as_bytes());
    h.update(mailbox_id);
    h.update(&(extra.len() as u32).to_le_bytes());
    h.update(extra);
    h.update(&timestamp_s.to_le_bytes());
    *h.finalize().as_bytes()
}

pub fn verify_owner_auth(
    auth_pk: &Ed25519PublicKey,
    sig: &Ed25519Signature,
    action: &str,
    mailbox_id: &[u8; 32],
    extra: &[u8],
    timestamp_s: u64,
    now_s: u64,
) -> Result<(), &'static str> {
    if now_s.abs_diff(timestamp_s) > MAX_OWNER_AUTH_SKEW_S {
        return Err("owner auth timestamp outside allowed skew window");
    }
    let digest = owner_auth_digest(action, mailbox_id, extra, timestamp_s);
    auth_pk
        .verify(&digest, sig)
        .map_err(|_| "invalid owner auth signature")
}
