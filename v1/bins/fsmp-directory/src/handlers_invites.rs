//! Single-use Org Invite onboarding and employee-signed attestation self-renewal.

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use fsmp_crypto::{cbor_encode, Ed25519PublicKey, Ed25519Signature};
use fsmp_identity::{
    derive_subject_hash, DeviceGrant, DomainPolicy, FsmpAddress, MembershipAttestation,
};
use fsmp_kt::{KtEntry, KtEntryKind, SignedTreeHead};
use serde::{Deserialize, Serialize};

use crate::{
    db::{InviteRecord, UserDirectoryRecord},
    handlers_kt::{check_admin_auth, err_resp, now_s},
    handlers_users::open_register_signing_bytes,
    DirectoryState,
};

const MAX_RENEW_SKEW_S: u64 = 300;

pub fn self_renew_signing_bytes(
    fqdn: &str,
    canonical_address: &str,
    timestamp_s: u64,
) -> Result<Vec<u8>, fsmp_crypto::CryptoError> {
    #[derive(Serialize)]
    struct Body<'a> {
        tag: &'static str,
        fqdn: &'a str,
        address: &'a str,
        timestamp_s: u64,
    }
    cbor_encode(&Body {
        tag: "FSMP-V1-ATTEST-SELF-RENEW",
        fqdn,
        address: canonical_address,
        timestamp_s,
    })
}

#[derive(Debug, Deserialize)]
pub struct CreateInviteRequest {
    pub address: String,
    pub ttl_hours: Option<u64>,
    pub dropbox_url: Option<String>,
    pub ohttp_url: Option<String>,
}

pub async fn create_invite(
    State(st): State<DirectoryState>,
    headers: HeaderMap,
    Json(req): Json<CreateInviteRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if st.manifest.policy != DomainPolicy::OrgOnly {
        return Err(err_resp(
            StatusCode::FORBIDDEN,
            "invites apply only to org_only domains",
        ));
    }
    check_admin_auth(&st, &headers)?;
    let parsed = FsmpAddress::parse(&req.address)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, &e.to_string()))?;
    if parsed.fqdn() != Some(st.fqdn.as_str()) {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "address does not belong to this directory domain",
        ));
    }
    let canonical = parsed.canonical();
    let now = now_s();
    let ttl_h = req.ttl_hours.unwrap_or(24).clamp(1, 168);
    let expires_at_s = now.saturating_add(ttl_h * 3600);
    let dbx_url = req
        .dropbox_url
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("https://dbx.{}", st.fqdn));
    let ohttp_url = req
        .ohttp_url
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("https://ohttp.{}", st.fqdn));

    let code = hex::encode(fsmp_crypto::random_bytes::<24>());
    let code_hash = *blake3::hash(code.as_bytes()).as_bytes();
    let inv = InviteRecord {
        code_hash,
        address: canonical.clone(),
        dbx_url: dbx_url.clone(),
        ohttp_url: ohttp_url.clone(),
        created_at_s: now,
        expires_at_s,
        used_at_s: None,
    };

    let mut db = st
        .db
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    db.insert_invite(&inv)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;

    let payload = serde_json::json!({
        "fqdn": st.fqdn,
        "address": canonical,
        "dir_url": st.manifest.directory_url,
        "dbx_url": dbx_url,
        "ohttp_url": ohttp_url,
        "code": code,
        "expires_at_s": expires_at_s
    });
    let payload_bytes = serde_json::to_vec(&payload)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let invite_uri = format!("fsmp1://invite/{}", URL_SAFE_NO_PAD.encode(payload_bytes));

    Ok(Json(serde_json::json!({
        "ok": true,
        "invite_uri": invite_uri,
        "code": code,
        "address": canonical,
        "expires_at_s": expires_at_s
    })))
}

pub async fn list_invites(
    State(st): State<DirectoryState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if st.manifest.policy != DomainPolicy::OrgOnly {
        return Err(err_resp(
            StatusCode::FORBIDDEN,
            "open_provider directories do not expose user lists or invites",
        ));
    }
    check_admin_auth(&st, &headers)?;
    let db = st
        .db
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    let invites: Vec<serde_json::Value> = db
        .list_invites()
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?
        .into_iter()
        .map(|i| {
            serde_json::json!({
                "address": i.address,
                "dbx_url": i.dbx_url,
                "ohttp_url": i.ohttp_url,
                "created_at_s": i.created_at_s,
                "expires_at_s": i.expires_at_s,
                "used_at_s": i.used_at_s,
            })
        })
        .collect();
    let users: Vec<serde_json::Value> = db
        .list_users_admin()
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?
        .into_iter()
        .map(|u| {
            serde_json::json!({
                "address": u.address,
                "revoked": u.revoked,
                "revoked_at_s": u.revoked_at_s,
                "active_devices": u.devices.len(),
            })
        })
        .collect();
    let policy = match st.manifest.policy {
        DomainPolicy::OrgOnly => "org_only",
        DomainPolicy::OpenProvider => "open_provider",
    };
    Ok(Json(serde_json::json!({
        "fqdn": st.fqdn,
        "policy": policy,
        "tree_size": db.kt_log.len(),
        "invites": invites,
        "users": users
    })))
}

#[derive(Debug, Deserialize)]
pub struct RegisterInvitedRequest {
    pub invite_code: String,
    pub address: String,
    pub user_root_pk: Ed25519PublicKey,
    pub devices: Vec<DeviceGrant>,
    pub logical_time_s: u64,
    pub register_sig: Ed25519Signature,
}

pub async fn register_invited(
    State(st): State<DirectoryState>,
    Json(req): Json<RegisterInvitedRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let parsed = FsmpAddress::parse(&req.address)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, &e.to_string()))?;
    if parsed.fqdn() != Some(st.fqdn.as_str()) {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "address does not belong to this directory domain",
        ));
    }
    let canonical = parsed.canonical();
    let now = now_s();
    let msg =
        open_register_signing_bytes(&st.fqdn, &canonical, &req.user_root_pk, req.logical_time_s)
            .map_err(|e| err_resp(StatusCode::BAD_REQUEST, &e.to_string()))?;
    req.user_root_pk
        .verify(&msg, &req.register_sig)
        .map_err(|_| err_resp(StatusCode::UNAUTHORIZED, "invalid register_sig"))?;
    for g in &req.devices {
        g.verify(&req.user_root_pk, now)
            .map_err(|e| err_resp(StatusCode::BAD_REQUEST, &e.to_string()))?;
    }

    let code_hash = *blake3::hash(req.invite_code.trim().as_bytes()).as_bytes();
    let subject_hash = derive_subject_hash(&parsed);

    let mut db = st
        .db
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    let inv = db
        .get_invite(&code_hash)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?
        .ok_or_else(|| err_resp(StatusCode::UNAUTHORIZED, "invalid invite code"))?;
    if inv.address != canonical {
        return Err(err_resp(
            StatusCode::UNAUTHORIZED,
            "invite code does not match requested address",
        ));
    }
    if inv.used_at_s.is_some() {
        return Err(err_resp(StatusCode::CONFLICT, "invite code already used"));
    }
    if now > inv.expires_at_s {
        return Err(err_resp(StatusCode::UNAUTHORIZED, "invite code expired"));
    }
    if db
        .get_user(&subject_hash)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?
        .is_some()
    {
        return Err(err_resp(StatusCode::CONFLICT, "address already registered"));
    }
    let marked = db
        .mark_invite_used(&code_hash, now)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    if !marked {
        return Err(err_resp(StatusCode::CONFLICT, "invite code already used"));
    }

    let seq = db.kt_log.len() + 1;
    let entry = KtEntry {
        domain: st.fqdn.clone(),
        seq,
        logical_time_s: req.logical_time_s,
        kind: KtEntryKind::UserRegistration {
            subject_hash,
            user_root_pk: req.user_root_pk,
        },
    };
    let leaf_index = db
        .append_kt(entry.clone())
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let rec = UserDirectoryRecord {
        subject_hash,
        address: canonical.clone(),
        user_root_pk: req.user_root_pk,
        devices: req.devices,
        revoked: false,
        revoked_at_s: None,
        kt_leaf_index: leaf_index,
        kt_entry: entry,
    };
    db.upsert_user(&rec)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let sth = SignedTreeHead::sign(
        &st.domain_kp,
        st.fqdn.clone(),
        db.kt_log.len(),
        db.kt_log.root_hash(),
        now,
    )
    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let att = MembershipAttestation::issue(
        &st.domain_kp,
        st.fqdn.clone(),
        canonical,
        req.user_root_pk,
        now,
        now + 72 * 3600,
        db.kt_log.len(),
    )
    .map_err(|e| err_resp(StatusCode::BAD_REQUEST, &e.to_string()))?;
    drop(db);
    st.witness_notify.notify_one();

    Ok(Json(serde_json::json!({
        "ok": true,
        "subject_hash_hex": hex::encode(subject_hash),
        "kt_leaf_index": leaf_index,
        "sth": sth,
        "attestation": att
    })))
}

#[derive(Debug, Deserialize)]
pub struct SelfRenewRequest {
    pub address: String,
    pub timestamp_s: u64,
    pub sig_by_user_root: Ed25519Signature,
}

pub async fn self_renew_attestation(
    State(st): State<DirectoryState>,
    Json(req): Json<SelfRenewRequest>,
) -> Result<Json<MembershipAttestation>, (StatusCode, Json<serde_json::Value>)> {
    if st.manifest.policy != DomainPolicy::OrgOnly {
        return Err(err_resp(
            StatusCode::FORBIDDEN,
            "open_provider mailboxes do not use org attestations",
        ));
    }
    let now = now_s();
    let skew = now.abs_diff(req.timestamp_s);
    if skew > MAX_RENEW_SKEW_S {
        return Err(err_resp(StatusCode::UNAUTHORIZED, "timestamp out of range"));
    }
    let parsed = FsmpAddress::parse(&req.address)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, &e.to_string()))?;
    let canonical = parsed.canonical();
    let subject_hash = derive_subject_hash(&parsed);

    let db = st
        .db
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    let rec = db
        .get_user(&subject_hash)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, "user not found"))?;
    if rec.revoked {
        return Err(err_resp(StatusCode::FORBIDDEN, "user is revoked"));
    }
    let msg = self_renew_signing_bytes(&st.fqdn, &canonical, req.timestamp_s)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, &e.to_string()))?;
    rec.user_root_pk
        .verify(&msg, &req.sig_by_user_root)
        .map_err(|_| err_resp(StatusCode::UNAUTHORIZED, "invalid sig_by_user_root"))?;
    let att = MembershipAttestation::issue(
        &st.domain_kp,
        st.fqdn.clone(),
        canonical,
        rec.user_root_pk,
        now,
        now + 72 * 3600,
        db.kt_log.len(),
    )
    .map_err(|e| err_resp(StatusCode::BAD_REQUEST, &e.to_string()))?;
    Ok(Json(att))
}
