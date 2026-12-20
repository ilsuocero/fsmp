//! HTTP handlers for `fsmp-directory`. Zero listing/export/presence endpoints.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use fsmp_crypto::Ed25519PublicKey;
use fsmp_identity::{
    derive_subject_hash, DeviceGrant, DomainPolicy, FsmpAddress, MembershipAttestation,
};
use fsmp_kt::{InclusionProof, KtEntry, KtEntryKind, SignedTreeHead, WitnessCosignature};
use serde::{Deserialize, Serialize};

use crate::{db::UserDirectoryRecord, DirectoryState};

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn check_admin(headers: &HeaderMap, expected: &str) -> bool {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(|tok| fsmp_crypto::ct_eq(tok.as_bytes(), expected.as_bytes()))
        .unwrap_or(false)
}

fn err_resp(code: StatusCode, msg: &str) -> (StatusCode, Json<serde_json::Value>) {
    (code, Json(serde_json::json!({ "error": msg })))
}

pub async fn health() -> Json<serde_json::Value> {
    Json(
        serde_json::json!({ "ok": true, "service": "fsmp-directory", "version": env!("CARGO_PKG_VERSION") }),
    )
}

pub async fn get_manifest(State(st): State<DirectoryState>) -> Json<serde_json::Value> {
    Json(serde_json::json!(st.manifest))
}

#[derive(Debug, Deserialize)]
pub struct LookupRequest {
    pub subject_hash_hex: String,
}

#[derive(Debug, Serialize)]
pub struct LookupResponse {
    pub user_root_pk: Ed25519PublicKey,
    pub devices: Vec<DeviceGrant>,
    pub revoked: bool,
    pub revoked_at_s: Option<u64>,
    pub kt_entry: KtEntry,
    pub inclusion_proof: InclusionProof,
    pub sth: SignedTreeHead,
    pub witness_cosigs: Vec<WitnessCosignature>,
}

pub async fn lookup(
    State(st): State<DirectoryState>,
    Json(req): Json<LookupRequest>,
) -> Result<Json<LookupResponse>, (StatusCode, Json<serde_json::Value>)> {
    let raw_hash = hex::decode(req.subject_hash_hex.trim())
        .map_err(|_| err_resp(StatusCode::BAD_REQUEST, "invalid subject_hash_hex"))?;
    let subject_hash: [u8; 32] = raw_hash
        .try_into()
        .map_err(|_| err_resp(StatusCode::BAD_REQUEST, "subject_hash must be 32 bytes"))?;

    let db = st
        .db
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    let rec = db
        .get_user(&subject_hash)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, "not found"))?;

    let inclusion_proof = db
        .inclusion_proof(rec.kt_leaf_index)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let sth = SignedTreeHead::sign(
        &st.domain_kp,
        st.fqdn.clone(),
        db.kt_log.len(),
        db.kt_log.root_hash(),
        now_s(),
    )
    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let witness_cosigs = db
        .list_cosigs(sth.tree_size)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;

    Ok(Json(LookupResponse {
        user_root_pk: rec.user_root_pk,
        devices: rec.devices,
        revoked: rec.revoked,
        revoked_at_s: rec.revoked_at_s,
        kt_entry: rec.kt_entry,
        inclusion_proof,
        sth,
        witness_cosigs,
    }))
}

#[derive(Debug, Deserialize)]
pub struct RegisterRequest {
    pub address: String,
    pub user_root_pk: Ed25519PublicKey,
    pub devices: Vec<DeviceGrant>,
    pub logical_time_s: Option<u64>,
}

pub async fn register_user(
    State(st): State<DirectoryState>,
    headers: HeaderMap,
    Json(req): Json<RegisterRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if st.manifest.policy == DomainPolicy::OrgOnly && !check_admin(&headers, &st.admin_token) {
        return Err(err_resp(
            StatusCode::UNAUTHORIZED,
            "org_only domain requires admin bearer token",
        ));
    }
    let parsed = FsmpAddress::parse(&req.address)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, &e.to_string()))?;
    if parsed.fqdn() != Some(st.fqdn.as_str()) {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "address does not belong to this directory domain",
        ));
    }
    let t = req.logical_time_s.unwrap_or_else(now_s);
    for g in &req.devices {
        g.verify(&req.user_root_pk, t)
            .map_err(|e| err_resp(StatusCode::BAD_REQUEST, &e.to_string()))?;
    }

    let subject_hash = derive_subject_hash(&parsed);
    let mut db = st
        .db
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    if db
        .get_user(&subject_hash)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?
        .is_some()
    {
        return Err(err_resp(StatusCode::CONFLICT, "address already registered"));
    }

    let seq = db.kt_log.len() + 1;
    let entry = KtEntry {
        domain: st.fqdn.clone(),
        seq,
        logical_time_s: t,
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
        address: parsed.canonical(),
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
        t,
    )
    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;

    Ok(Json(serde_json::json!({
        "ok": true,
        "subject_hash_hex": hex::encode(subject_hash),
        "kt_leaf_index": leaf_index,
        "sth": sth
    })))
}

#[derive(Debug, Deserialize)]
pub struct RenewAttestRequest {
    pub address: String,
    pub ttl_s: Option<u64>,
    pub now_s: Option<u64>,
}

pub async fn renew_attestation(
    State(st): State<DirectoryState>,
    headers: HeaderMap,
    Json(req): Json<RenewAttestRequest>,
) -> Result<Json<MembershipAttestation>, (StatusCode, Json<serde_json::Value>)> {
    if !check_admin(&headers, &st.admin_token) {
        return Err(err_resp(StatusCode::UNAUTHORIZED, "admin token required"));
    }
    let parsed = FsmpAddress::parse(&req.address)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, &e.to_string()))?;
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
    let issued = req.now_s.unwrap_or_else(now_s);
    let ttl = req.ttl_s.unwrap_or(24 * 3600).min(72 * 3600);
    let att = MembershipAttestation::issue(
        &st.domain_kp,
        st.fqdn.clone(),
        rec.address,
        rec.user_root_pk,
        issued,
        issued + ttl,
        db.kt_log.len(),
    )
    .map_err(|e| err_resp(StatusCode::BAD_REQUEST, &e.to_string()))?;
    Ok(Json(att))
}

#[derive(Debug, Deserialize)]
pub struct RevokeRequest {
    pub address: String,
    pub revoked_at_s: Option<u64>,
}

pub async fn revoke_user(
    State(st): State<DirectoryState>,
    headers: HeaderMap,
    Json(req): Json<RevokeRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if !check_admin(&headers, &st.admin_token) {
        return Err(err_resp(StatusCode::UNAUTHORIZED, "admin token required"));
    }
    let parsed = FsmpAddress::parse(&req.address)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, &e.to_string()))?;
    let subject_hash = derive_subject_hash(&parsed);
    let revoked_at = req.revoked_at_s.unwrap_or_else(now_s);

    let mut db = st
        .db
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    let mut rec = db
        .get_user(&subject_hash)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, "user not found"))?;
    rec.revoked = true;
    rec.revoked_at_s = Some(revoked_at);
    rec.devices.clear();

    let seq = db.kt_log.len() + 1;
    let entry = KtEntry {
        domain: st.fqdn.clone(),
        seq,
        logical_time_s: revoked_at,
        kind: KtEntryKind::UserRevocation {
            subject_hash,
            revoked_at_s: revoked_at,
        },
    };
    let idx = db
        .append_kt(entry)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    db.upsert_user(&rec)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;

    let sth = SignedTreeHead::sign(
        &st.domain_kp,
        st.fqdn.clone(),
        db.kt_log.len(),
        db.kt_log.root_hash(),
        revoked_at,
    )
    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    Ok(Json(
        serde_json::json!({ "ok": true, "kt_leaf_index": idx, "sth": sth }),
    ))
}

pub async fn get_sth(
    State(st): State<DirectoryState>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let db = st
        .db
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    let sth = SignedTreeHead::sign(
        &st.domain_kp,
        st.fqdn.clone(),
        db.kt_log.len(),
        db.kt_log.root_hash(),
        now_s(),
    )
    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let cosigs = db
        .list_cosigs(sth.tree_size)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    Ok(Json(serde_json::json!({ "sth": sth, "cosigs": cosigs })))
}

#[derive(Debug, Deserialize)]
pub struct ConsistencyQuery {
    pub old_size: u64,
}

pub async fn get_consistency(
    State(st): State<DirectoryState>,
    Query(q): Query<ConsistencyQuery>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let db = st
        .db
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    let proof = db
        .consistency_proof(q.old_size)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, &e.to_string()))?;
    Ok(Json(serde_json::json!(proof)))
}

pub async fn store_cosignature(
    State(st): State<DirectoryState>,
    Json(cosig): Json<WitnessCosignature>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if !st.manifest.witnesses.contains(&cosig.witness_pk) {
        return Err(err_resp(StatusCode::FORBIDDEN, "untrusted witness"));
    }
    let mut db = st
        .db
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    if cosig.tree_size != db.kt_log.len()
        || !fsmp_crypto::ct_eq(&cosig.root_hash, &db.kt_log.root_hash())
    {
        return Err(err_resp(
            StatusCode::CONFLICT,
            "cosignature does not match current KT tree head",
        ));
    }
    let sth = SignedTreeHead::sign(
        &st.domain_kp,
        st.fqdn.clone(),
        cosig.tree_size,
        cosig.root_hash,
        cosig.cosigned_at_s,
    )
    .map_err(|e| err_resp(StatusCode::BAD_REQUEST, &e.to_string()))?;
    cosig
        .verify(&sth)
        .map_err(|_| err_resp(StatusCode::BAD_REQUEST, "invalid cosignature"))?;
    db.store_cosig(&cosig)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    Ok(Json(serde_json::json!({ "ok": true })))
}
