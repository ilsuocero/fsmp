//! Owner, OTK, poll, and ack HTTP handlers for `fsmp-dropbox`.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use fsmp_crypto::{Ed25519PublicKey, Ed25519Signature};
use fsmp_envelope::PublicOtk;
use serde::Deserialize;

use crate::{auth::verify_owner_auth, DropboxState, UNIFORM_FRAME_TTL_S};

pub(crate) fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn err_resp(code: StatusCode, msg: &str) -> (StatusCode, Json<serde_json::Value>) {
    (code, Json(serde_json::json!({ "error": msg })))
}

pub(crate) fn parse_hex_32(
    raw: &str,
    name: &str,
) -> Result<[u8; 32], (StatusCode, Json<serde_json::Value>)> {
    let bytes = hex::decode(raw.trim())
        .map_err(|_| err_resp(StatusCode::BAD_REQUEST, &format!("invalid {name}")))?;
    bytes
        .try_into()
        .map_err(|_| err_resp(StatusCode::BAD_REQUEST, &format!("{name} must be 32 bytes")))
}

pub(crate) fn check_rate_limit(
    st: &DropboxState,
    headers: &HeaderMap,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let ip = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("unknown");
    if !st.limiter.check_and_record(ip) {
        return Err(err_resp(
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded",
        ));
    }
    Ok(())
}

pub async fn health(State(st): State<DropboxState>) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "ok": true,
        "service": "fsmp-dropbox",
        "version": env!("CARGO_PKG_VERSION"),
        "uniform_ttl_s": UNIFORM_FRAME_TTL_S,
        "pow": {
            "m_cost_kib": st.config.min_pow_m_kib,
            "t_cost": st.config.min_pow_t_cost,
            "difficulty_bits": st.config.min_pow_bits
        }
    }))
}

#[derive(Debug, Deserialize)]
pub struct UploadOtksRequest {
    pub mailbox_id_hex: String,
    pub auth_pk: Ed25519PublicKey,
    pub otks: Vec<PublicOtk>,
    pub timestamp_s: u64,
    pub sig: Ed25519Signature,
}

pub async fn upload_otks(
    State(st): State<DropboxState>,
    headers: HeaderMap,
    Json(req): Json<UploadOtksRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    check_rate_limit(&st, &headers)?;
    let mailbox_id = parse_hex_32(&req.mailbox_id_hex, "mailbox_id_hex")?;
    verify_owner_auth(
        &req.auth_pk,
        &req.sig,
        "otk-upload",
        &mailbox_id,
        &[],
        req.timestamp_s,
        now_s(),
    )
    .map_err(|e| err_resp(StatusCode::UNAUTHORIZED, e))?;

    let mut db = st
        .db
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    db.bind_or_check_owner(&mailbox_id, req.auth_pk.as_bytes())
        .map_err(|_| err_resp(StatusCode::UNAUTHORIZED, "mailbox owned by another key"))?;
    let inserted = db
        .insert_otks(&mailbox_id, &req.otks)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    Ok(Json(
        serde_json::json!({ "ok": true, "inserted": inserted }),
    ))
}

#[derive(Debug, Deserialize)]
pub struct ClaimOtkRequest {
    pub mailbox_id_hex: String,
}

pub async fn claim_otk(
    State(st): State<DropboxState>,
    headers: HeaderMap,
    Json(req): Json<ClaimOtkRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    check_rate_limit(&st, &headers)?;
    let mailbox_id = parse_hex_32(&req.mailbox_id_hex, "mailbox_id_hex")?;
    let mut db = st
        .db
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    let otk = db
        .claim_otk_atomic(&mailbox_id)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    Ok(Json(serde_json::json!({ "otk": otk })))
}

#[derive(Debug, Deserialize)]
pub struct PollFramesRequest {
    pub mailbox_id_hex: String,
    pub auth_pk: Ed25519PublicKey,
    pub timestamp_s: u64,
    pub sig: Ed25519Signature,
}

pub async fn poll_frames(
    State(st): State<DropboxState>,
    headers: HeaderMap,
    Json(req): Json<PollFramesRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    check_rate_limit(&st, &headers)?;
    let mailbox_id = parse_hex_32(&req.mailbox_id_hex, "mailbox_id_hex")?;
    let now = now_s();
    verify_owner_auth(
        &req.auth_pk,
        &req.sig,
        "poll",
        &mailbox_id,
        &[],
        req.timestamp_s,
        now,
    )
    .map_err(|e| err_resp(StatusCode::UNAUTHORIZED, e))?;

    let db = st
        .db
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    db.verify_owner_exists(&mailbox_id, req.auth_pk.as_bytes())
        .map_err(|_| err_resp(StatusCode::UNAUTHORIZED, "unauthorized mailbox owner"))?;
    let frames = db
        .poll_frames(&mailbox_id, now)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let json_frames: Vec<serde_json::Value> = frames
        .into_iter()
        .map(|(h, bytes, exp)| {
            serde_json::json!({
                "frame_hash_hex": h,
                "frame_b64": STANDARD.encode(bytes),
                "expires_at_s": exp
            })
        })
        .collect();
    Ok(Json(serde_json::json!({ "frames": json_frames })))
}

#[derive(Debug, Deserialize)]
pub struct AckFrameRequest {
    pub mailbox_id_hex: String,
    pub frame_hash_hex: String,
    pub auth_pk: Ed25519PublicKey,
    pub timestamp_s: u64,
    pub sig: Ed25519Signature,
}

pub async fn ack_frame(
    State(st): State<DropboxState>,
    headers: HeaderMap,
    Json(req): Json<AckFrameRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    check_rate_limit(&st, &headers)?;
    let mailbox_id = parse_hex_32(&req.mailbox_id_hex, "mailbox_id_hex")?;
    let frame_hash = parse_hex_32(&req.frame_hash_hex, "frame_hash_hex")?;
    verify_owner_auth(
        &req.auth_pk,
        &req.sig,
        "ack",
        &mailbox_id,
        &frame_hash,
        req.timestamp_s,
        now_s(),
    )
    .map_err(|e| err_resp(StatusCode::UNAUTHORIZED, e))?;

    let db = st
        .db
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    db.verify_owner_exists(&mailbox_id, req.auth_pk.as_bytes())
        .map_err(|_| err_resp(StatusCode::UNAUTHORIZED, "unauthorized mailbox owner"))?;
    let deleted = db
        .ack_frame(&mailbox_id, &frame_hash)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    Ok(Json(serde_json::json!({ "ok": true, "deleted": deleted })))
}
