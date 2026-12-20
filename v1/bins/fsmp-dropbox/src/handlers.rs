//! HTTP handlers for `fsmp-dropbox` enforcing uniform 14-day TTL, exact 4096 B
//! frames, isolated lanes, and fail-closed Model B Archive Gateway checks.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use fsmp_crypto::{
    verify_blind_pass, verify_pow, BlindPassToken, Ed25519PublicKey, Ed25519Signature, PowProof,
};
use fsmp_envelope::{verify_and_archive, ArchiveProof, PublicOtk, FRAME_MAGIC, FRAME_SIZE};
use serde::Deserialize;

use crate::{
    db::{DropboxDbError, QuotaLane},
    DropboxState, UNIFORM_FRAME_TTL_S,
};

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn err_resp(code: StatusCode, msg: &str) -> (StatusCode, Json<serde_json::Value>) {
    (code, Json(serde_json::json!({ "error": msg })))
}

fn parse_hex_32(raw: &str, name: &str) -> Result<[u8; 32], (StatusCode, Json<serde_json::Value>)> {
    let bytes = hex::decode(raw.trim())
        .map_err(|_| err_resp(StatusCode::BAD_REQUEST, &format!("invalid {name}")))?;
    bytes
        .try_into()
        .map_err(|_| err_resp(StatusCode::BAD_REQUEST, &format!("{name} must be 32 bytes")))
}

fn check_rate_limit(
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

pub async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "ok": true,
        "service": "fsmp-dropbox",
        "version": env!("CARGO_PKG_VERSION"),
        "uniform_ttl_s": UNIFORM_FRAME_TTL_S
    }))
}

#[derive(Debug, Deserialize)]
pub struct UploadOtksRequest {
    pub mailbox_id_hex: String,
    pub auth_pk: Ed25519PublicKey,
    pub otks: Vec<PublicOtk>,
    pub sig: Ed25519Signature,
}

pub async fn upload_otks(
    State(st): State<DropboxState>,
    headers: HeaderMap,
    Json(req): Json<UploadOtksRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    check_rate_limit(&st, &headers)?;
    let mailbox_id = parse_hex_32(&req.mailbox_id_hex, "mailbox_id_hex")?;
    let msg = fsmp_crypto::derive_key("FSMP-V1-OTK-UPLOAD", &mailbox_id);
    req.auth_pk
        .verify(&msg, &req.sig)
        .map_err(|_| err_resp(StatusCode::UNAUTHORIZED, "invalid auth signature"))?;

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
pub struct DepositFrameRequest {
    pub mailbox_id_hex: String,
    pub frame_b64: String,
    pub blind_pass: Option<BlindPassToken>,
    pub pow: Option<PowProof>,
    pub archive_proof_b64: Option<String>,
}

pub async fn deposit_frame(
    State(st): State<DropboxState>,
    headers: HeaderMap,
    Json(req): Json<DepositFrameRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    check_rate_limit(&st, &headers)?;
    let mailbox_id = parse_hex_32(&req.mailbox_id_hex, "mailbox_id_hex")?;
    let frame = STANDARD
        .decode(req.frame_b64.trim())
        .map_err(|_| err_resp(StatusCode::BAD_REQUEST, "invalid frame_b64"))?;
    if frame.len() != FRAME_SIZE || frame[..4] != FRAME_MAGIC {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "frame must be exact 4096 B with FSM1 magic",
        ));
    }
    if !fsmp_crypto::ct_eq(&frame[4..36], &mailbox_id) {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "frame header mailbox_id mismatch",
        ));
    }

    let now = now_s();
    let (lane, lane_cap) = match (&req.blind_pass, &req.pow) {
        (Some(pass), None) => {
            verify_blind_pass(&st.config.pass_issuer_pk, pass, &mailbox_id, now)
                .map_err(|_| err_resp(StatusCode::UNAUTHORIZED, "invalid blind pass token"))?;
            (QuotaLane::Pass, st.config.pass_lane_cap_per_mailbox)
        }
        (None, Some(proof)) => {
            let mut challenge = Vec::with_capacity(32 + 32);
            challenge.extend_from_slice(&mailbox_id);
            challenge.extend_from_slice(blake3::hash(&frame).as_bytes());
            verify_pow(
                &challenge,
                proof,
                st.config.min_pow_m_kib,
                st.config.min_pow_t_cost,
                st.config.min_pow_bits,
            )
            .map_err(|_| err_resp(StatusCode::BAD_REQUEST, "invalid argon2id pow"))?;
            (QuotaLane::Pow, st.config.pow_lane_cap_per_mailbox)
        }
        _ => {
            return Err(err_resp(
                StatusCode::BAD_REQUEST,
                "provide exactly one of blind_pass or pow",
            ))
        }
    };

    let db = st
        .db
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;

    // Fail-closed Model B Org Archive Gateway check before accepting/storing.
    let worm_seq = if let Some(gw) = &st.config.archive_gateway {
        let proof_b64 = req.archive_proof_b64.as_deref().ok_or_else(|| {
            err_resp(
                StatusCode::BAD_REQUEST,
                "archive_required domain rejects frames missing archive_proof_b64",
            )
        })?;
        let raw_proof = STANDARD
            .decode(proof_b64.trim())
            .map_err(|_| err_resp(StatusCode::BAD_REQUEST, "invalid archive_proof_b64"))?;
        let proof = ArchiveProof::from_slice(&raw_proof)
            .map_err(|e| err_resp(StatusCode::BAD_REQUEST, &e.to_string()))?;
        let (last_seq, prev_hash) = db
            .archive_tip()
            .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
        let rec = verify_and_archive(
            &gw.archive_kp,
            &gw.gateway_sign_kp,
            &gw.org_fqdn,
            &frame,
            &proof,
            last_seq + 1,
            prev_hash,
            now,
        )
        .map_err(|e| err_resp(StatusCode::UNPROCESSABLE_ENTITY, &e.to_string()))?;
        db.append_archive_record(&rec)
            .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
        Some(rec.seq)
    } else {
        None
    };

    if let Some(pass) = &req.blind_pass {
        db.consume_pass_token(&pass.token_id, pass.expires_at_s)
            .map_err(|e| match e {
                DropboxDbError::PassReplayed => err_resp(StatusCode::CONFLICT, "pass already used"),
                other => err_resp(StatusCode::INTERNAL_SERVER_ERROR, &other.to_string()),
            })?;
    }

    // Uniform server-side 14-day TTL; client-supplied TTL fields are impossible.
    let expires_at_s = now + UNIFORM_FRAME_TTL_S;
    let frame_hash = db
        .insert_frame(&mailbox_id, lane, lane_cap, &frame, expires_at_s)
        .map_err(|e| match e {
            DropboxDbError::LaneFull => {
                err_resp(StatusCode::INSUFFICIENT_STORAGE, "quota lane full")
            }
            DropboxDbError::DuplicateFrame => err_resp(StatusCode::CONFLICT, "duplicate frame"),
            other => err_resp(StatusCode::INTERNAL_SERVER_ERROR, &other.to_string()),
        })?;

    Ok(Json(serde_json::json!({
        "ok": true,
        "frame_hash_hex": hex::encode(frame_hash),
        "lane": lane.as_str(),
        "expires_at_s": expires_at_s,
        "archive_seq": worm_seq
    })))
}

#[derive(Debug, Deserialize)]
pub struct PollFramesRequest {
    pub mailbox_id_hex: String,
    pub auth_pk: Ed25519PublicKey,
    pub sig: Ed25519Signature,
}

pub async fn poll_frames(
    State(st): State<DropboxState>,
    Json(req): Json<PollFramesRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let mailbox_id = parse_hex_32(&req.mailbox_id_hex, "mailbox_id_hex")?;
    let msg = fsmp_crypto::derive_key("FSMP-V1-POLL", &mailbox_id);
    req.auth_pk
        .verify(&msg, &req.sig)
        .map_err(|_| err_resp(StatusCode::UNAUTHORIZED, "invalid auth signature"))?;
    let db = st
        .db
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    db.verify_owner_exists(&mailbox_id, req.auth_pk.as_bytes())
        .map_err(|_| err_resp(StatusCode::UNAUTHORIZED, "unauthorized mailbox owner"))?;
    let frames = db
        .poll_frames(&mailbox_id, now_s())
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
    pub sig: Ed25519Signature,
}

pub async fn ack_frame(
    State(st): State<DropboxState>,
    Json(req): Json<AckFrameRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let mailbox_id = parse_hex_32(&req.mailbox_id_hex, "mailbox_id_hex")?;
    let frame_hash = parse_hex_32(&req.frame_hash_hex, "frame_hash_hex")?;
    let mut mat = [0u8; 64];
    mat[..32].copy_from_slice(&mailbox_id);
    mat[32..].copy_from_slice(&frame_hash);
    let msg = fsmp_crypto::derive_key("FSMP-V1-ACK", &mat);
    req.auth_pk
        .verify(&msg, &req.sig)
        .map_err(|_| err_resp(StatusCode::UNAUTHORIZED, "invalid auth signature"))?;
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

#[derive(Debug, Deserialize)]
pub struct UploadBlobRequest {
    pub blob_id_hex: String,
    pub data_b64: String,
}

pub async fn upload_blob(
    State(st): State<DropboxState>,
    headers: HeaderMap,
    Json(req): Json<UploadBlobRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    check_rate_limit(&st, &headers)?;
    let blob_id = parse_hex_32(&req.blob_id_hex, "blob_id_hex")?;
    let data = STANDARD
        .decode(req.data_b64.trim())
        .map_err(|_| err_resp(StatusCode::BAD_REQUEST, "invalid data_b64"))?;
    if data.len() > fsmp_crypto::BLOB_CHUNK_SIZE {
        return Err(err_resp(
            StatusCode::PAYLOAD_TOO_LARGE,
            "blob exceeds 256 KiB",
        ));
    }
    let db = st
        .db
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    db.store_blob(
        &blob_id,
        &data,
        now_s() + UNIFORM_FRAME_TTL_S,
        st.config.max_blobs_total,
    )
    .map_err(|_| err_resp(StatusCode::INSUFFICIENT_STORAGE, "blob storage full"))?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn get_blob(
    State(st): State<DropboxState>,
    Path(id_hex): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let blob_id = parse_hex_32(&id_hex, "blob_id")?;
    let db = st
        .db
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    let data = db
        .get_blob(&blob_id)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, "blob not found"))?;
    Ok(Json(
        serde_json::json!({ "data_b64": STANDARD.encode(data) }),
    ))
}

pub async fn get_archive_log(
    State(st): State<DropboxState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let authorized = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(|tok| fsmp_crypto::ct_eq(tok.as_bytes(), st.config.admin_token.as_bytes()))
        .unwrap_or(false);
    if !authorized {
        return Err(err_resp(StatusCode::UNAUTHORIZED, "admin token required"));
    }
    let db = st
        .db
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    let records = db
        .list_archive_records()
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    Ok(Json(serde_json::json!({ "records": records })))
}
