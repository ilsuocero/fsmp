//! Frame deposit, blob storage, and Model B archive log handlers for `fsmp-dropbox`.

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use fsmp_crypto::{verify_blind_pass, verify_pow, BlindPassToken, PowProof};
use fsmp_envelope::{verify_and_archive, ArchiveProof, FRAME_MAGIC, FRAME_SIZE};
use serde::Deserialize;

use crate::{
    db::{DropboxDbError, QuotaLane},
    handlers_owner::{check_rate_limit, err_resp, now_s, parse_hex_32},
    DropboxState, UNIFORM_FRAME_TTL_S,
};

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
            let (pow_m, pow_t, pow_b) = st.current_pow();
            verify_pow(&challenge, proof, pow_m, pow_t, pow_b)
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

    st.frames_deposited
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    Ok(Json(serde_json::json!({
        "ok": true,
        "frame_hash_hex": hex::encode(frame_hash),
        "lane": lane.as_str(),
        "expires_at_s": expires_at_s,
        "archive_seq": worm_seq
    })))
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
    st.blobs_uploaded
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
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
