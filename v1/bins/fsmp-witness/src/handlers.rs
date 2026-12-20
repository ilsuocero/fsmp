//! HTTP handlers for `fsmp-witness`.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use fsmp_crypto::Ed25519PublicKey;
use fsmp_kt::{ConsistencyProof, SignedTreeHead, WitnessState, WitnessVerdict};
use serde::Deserialize;

use crate::WitnessServiceState;

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn err_resp(code: StatusCode, msg: &str) -> (StatusCode, Json<serde_json::Value>) {
    (code, Json(serde_json::json!({ "error": msg })))
}

pub async fn health() -> Json<serde_json::Value> {
    Json(
        serde_json::json!({ "ok": true, "service": "fsmp-witness", "version": env!("CARGO_PKG_VERSION") }),
    )
}

pub async fn info(State(st): State<WitnessServiceState>) -> Json<serde_json::Value> {
    Json(serde_json::json!({ "witness_pk": st.kp.public_key() }))
}

#[derive(Debug, Deserialize)]
pub struct CosignRequest {
    pub domain_pk: Ed25519PublicKey,
    pub sth: SignedTreeHead,
    pub consistency_proof: Option<ConsistencyProof>,
}

pub async fn cosign(
    State(st): State<WitnessServiceState>,
    Json(req): Json<CosignRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let db = st
        .db
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    let prev = db
        .get_checkpoint(&req.sth.domain)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;

    let verdict = WitnessState::evaluate_and_cosign(
        &st.kp,
        &req.domain_pk,
        prev.as_ref(),
        &req.sth,
        req.consistency_proof.as_ref(),
        now_s(),
    )
    .map_err(|e| err_resp(StatusCode::BAD_REQUEST, &e.to_string()))?;

    match verdict {
        WitnessVerdict::Cosigned(cosig) => {
            db.put_checkpoint(&req.sth)
                .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
            Ok(Json(serde_json::json!({ "cosig": cosig })))
        }
        WitnessVerdict::Equivocation(proof) => Err((
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": "equivocation detected",
                "equivocation_proof": proof
            })),
        )),
    }
}

pub async fn get_checkpoint(
    State(st): State<WitnessServiceState>,
    Path(domain): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let db = st
        .db
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    let cp = db
        .get_checkpoint(&domain)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    match cp {
        Some(sth) => Ok(Json(serde_json::json!({ "sth": sth }))),
        None => Err(err_resp(StatusCode::NOT_FOUND, "no checkpoint")),
    }
}
