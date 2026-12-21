//! HTTP handlers for `fsmp-witness`.

use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use fsmp_crypto::Ed25519PublicKey;
use fsmp_kt::{ConsistencyProof, SignedTreeHead, WitnessState, WitnessVerdict};
use fsmp_transport::collect_system_metrics;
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

pub async fn ops_metrics(
    State(st): State<WitnessServiceState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let bearer = headers.get("authorization").and_then(|v| v.to_str().ok());
    let totp = headers.get("x-fsmp-totp").and_then(|v| v.to_str().ok());
    let now = now_s();
    st.ops_auth.check(bearer, totp, now).map_err(|msg| {
        st.ops_log
            .push("warn", format!("rejected ops request: {msg}"));
        err_resp(StatusCode::UNAUTHORIZED, msg)
    })?;
    let domains_monitored = st
        .db
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?
        .count_checkpoints()
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let system = collect_system_metrics(
        st.started_at_s,
        now,
        st.data_dir.as_deref(),
        st.db_path.as_deref(),
    );
    Ok(Json(serde_json::json!({
        "ok": true,
        "service": "fsmp-witness",
        "version": env!("CARGO_PKG_VERSION"),
        "totp_required": st.ops_auth.totp_required(),
        "system": system,
        "metrics": {
            "domains_monitored": domains_monitored,
            "cosigs_issued": st.cosigs_issued.load(Ordering::Relaxed),
            "equivocations_detected": st.equivocations_detected.load(Ordering::Relaxed),
        },
        "logs": st.ops_log.snapshot(),
    })))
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
            st.cosigs_issued.fetch_add(1, Ordering::Relaxed);
            st.ops_log
                .push("info", format!("cosigned tree_size={}", req.sth.tree_size));
            Ok(Json(serde_json::json!({ "cosig": cosig })))
        }
        WitnessVerdict::Equivocation(proof) => {
            st.equivocations_detected.fetch_add(1, Ordering::Relaxed);
            st.ops_log.push(
                "error",
                format!("EQUIVOCATION detected for tree_size={}", req.sth.tree_size),
            );
            Err((
                StatusCode::CONFLICT,
                Json(serde_json::json!({
                    "error": "equivocation detected",
                    "equivocation_proof": proof
                })),
            ))
        }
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
