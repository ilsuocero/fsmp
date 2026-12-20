//! Health, manifest, and deterministic Key Transparency HTTP handlers.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use fsmp_kt::{SignedTreeHead, WitnessCosignature};
use serde::Deserialize;

use crate::DirectoryState;

pub(crate) fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn check_admin(headers: &HeaderMap, expected: &str) -> bool {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(|tok| fsmp_crypto::ct_eq(tok.as_bytes(), expected.as_bytes()))
        .unwrap_or(false)
}

pub(crate) fn err_resp(code: StatusCode, msg: &str) -> (StatusCode, Json<serde_json::Value>) {
    (code, Json(serde_json::json!({ "error": msg })))
}

pub async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "ok": true,
        "service": "fsmp-directory",
        "version": env!("CARGO_PKG_VERSION")
    }))
}

pub async fn get_manifest(State(st): State<DirectoryState>) -> Json<serde_json::Value> {
    Json(serde_json::json!(st.manifest))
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
