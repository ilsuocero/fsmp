//! Health, manifest, and deterministic Key Transparency HTTP handlers.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use fsmp_identity::DomainPolicy;
use fsmp_kt::{SignedTreeHead, WitnessCosignature};
use fsmp_transport::collect_system_metrics;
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

pub(crate) fn check_admin_auth(
    st: &DirectoryState,
    headers: &HeaderMap,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    if !check_admin(headers, &st.admin_token) {
        st.ops_log.push(
            "warn",
            "rejected admin request: invalid or missing bearer token",
        );
        return Err(err_resp(StatusCode::UNAUTHORIZED, "admin token required"));
    }
    if let Some(secret) = &st.admin_totp_secret {
        let code = headers
            .get("x-fsmp-totp")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                st.ops_log
                    .push("warn", "rejected admin request: missing TOTP header");
                err_resp(StatusCode::UNAUTHORIZED, "TOTP code required (X-FSMP-TOTP)")
            })?;
        let now = now_s();
        let step = fsmp_crypto::verify_totp_step(secret, code, now).map_err(|_| {
            st.ops_log
                .push("warn", "rejected admin request: invalid TOTP code");
            err_resp(StatusCode::UNAUTHORIZED, "invalid TOTP code")
        })?;
        let cur_step = now / 30;
        let mut used = st
            .used_totp_steps
            .lock()
            .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
        used.retain(|(s, _)| s.saturating_add(2) >= cur_step);
        if !used.insert((step, code.to_string())) {
            st.ops_log
                .push("warn", "rejected admin request: replayed TOTP code");
            return Err(err_resp(StatusCode::UNAUTHORIZED, "TOTP code already used"));
        }
    }
    Ok(())
}

pub(crate) fn err_resp(code: StatusCode, msg: &str) -> (StatusCode, Json<serde_json::Value>) {
    (code, Json(serde_json::json!({ "error": msg })))
}

pub async fn health(State(st): State<DirectoryState>) -> Json<serde_json::Value> {
    let policy = match st.manifest.policy {
        DomainPolicy::OrgOnly => "org_only",
        DomainPolicy::OpenProvider => "open_provider",
    };
    Json(serde_json::json!({
        "ok": true,
        "service": "fsmp-directory",
        "version": env!("CARGO_PKG_VERSION"),
        "fqdn": st.fqdn,
        "policy": policy,
        "totp_required": st.admin_totp_secret.is_some()
    }))
}

pub async fn get_manifest(State(st): State<DirectoryState>) -> Json<serde_json::Value> {
    Json(serde_json::json!(st.manifest))
}

/// Authenticated zero-PII operational telemetry endpoint.
/// Allowed on both `org_only` and `open_provider` nodes (exposes NO user identities).
pub async fn ops_metrics(
    State(st): State<DirectoryState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    check_admin_auth(&st, &headers)?;
    let now = now_s();
    let policy = match st.manifest.policy {
        DomainPolicy::OrgOnly => "org_only",
        DomainPolicy::OpenProvider => "open_provider",
    };
    let (tree_size, cosigs, active_invites) = st
        .db
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?
        .ops_counts(now)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let system = collect_system_metrics(
        st.started_at_s,
        now,
        st.data_dir.as_deref(),
        st.db_path.as_deref(),
    );
    let invites_val = if st.manifest.policy == DomainPolicy::OrgOnly {
        serde_json::Value::Number(active_invites.into())
    } else {
        serde_json::Value::Null
    };
    Ok(Json(serde_json::json!({
        "ok": true,
        "service": "fsmp-directory",
        "version": env!("CARGO_PKG_VERSION"),
        "fqdn": st.fqdn,
        "policy": policy,
        "totp_required": st.admin_totp_secret.is_some(),
        "system": system,
        "metrics": {
            "kt_tree_size": tree_size,
            "witness_cosigs": cosigs,
            "witness_quorum": st.manifest.witness_quorum,
            "active_invites": invites_val,
        },
        "logs": st.ops_log.snapshot(),
    })))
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
