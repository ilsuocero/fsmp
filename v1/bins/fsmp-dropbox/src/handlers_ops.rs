//! Zero-PII operational telemetry, GC/VACUUM, and live PoW/rate-limit tuning for `fsmp-dropbox`.

use std::sync::atomic::Ordering;

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use fsmp_transport::collect_system_metrics;
use serde::Deserialize;

use crate::{
    handlers_owner::{err_resp, now_s},
    DropboxState,
};

fn check_ops_auth(
    st: &DropboxState,
    headers: &HeaderMap,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let bearer = headers.get("authorization").and_then(|v| v.to_str().ok());
    let totp = headers.get("x-fsmp-totp").and_then(|v| v.to_str().ok());
    st.ops_auth.check(bearer, totp, now_s()).map_err(|msg| {
        st.ops_log
            .push("warn", format!("rejected ops request: {msg}"));
        err_resp(StatusCode::UNAUTHORIZED, msg)
    })
}

pub async fn ops_metrics(
    State(st): State<DropboxState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    check_ops_auth(&st, &headers)?;
    let now = now_s();
    let (pow_m, pow_t, pow_b) = st.current_pow();
    let (max_per_min, allowed, rejected, active_buckets) = st.limiter.stats();
    let storage = st
        .db
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?
        .stats(now)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let system = collect_system_metrics(
        st.started_at_s,
        now,
        st.data_dir.as_deref(),
        st.db_path.as_deref(),
    );
    Ok(Json(serde_json::json!({
        "ok": true,
        "service": "fsmp-dropbox",
        "version": env!("CARGO_PKG_VERSION"),
        "totp_required": st.ops_auth.totp_required(),
        "system": system,
        "pow": {
            "m_cost_kib": pow_m,
            "t_cost": pow_t,
            "difficulty_bits": pow_b,
        },
        "rate_limit": {
            "max_per_min": max_per_min,
            "allowed": allowed,
            "rejected": rejected,
            "active_buckets": active_buckets,
        },
        "storage": {
            "pending_frames": storage.pending_frames,
            "expired_frames": storage.expired_frames,
            "blob_count": storage.blob_count,
            "blob_bytes": storage.blob_bytes,
            "max_blobs_total": st.config.max_blobs_total,
            "otk_count": storage.otk_count,
            "archive_records": storage.archive_records,
        },
        "counters": {
            "frames_deposited": st.frames_deposited.load(Ordering::Relaxed),
            "blobs_uploaded": st.blobs_uploaded.load(Ordering::Relaxed),
            "last_gc_purged": st.last_gc_purged.load(Ordering::Relaxed),
        },
        "logs": st.ops_log.snapshot(),
    })))
}

pub async fn ops_gc(
    State(st): State<DropboxState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    check_ops_auth(&st, &headers)?;
    let now = now_s();
    let (frames, blobs, passes) = {
        let db = st
            .db
            .lock()
            .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
        let purged = db
            .purge_expired(now)
            .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
        let _ = db.vacuum();
        purged
    };
    let total = (frames + blobs + passes) as u64;
    st.last_gc_purged.store(total, Ordering::Relaxed);
    st.ops_log.push(
        "info",
        format!("manual GC+VACUUM complete: frames={frames} blobs={blobs} passes={passes}"),
    );
    let system = collect_system_metrics(
        st.started_at_s,
        now,
        st.data_dir.as_deref(),
        st.db_path.as_deref(),
    );
    Ok(Json(serde_json::json!({
        "ok": true,
        "purged_frames": frames,
        "purged_blobs": blobs,
        "purged_passes": passes,
        "db_bytes_after": system.db_bytes,
    })))
}

#[derive(Debug, Deserialize)]
pub struct TuneDropboxReq {
    pub min_pow_m_kib: Option<u32>,
    pub min_pow_t_cost: Option<u32>,
    pub min_pow_bits: Option<u8>,
    pub rate_limit_per_min: Option<u32>,
}

pub async fn ops_tune(
    State(st): State<DropboxState>,
    headers: HeaderMap,
    Json(req): Json<TuneDropboxReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    check_ops_auth(&st, &headers)?;
    let (pow_m, pow_t, pow_b) = {
        let mut guard = st
            .live_pow
            .lock()
            .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
        if let Some(m) = req.min_pow_m_kib {
            guard.m_cost_kib = m.clamp(1_024, 65_536);
        }
        if let Some(t) = req.min_pow_t_cost {
            guard.t_cost = t.clamp(1, 8);
        }
        if let Some(b) = req.min_pow_bits {
            guard.difficulty_bits = b.clamp(4, 20);
        }
        (guard.m_cost_kib, guard.t_cost, guard.difficulty_bits)
    };
    if let Some(rl) = req.rate_limit_per_min {
        st.limiter.set_max_requests(rl.clamp(30, 10_000));
    }
    let rl_now = st.limiter.max_requests();
    st.ops_log.push(
        "info",
        format!("tuned runtime: pow={pow_m}/{pow_t}/{pow_b} rate_limit={rl_now}/min"),
    );
    Ok(Json(serde_json::json!({
        "ok": true,
        "pow": {
            "m_cost_kib": pow_m,
            "t_cost": pow_t,
            "difficulty_bits": pow_b,
        },
        "rate_limit_per_min": rl_now,
    })))
}
