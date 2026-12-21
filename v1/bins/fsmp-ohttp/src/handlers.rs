//! HTTP handlers for `fsmp-ohttp`, stripping all client IP headers and enforcing HMAC rate limits.

use std::sync::atomic::Ordering;

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use fsmp_crypto::{open_request, seal_response, OhttpInnerResponse, OhttpSealedRequest};
use fsmp_transport::{collect_system_metrics, unix_now_s};
use serde::Deserialize;

use crate::OhttpState;

fn err_resp(code: StatusCode, msg: &str) -> (StatusCode, Json<serde_json::Value>) {
    (code, Json(serde_json::json!({ "error": msg })))
}

fn check_ops_auth(
    st: &OhttpState,
    headers: &HeaderMap,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let bearer = headers.get("authorization").and_then(|v| v.to_str().ok());
    let totp = headers.get("x-fsmp-totp").and_then(|v| v.to_str().ok());
    st.ops_auth
        .check(bearer, totp, unix_now_s())
        .map_err(|msg| {
            st.ops_log
                .push("warn", format!("rejected ops request: {msg}"));
            err_resp(StatusCode::UNAUTHORIZED, msg)
        })
}

pub async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "ok": true,
        "service": "fsmp-ohttp",
        "version": env!("CARGO_PKG_VERSION")
    }))
}

pub async fn get_config(State(st): State<OhttpState>) -> Json<serde_json::Value> {
    Json(serde_json::json!(st.kp.config()))
}

/// Authenticated zero-PII relay telemetry (never exposes client IPs or target URLs).
pub async fn ops_metrics(
    State(st): State<OhttpState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    check_ops_auth(&st, &headers)?;
    let (max_per_min, allowed, rejected, active_buckets) = st.limiter.stats();
    let system = collect_system_metrics(st.started_at_s, unix_now_s(), None, None);
    Ok(Json(serde_json::json!({
        "ok": true,
        "service": "fsmp-ohttp",
        "version": env!("CARGO_PKG_VERSION"),
        "totp_required": st.ops_auth.totp_required(),
        "system": system,
        "rate_limit": {
            "max_per_min": max_per_min,
            "allowed": allowed,
            "rejected": rejected,
            "active_buckets": active_buckets,
        },
        "counters": {
            "relayed_ok": st.relayed_ok.load(Ordering::Relaxed),
            "upstream_errors": st.upstream_errors.load(Ordering::Relaxed),
        },
        "logs": st.ops_log.snapshot(),
    })))
}

#[derive(Debug, Deserialize)]
pub struct TuneOhttpReq {
    pub rate_limit_per_min: Option<u32>,
}

pub async fn ops_tune(
    State(st): State<OhttpState>,
    headers: HeaderMap,
    Json(req): Json<TuneOhttpReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    check_ops_auth(&st, &headers)?;
    if let Some(rl) = req.rate_limit_per_min {
        st.limiter.set_max_requests(rl.clamp(30, 10_000));
    }
    let rl_now = st.limiter.max_requests();
    st.ops_log
        .push("info", format!("tuned relay rate_limit={rl_now}/min"));
    Ok(Json(serde_json::json!({
        "ok": true,
        "rate_limit_per_min": rl_now,
    })))
}

pub async fn relay(
    State(st): State<OhttpState>,
    headers: HeaderMap,
    Json(sealed_req): Json<OhttpSealedRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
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

    let opened = open_request(&st.kp, &sealed_req)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, &e.to_string()))?;

    let validated_url = st
        .ssrf_policy
        .validate_url(&opened.request.target_url)
        .map_err(|e| err_resp(StatusCode::FORBIDDEN, &e.to_string()))?;

    let req_builder = match opened.request.method.to_ascii_uppercase().as_str() {
        "GET" => st.client.get(validated_url),
        "POST" => st
            .client
            .post(validated_url)
            .body(opened.request.body.clone()),
        other => {
            return Err(err_resp(
                StatusCode::METHOD_NOT_ALLOWED,
                &format!("unsupported inner method: {other}"),
            ))
        }
    };

    // Intentionally strip all client-identifying headers (`X-Forwarded-For`, etc.).
    let mut final_req = req_builder;
    for (k, v) in &opened.request.headers {
        let lower = k.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "x-forwarded-for" | "x-real-ip" | "forwarded" | "cf-connecting-ip" | "true-client-ip"
        ) {
            continue;
        }
        final_req = final_req.header(k, v);
    }

    let upstream = match final_req.send().await {
        Ok(r) => r,
        Err(e) => {
            st.upstream_errors.fetch_add(1, Ordering::Relaxed);
            st.ops_log.push("warn", "upstream relay transport error");
            return Err(err_resp(StatusCode::BAD_GATEWAY, &e.to_string()));
        }
    };
    let status = upstream.status().as_u16();
    if status >= 500 {
        st.upstream_errors.fetch_add(1, Ordering::Relaxed);
    } else {
        st.relayed_ok.fetch_add(1, Ordering::Relaxed);
    }
    let body = upstream
        .bytes()
        .await
        .map_err(|e| {
            st.upstream_errors.fetch_add(1, Ordering::Relaxed);
            err_resp(StatusCode::BAD_GATEWAY, &e.to_string())
        })?
        .to_vec();

    let inner_resp = OhttpInnerResponse {
        status,
        headers: vec![("content-type".to_string(), "application/json".to_string())],
        body,
    };
    let sealed_resp = seal_response(&opened, &inner_resp)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    Ok(Json(serde_json::json!(sealed_resp)))
}
