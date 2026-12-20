//! HTTP handlers for `fsmp-ohttp`, stripping all client IP headers and enforcing HMAC rate limits.

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use fsmp_crypto::{open_request, seal_response, OhttpInnerResponse, OhttpSealedRequest};

use crate::OhttpState;

fn err_resp(code: StatusCode, msg: &str) -> (StatusCode, Json<serde_json::Value>) {
    (code, Json(serde_json::json!({ "error": msg })))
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

    let upstream = final_req
        .send()
        .await
        .map_err(|e| err_resp(StatusCode::BAD_GATEWAY, &e.to_string()))?;
    let status = upstream.status().as_u16();
    let body = upstream
        .bytes()
        .await
        .map_err(|e| err_resp(StatusCode::BAD_GATEWAY, &e.to_string()))?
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
