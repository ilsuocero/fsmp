//! Zero-PII Node Ops proxy endpoints for `FSMP Domain Admin`
//! (available for both `org_only` and `open_provider` domains).

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use fsmp_transport::build_http_client;
use serde::Deserialize;

use crate::{
    ui_api::{apply_totp, err_json, find_org, require_auth, ssrf_for},
    ui_state::AdminRuntime,
};

#[derive(Debug, Deserialize)]
pub struct OpsMetricsReq {
    pub fqdn: String,
    pub totp_code: Option<String>,
}

async fn fetch_service_ops(
    client: &reqwest::Client,
    url_base: &str,
    bearer: &str,
    totp: Option<&str>,
) -> serde_json::Value {
    let base = url_base.trim_end_matches('/');
    let ops_url = format!("{base}/v1/ops/metrics");
    let rb = apply_totp(client.get(&ops_url).bearer_auth(bearer), totp);
    match rb.send().await {
        Ok(r) if r.status().is_success() => match r.json::<serde_json::Value>().await {
            Ok(mut v) => {
                v["reachable"] = serde_json::Value::Bool(true);
                v["ops_supported"] = serde_json::Value::Bool(true);
                v["auth_ok"] = serde_json::Value::Bool(true);
                v
            }
            Err(e) => serde_json::json!({
                "ok": false,
                "reachable": true,
                "ops_supported": true,
                "auth_ok": true,
                "error": e.to_string()
            }),
        },
        Ok(r) if r.status() == StatusCode::UNAUTHORIZED => {
            let msg = r
                .json::<serde_json::Value>()
                .await
                .ok()
                .and_then(|v| v["error"].as_str().map(str::to_string))
                .unwrap_or_else(|| "unauthorized (check token or TOTP code)".to_string());
            serde_json::json!({
                "ok": false,
                "reachable": true,
                "ops_supported": true,
                "auth_ok": false,
                "error": msg
            })
        }
        Ok(r) if r.status() == StatusCode::NOT_FOUND => {
            match client.get(format!("{base}/v1/health")).send().await {
                Ok(hr) if hr.status().is_success() => {
                    let mut hv = hr.json::<serde_json::Value>().await.unwrap_or_default();
                    hv["reachable"] = serde_json::Value::Bool(true);
                    hv["ops_supported"] = serde_json::Value::Bool(false);
                    hv["auth_ok"] = serde_json::Value::Bool(false);
                    hv
                }
                _ => serde_json::json!({
                    "ok": false,
                    "reachable": false,
                    "ops_supported": false,
                    "error": "service health unreachable"
                }),
            }
        }
        Ok(r) => serde_json::json!({
            "ok": false,
            "reachable": true,
            "ops_supported": false,
            "error": format!("HTTP {}", r.status())
        }),
        Err(e) => serde_json::json!({
            "ok": false,
            "reachable": false,
            "ops_supported": false,
            "error": e.to_string()
        }),
    }
}

pub async fn ops_metrics(
    State(rt): State<AdminRuntime>,
    headers: HeaderMap,
    Json(req): Json<OpsMetricsReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.session_token)?;
    let org = find_org(&rt, &req.fqdn)?;
    let client = build_http_client(10)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let witness_url = if org.witness_url.is_empty() {
        format!("https://w.{}", org.fqdn)
    } else {
        org.witness_url.clone()
    };
    let dbx_tok = org
        .dropbox_admin_token
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&org.admin_token);
    let totp = req.totp_code.as_deref();

    let (dir, dbx, ohttp, wit) = tokio::join!(
        fetch_service_ops(&client, &org.dir_url, &org.admin_token, totp),
        fetch_service_ops(&client, &org.dbx_url, dbx_tok, totp),
        fetch_service_ops(&client, &org.ohttp_url, &org.admin_token, totp),
        fetch_service_ops(&client, &witness_url, &org.admin_token, totp),
    );
    Ok(Json(serde_json::json!({
        "ok": true,
        "fqdn": org.fqdn,
        "policy": org.policy,
        "services": {
            "directory": dir,
            "dropbox": dbx,
            "ohttp": ohttp,
            "witness": wit,
        }
    })))
}

pub async fn ops_gc(
    State(rt): State<AdminRuntime>,
    headers: HeaderMap,
    Json(req): Json<OpsMetricsReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.session_token)?;
    let org = find_org(&rt, &req.fqdn)?;
    ssrf_for(&rt)
        .validate_url(&org.dbx_url)
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e.to_string()))?;
    let dbx_tok = org
        .dropbox_admin_token
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&org.admin_token);
    let client = build_http_client(30)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let resp = apply_totp(
        client
            .post(format!("{}/v1/ops/gc", org.dbx_url.trim_end_matches('/')))
            .bearer_auth(dbx_tok),
        req.totp_code.as_deref(),
    )
    .send()
    .await
    .map_err(|e| err_json(StatusCode::BAD_GATEWAY, &e.to_string()))?;
    if !resp.status().is_success() {
        let code = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(err_json(code, &body));
    }
    let val: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, &e.to_string()))?;
    Ok(Json(val))
}

#[derive(Debug, Deserialize)]
pub struct OpsTuneReq {
    pub fqdn: String,
    pub totp_code: Option<String>,
    pub min_pow_m_kib: Option<u32>,
    pub min_pow_t_cost: Option<u32>,
    pub min_pow_bits: Option<u8>,
    pub dropbox_rate_limit_per_min: Option<u32>,
    pub ohttp_rate_limit_per_min: Option<u32>,
}

pub async fn ops_tune(
    State(rt): State<AdminRuntime>,
    headers: HeaderMap,
    Json(req): Json<OpsTuneReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.session_token)?;
    let org = find_org(&rt, &req.fqdn)?;
    let client = build_http_client(15)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let mut results = serde_json::Map::new();

    if req.min_pow_m_kib.is_some()
        || req.min_pow_t_cost.is_some()
        || req.min_pow_bits.is_some()
        || req.dropbox_rate_limit_per_min.is_some()
    {
        let dbx_tok = org
            .dropbox_admin_token
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&org.admin_token);
        let resp = apply_totp(
            client
                .post(format!("{}/v1/ops/tune", org.dbx_url.trim_end_matches('/')))
                .bearer_auth(dbx_tok)
                .json(&serde_json::json!({
                    "min_pow_m_kib": req.min_pow_m_kib,
                    "min_pow_t_cost": req.min_pow_t_cost,
                    "min_pow_bits": req.min_pow_bits,
                    "rate_limit_per_min": req.dropbox_rate_limit_per_min,
                })),
            req.totp_code.as_deref(),
        )
        .send()
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, &e.to_string()))?;
        if !resp.status().is_success() {
            let code = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(err_json(code, &format!("dropbox tune failed: {body}")));
        }
        let val: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| err_json(StatusCode::BAD_GATEWAY, &e.to_string()))?;
        results.insert("dropbox".to_string(), val);
    }

    if let Some(rl) = req.ohttp_rate_limit_per_min {
        let resp = apply_totp(
            client
                .post(format!(
                    "{}/v1/ops/tune",
                    org.ohttp_url.trim_end_matches('/')
                ))
                .bearer_auth(&org.admin_token)
                .json(&serde_json::json!({ "rate_limit_per_min": rl })),
            req.totp_code.as_deref(),
        )
        .send()
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, &e.to_string()))?;
        if !resp.status().is_success() {
            let code = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(err_json(code, &format!("ohttp tune failed: {body}")));
        }
        let val: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| err_json(StatusCode::BAD_GATEWAY, &e.to_string()))?;
        results.insert("ohttp".to_string(), val);
    }

    Ok(Json(serde_json::json!({ "ok": true, "updated": results })))
}
