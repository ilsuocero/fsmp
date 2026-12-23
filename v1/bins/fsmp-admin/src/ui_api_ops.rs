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

pub(crate) async fn fetch_service_ops(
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

#[allow(clippy::too_many_arguments)]
pub(crate) async fn verify_connect_and_fetch_ops(
    client: &reqwest::Client,
    fqdn: &str,
    policy: &str,
    totp_required: bool,
    dir_url: &str,
    dbx_url: &str,
    ohttp_url: &str,
    witness_url: &str,
    bearer: &str,
    dbx_tok: Option<&str>,
    totp_clean: Option<&str>,
) -> Result<(bool, Option<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    if totp_required && totp_clean.is_none() {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "ok": false,
                "totp_required": true,
                "fqdn": fqdn,
                "policy": policy,
                "error": "2FA TOTP required by server: enter a fresh 6-digit code from your authenticator app to verify and connect this domain"
            })),
        ));
    }
    let auth_err = || {
        let msg = if totp_required {
            "invalid FSMP_ADMIN_TOKEN or 6-digit TOTP code rejected by server"
        } else {
            "invalid FSMP_ADMIN_TOKEN rejected by server"
        };
        (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "ok": false,
                "totp_required": totp_required,
                "error": msg
            })),
        )
    };

    // Fail-closed live auth probe against /v1/ops/metrics (or /v1/invites/list on legacy 0.10.0).
    let probe = apply_totp(
        client
            .get(format!("{dir_url}/v1/ops/metrics"))
            .bearer_auth(bearer),
        totp_clean,
    )
    .send()
    .await;
    let (ops_metrics_supported, dir_metrics) = match probe {
        Ok(r) if r.status().is_success() => {
            let mut v = r
                .json::<serde_json::Value>()
                .await
                .map_err(|e| err_json(StatusCode::BAD_GATEWAY, &e.to_string()))?;
            v["reachable"] = serde_json::Value::Bool(true);
            v["ops_supported"] = serde_json::Value::Bool(true);
            v["auth_ok"] = serde_json::Value::Bool(true);
            (true, Some(v))
        }
        Ok(r) if r.status() == StatusCode::UNAUTHORIZED => return Err(auth_err()),
        Ok(r) if r.status() == StatusCode::FORBIDDEN => {
            return Err(err_json(
                StatusCode::FORBIDDEN,
                "admin endpoint rejected credentials (HTTP 403)",
            ));
        }
        Ok(r) if r.status() == StatusCode::NOT_FOUND => {
            if policy == "org_only" {
                let legacy = apply_totp(
                    client
                        .get(format!("{dir_url}/v1/invites/list"))
                        .bearer_auth(bearer),
                    totp_clean,
                )
                .send()
                .await
                .map_err(|e| err_json(StatusCode::BAD_GATEWAY, &e.to_string()))?;
                if legacy.status() == StatusCode::UNAUTHORIZED {
                    return Err(auth_err());
                }
                if !legacy.status().is_success() {
                    return Err(err_json(
                        StatusCode::BAD_GATEWAY,
                        &format!("legacy auth check returned HTTP {}", legacy.status()),
                    ));
                }
            }
            (false, None)
        }
        Ok(r) => {
            return Err(err_json(
                StatusCode::BAD_GATEWAY,
                &format!("directory auth probe returned HTTP {}", r.status()),
            ));
        }
        Err(e) => {
            return Err(err_json(
                StatusCode::BAD_GATEWAY,
                &format!("directory auth probe failed: {e}"),
            ));
        }
    };

    let initial_ops = if let Some(dir_v) = dir_metrics {
        let dbx_auth = dbx_tok.filter(|s| !s.is_empty()).unwrap_or(bearer);
        let (dbx_v, ohttp_v, wit_v) = tokio::join!(
            fetch_service_ops(client, dbx_url, dbx_auth, totp_clean),
            fetch_service_ops(client, ohttp_url, bearer, totp_clean),
            fetch_service_ops(client, witness_url, bearer, totp_clean),
        );
        Some(serde_json::json!({
            "ok": true,
            "fqdn": fqdn,
            "policy": policy,
            "services": {
                "directory": dir_v,
                "dropbox": dbx_v,
                "ohttp": ohttp_v,
                "witness": wit_v,
            }
        }))
    } else {
        None
    };
    Ok((ops_metrics_supported, initial_ops))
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
