//! Authenticated loopback REST API for standalone `FSMP Domain Admin` (`org_only`).

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use fsmp_transport::{build_http_client, SsrfPolicy};
use serde::Deserialize;

use crate::ui_state::{render_qr_svg, AdminRuntime, ManagedOrg};

pub(crate) fn err_json(code: StatusCode, msg: &str) -> (StatusCode, Json<serde_json::Value>) {
    (code, Json(serde_json::json!({ "error": msg })))
}

pub(crate) fn require_auth(
    headers: &HeaderMap,
    expected: &str,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let ok = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(|tok| fsmp_crypto::ct_eq(tok.as_bytes(), expected.as_bytes()))
        .unwrap_or(false);
    if ok {
        Ok(())
    } else {
        Err(err_json(StatusCode::UNAUTHORIZED, "unauthorized"))
    }
}

pub(crate) fn find_org(
    rt: &AdminRuntime,
    fqdn: &str,
) -> Result<ManagedOrg, (StatusCode, Json<serde_json::Value>)> {
    let target = fqdn.trim().to_ascii_lowercase();
    let g = rt
        .orgs
        .lock()
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    g.orgs
        .iter()
        .find(|o| o.fqdn == target)
        .cloned()
        .ok_or_else(|| err_json(StatusCode::NOT_FOUND, "managed domain not connected"))
}

pub(crate) fn ssrf_for(rt: &AdminRuntime) -> SsrfPolicy {
    if rt.allow_local {
        SsrfPolicy::for_local_tests()
    } else {
        SsrfPolicy::default()
    }
}

pub(crate) fn apply_totp(
    req: reqwest::RequestBuilder,
    code: Option<&str>,
) -> reqwest::RequestBuilder {
    if let Some(c) = code.map(str::trim).filter(|s| !s.is_empty()) {
        req.header("x-fsmp-totp", c)
    } else {
        req
    }
}

fn require_org_only(org: &ManagedOrg) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    if org.policy == "open_provider" {
        return Err(err_json(
            StatusCode::FORBIDDEN,
            "open_provider nodes are user-sovereign: user management is disabled by protocol",
        ));
    }
    Ok(())
}

pub async fn health() -> Json<serde_json::Value> {
    Json(
        serde_json::json!({ "ok": true, "service": "fsmp-admin", "version": env!("CARGO_PKG_VERSION") }),
    )
}

pub async fn list_orgs(
    State(rt): State<AdminRuntime>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.session_token)?;
    let g = rt
        .orgs
        .lock()
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    let orgs: Vec<serde_json::Value> = g
        .orgs
        .iter()
        .map(|o| {
            serde_json::json!({
                "fqdn": o.fqdn,
                "dir_url": o.dir_url,
                "dbx_url": o.dbx_url,
                "ohttp_url": o.ohttp_url,
                "witness_url": o.witness_url,
                "policy": o.policy,
                "totp_required": o.totp_required,
            })
        })
        .collect();
    Ok(Json(serde_json::json!({ "orgs": orgs })))
}

#[derive(Debug, Deserialize)]
pub struct ConnectOrgReq {
    pub fqdn: String,
    pub dir_url: Option<String>,
    pub dbx_url: Option<String>,
    pub ohttp_url: Option<String>,
    pub witness_url: Option<String>,
    pub admin_token: String,
    pub dropbox_admin_token: Option<String>,
    pub totp_code: Option<String>,
}

pub async fn connect_org(
    State(rt): State<AdminRuntime>,
    headers: HeaderMap,
    Json(req): Json<ConnectOrgReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.session_token)?;
    let fqdn = req.fqdn.trim().to_ascii_lowercase();
    if fqdn.is_empty() || !fqdn.contains('.') {
        return Err(err_json(StatusCode::BAD_REQUEST, "invalid domain FQDN"));
    }
    if req.admin_token.trim().is_empty() {
        return Err(err_json(StatusCode::BAD_REQUEST, "admin token is required"));
    }
    let dir_url = req
        .dir_url
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("https://dir.{fqdn}"))
        .trim_end_matches('/')
        .to_string();
    let dbx_url = req
        .dbx_url
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("https://dbx.{fqdn}"))
        .trim_end_matches('/')
        .to_string();
    let ohttp_url = req
        .ohttp_url
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("https://ohttp.{fqdn}"))
        .trim_end_matches('/')
        .to_string();
    let witness_url = req
        .witness_url
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("https://w.{fqdn}"))
        .trim_end_matches('/')
        .to_string();
    let ssrf = ssrf_for(&rt);
    ssrf.validate_url(&dir_url)
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e.to_string()))?;
    let client = build_http_client(12)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let resp = client
        .get(format!("{dir_url}/v1/health"))
        .send()
        .await
        .map_err(|e| {
            err_json(
                StatusCode::BAD_GATEWAY,
                &format!("directory unreachable: {e}"),
            )
        })?;
    if !resp.status().is_success() {
        return Err(err_json(
            StatusCode::BAD_GATEWAY,
            &format!("directory health returned HTTP {}", resp.status()),
        ));
    }
    let h: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, &e.to_string()))?;
    let policy = match h["policy"].as_str() {
        Some("open_provider") => "open_provider".to_string(),
        _ => "org_only".to_string(),
    };
    let totp_required = h["totp_required"].as_bool().unwrap_or(false);

    // Probe /v1/ops/metrics to verify token immediately when TOTP isn't required.
    let probe = apply_totp(
        client
            .get(format!("{dir_url}/v1/ops/metrics"))
            .bearer_auth(req.admin_token.trim()),
        req.totp_code.as_deref(),
    )
    .send()
    .await;
    let ops_metrics_supported = match probe {
        Ok(r) if r.status().is_success() => true,
        Ok(r) if r.status() == StatusCode::UNAUTHORIZED => {
            if !totp_required {
                return Err(err_json(
                    StatusCode::UNAUTHORIZED,
                    "invalid FSMP_ADMIN_TOKEN rejected by server",
                ));
            }
            true
        }
        Ok(r) if r.status() == StatusCode::NOT_FOUND => false,
        _ => false,
    };

    let dbx_tok = req
        .dropbox_admin_token
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let org = ManagedOrg {
        fqdn: fqdn.clone(),
        dir_url,
        dbx_url,
        ohttp_url,
        witness_url,
        admin_token: req.admin_token.trim().to_string(),
        dropbox_admin_token: dbx_tok,
        policy: policy.clone(),
        totp_required,
    };
    let mut g = rt
        .orgs
        .lock()
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    g.orgs.retain(|o| o.fqdn != fqdn);
    g.orgs.push(org);
    rt.save_orgs(&g)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "fqdn": fqdn,
        "policy": policy,
        "totp_required": totp_required,
        "ops_metrics_supported": ops_metrics_supported,
    })))
}

#[derive(Debug, Deserialize)]
pub struct FqdnReq {
    pub fqdn: String,
    pub totp_code: Option<String>,
}

pub async fn remove_org(
    State(rt): State<AdminRuntime>,
    headers: HeaderMap,
    Json(req): Json<FqdnReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.session_token)?;
    let target = req.fqdn.trim().to_ascii_lowercase();
    let mut g = rt
        .orgs
        .lock()
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    g.orgs.retain(|o| o.fqdn != target);
    rt.save_orgs(&g)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn admin_health(
    State(rt): State<AdminRuntime>,
    headers: HeaderMap,
    Json(req): Json<FqdnReq>,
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
    let checks = [
        ("directory", format!("{}/v1/health", org.dir_url)),
        ("dropbox", format!("{}/v1/health", org.dbx_url)),
        ("ohttp", format!("{}/v1/health", org.ohttp_url)),
        ("witness", format!("{witness_url}/v1/health")),
    ];
    let mut services = serde_json::Map::new();
    let mut dir_info = serde_json::Value::Null;
    for (name, url) in checks {
        let ok = match client.get(&url).send().await {
            Ok(r) if r.status().is_success() => {
                if name == "directory" {
                    dir_info = r.json::<serde_json::Value>().await.unwrap_or_default();
                }
                true
            }
            _ => false,
        };
        services.insert(name.to_string(), serde_json::Value::Bool(ok));
    }
    let sth = match client
        .get(format!("{}/v1/kt/sth", org.dir_url))
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => r.json::<serde_json::Value>().await.ok(),
        _ => None,
    };
    Ok(Json(serde_json::json!({
        "fqdn": org.fqdn,
        "policy": dir_info["policy"],
        "totp_required": dir_info["totp_required"],
        "services": services,
        "tree_size": sth.as_ref().and_then(|v| v["sth"]["tree_size"].as_u64()),
        "witness_cosigs": sth.as_ref().and_then(|v| v["cosigs"].as_array().map(|a| a.len())),
    })))
}

#[derive(Debug, Deserialize)]
pub struct CreateInviteApiReq {
    pub fqdn: String,
    pub address: String,
    pub ttl_hours: Option<u64>,
    pub totp_code: Option<String>,
}

pub async fn admin_create_invite(
    State(rt): State<AdminRuntime>,
    headers: HeaderMap,
    Json(req): Json<CreateInviteApiReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.session_token)?;
    let org = find_org(&rt, &req.fqdn)?;
    require_org_only(&org)?;
    let client = build_http_client(15)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let rb = client
        .post(format!("{}/v1/invites/create", org.dir_url))
        .bearer_auth(&org.admin_token)
        .json(&serde_json::json!({
            "address": req.address,
            "ttl_hours": req.ttl_hours.unwrap_or(24),
            "dropbox_url": org.dbx_url,
            "ohttp_url": org.ohttp_url,
        }));
    let resp = apply_totp(rb, req.totp_code.as_deref())
        .send()
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, &e.to_string()))?;
    if !resp.status().is_success() {
        let code = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(err_json(code, &body));
    }
    let mut val: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, &e.to_string()))?;
    if let Some(uri) = val["invite_uri"].as_str() {
        if let Ok(svg) = render_qr_svg(uri) {
            val["qr_svg"] = serde_json::Value::String(svg);
        }
    }
    Ok(Json(val))
}

pub async fn admin_list_invites(
    State(rt): State<AdminRuntime>,
    headers: HeaderMap,
    Json(req): Json<FqdnReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.session_token)?;
    let org = find_org(&rt, &req.fqdn)?;
    require_org_only(&org)?;
    let client = build_http_client(15)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let rb = client
        .get(format!("{}/v1/invites/list", org.dir_url))
        .bearer_auth(&org.admin_token);
    let resp = apply_totp(rb, req.totp_code.as_deref())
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
pub struct RevokeApiReq {
    pub fqdn: String,
    pub address: String,
    pub totp_code: Option<String>,
}

pub async fn admin_revoke_user(
    State(rt): State<AdminRuntime>,
    headers: HeaderMap,
    Json(req): Json<RevokeApiReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.session_token)?;
    let org = find_org(&rt, &req.fqdn)?;
    require_org_only(&org)?;
    let client = build_http_client(15)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let rb = client
        .post(format!("{}/v1/revoke", org.dir_url))
        .bearer_auth(&org.admin_token)
        .json(&serde_json::json!({ "address": req.address }));
    let resp = apply_totp(rb, req.totp_code.as_deref())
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
