//! Localhost-only Org Admin Console API (zero DMZ JavaScript!).

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use fsmp_admin::commands::{gen_witness_env, init_domain_vault};
use fsmp_crypto::Argon2Params;
use fsmp_identity::{ComplianceMode, DomainPolicy};
use serde::Deserialize;

use crate::{
    app_state::{render_qr_svg, AppRuntime, ManagedOrg},
    ui_api::{err_json, require_auth},
};

pub async fn list_orgs(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    let g = rt
        .admin_orgs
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
    pub admin_token: String,
}

pub async fn connect_org(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
    Json(req): Json<ConnectOrgReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    let fqdn = req.fqdn.trim().to_ascii_lowercase();
    if fqdn.is_empty() || !fqdn.contains('.') {
        return Err(err_json(StatusCode::BAD_REQUEST, "invalid domain"));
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
    let org = ManagedOrg {
        fqdn: fqdn.clone(),
        dir_url,
        dbx_url,
        ohttp_url,
        admin_token: req.admin_token.trim().to_string(),
    };
    let mut g = rt
        .admin_orgs
        .lock()
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    g.orgs.retain(|o| o.fqdn != fqdn);
    g.orgs.push(org);
    rt.save_admin_orgs(&g)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(Json(serde_json::json!({ "ok": true, "fqdn": fqdn })))
}

#[derive(Debug, Deserialize)]
pub struct FqdnReq {
    pub fqdn: String,
}

pub async fn remove_org(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
    Json(req): Json<FqdnReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    let fqdn = req.fqdn.trim().to_ascii_lowercase();
    let mut g = rt
        .admin_orgs
        .lock()
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    g.orgs.retain(|o| o.fqdn != fqdn);
    rt.save_admin_orgs(&g)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

fn find_org(
    rt: &AppRuntime,
    fqdn: &str,
) -> Result<ManagedOrg, (StatusCode, Json<serde_json::Value>)> {
    let target = fqdn.trim().to_ascii_lowercase();
    let g = rt
        .admin_orgs
        .lock()
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    g.orgs
        .iter()
        .find(|o| o.fqdn == target)
        .cloned()
        .ok_or_else(|| err_json(StatusCode::NOT_FOUND, "org not connected"))
}

#[derive(Debug, Deserialize)]
pub struct InitDomainReq {
    pub fqdn: String,
    pub policy: String,
    pub witness_pks_csv: Option<String>,
    pub quorum: Option<u8>,
    pub passphrase: String,
}

pub async fn admin_init_domain(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
    Json(req): Json<InitDomainReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    let fqdn = req.fqdn.trim().to_ascii_lowercase();
    if fqdn.is_empty() || !fqdn.contains('.') {
        return Err(err_json(StatusCode::BAD_REQUEST, "invalid fqdn"));
    }
    if req.passphrase.trim().len() < 8 {
        return Err(err_json(
            StatusCode::BAD_REQUEST,
            "vault passphrase must be at least 8 chars",
        ));
    }
    let out_dir = rt.data_dir.join("admin-domains").join(&fqdn);
    std::fs::create_dir_all(&out_dir)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let vault_path = out_dir.join(format!("{fqdn}.fsmp-vault"));
    if vault_path.exists() {
        return Err(err_json(
            StatusCode::CONFLICT,
            "vault for this domain already exists locally",
        ));
    }

    let mut witnesses: Vec<String> = req
        .witness_pks_csv
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let mut generated_witness_env = None;
    if witnesses.is_empty() {
        let w_env = out_dir.join("witness.env");
        let w_pk = gen_witness_env(&w_env)
            .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
        generated_witness_env = Some(w_env.display().to_string());
        witnesses.push(w_pk);
    }
    let quorum = req.quorum.unwrap_or(1).max(1).min(witnesses.len() as u8);
    let policy = if req.policy == "open_provider" {
        DomainPolicy::OpenProvider
    } else {
        DomainPolicy::OrgOnly
    };
    let dir_url = format!("https://dir.{fqdn}");
    let txt = init_domain_vault(
        &vault_path,
        req.passphrase.as_bytes(),
        Argon2Params::production(),
        &fqdn,
        &dir_url,
        policy,
        ComplianceMode::ModelA,
        &witnesses,
        quorum,
    )
    .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e.to_string()))?;

    let admin_token = hex::encode(fsmp_crypto::random_bytes::<32>());
    let ip_hmac = hex::encode(fsmp_crypto::random_bytes::<32>());
    let split_txt = split_txt_255(&txt);
    let dns_a = vec![
        format!("dir.{fqdn}"),
        format!("dbx.{fqdn}"),
        format!("ohttp.{fqdn}"),
        format!("w.{fqdn}"),
    ];
    let dir_env = format!(
        "FSMP_BIND_ADDR=127.0.0.1:8101\nFSMP_DATA_DIR=/home/USER/fsmp-v1/data/directory\nFSMP_DOMAIN_VAULT_PATH=/home/USER/fsmp-v1/vaults/{fqdn}.fsmp-vault\nFSMP_VAULT_PASS=<your-vault-passphrase>\nFSMP_ADMIN_TOKEN={admin_token}\nFSMP_DIR_URL={dir_url}\nFSMP_WITNESS_PKS={}\nFSMP_WITNESS_QUORUM={quorum}\nFSMP_WITNESS_URLS=https://w.{fqdn}\nRUST_LOG=info\n",
        witnesses.join(",")
    );
    Ok(Json(serde_json::json!({
        "ok": true,
        "fqdn": fqdn,
        "vault_path": vault_path.display().to_string(),
        "witness_env_path": generated_witness_env,
        "dns_a_hosts": dns_a,
        "txt_name": format!("_fsmp.{fqdn}"),
        "txt_value": txt,
        "txt_split_255": split_txt,
        "admin_token": admin_token,
        "ip_hmac_secret": ip_hmac,
        "directory_env_snippet": dir_env,
    })))
}

fn split_txt_255(txt: &str) -> String {
    if txt.len() <= 255 {
        return txt.to_string();
    }
    if let Some(idx) = txt.find("w=") {
        return format!("\"{}\" \"{}\"", &txt[..idx], &txt[idx..]);
    }
    format!("\"{}\" \"{}\"", &txt[..250], &txt[250..])
}

#[derive(Debug, Deserialize)]
pub struct CreateInviteApiReq {
    pub fqdn: String,
    pub address: String,
    pub ttl_hours: Option<u64>,
}

pub async fn admin_create_invite(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
    Json(req): Json<CreateInviteApiReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    let org = find_org(&rt, &req.fqdn)?;
    let client = fsmp_transport::build_http_client(15)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let resp = client
        .post(format!("{}/v1/invites/create", org.dir_url))
        .bearer_auth(&org.admin_token)
        .json(&serde_json::json!({
            "address": req.address,
            "ttl_hours": req.ttl_hours.unwrap_or(24),
            "dropbox_url": org.dbx_url,
            "ohttp_url": org.ohttp_url,
        }))
        .send()
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, &e.to_string()))?;
    if !resp.status().is_success() {
        let code = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(err_json(
            StatusCode::BAD_GATEWAY,
            &format!("directory error ({code}): {body}"),
        ));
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
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
    Json(req): Json<FqdnReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    let org = find_org(&rt, &req.fqdn)?;
    let client = fsmp_transport::build_http_client(15)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let resp = client
        .get(format!("{}/v1/invites/list", org.dir_url))
        .bearer_auth(&org.admin_token)
        .send()
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, &e.to_string()))?;
    if !resp.status().is_success() {
        let code = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(err_json(
            StatusCode::BAD_GATEWAY,
            &format!("directory error ({code}): {body}"),
        ));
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
}

pub async fn admin_revoke_user(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
    Json(req): Json<RevokeApiReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    let org = find_org(&rt, &req.fqdn)?;
    let client = fsmp_transport::build_http_client(15)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let resp = client
        .post(format!("{}/v1/revoke", org.dir_url))
        .bearer_auth(&org.admin_token)
        .json(&serde_json::json!({ "address": req.address }))
        .send()
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, &e.to_string()))?;
    if !resp.status().is_success() {
        let code = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(err_json(
            StatusCode::BAD_GATEWAY,
            &format!("directory error ({code}): {body}"),
        ));
    }
    let val: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, &e.to_string()))?;
    Ok(Json(val))
}

pub async fn admin_health(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
    Json(req): Json<FqdnReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    let org = find_org(&rt, &req.fqdn)?;
    let client = fsmp_transport::build_http_client(10)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let checks = [
        ("directory", format!("{}/v1/health", org.dir_url)),
        ("dropbox", format!("{}/v1/health", org.dbx_url)),
        ("ohttp", format!("{}/v1/health", org.ohttp_url)),
        ("witness", format!("https://w.{}/v1/health", org.fqdn)),
    ];
    let mut results = serde_json::Map::new();
    for (name, url) in checks {
        let ok = client
            .get(&url)
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false);
        results.insert(name.to_string(), serde_json::Value::Bool(ok));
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
        "services": results,
        "tree_size": sth.as_ref().and_then(|v| v["sth"]["tree_size"].as_u64()),
        "witness_cosigs": sth.as_ref().and_then(|v| v["cosigs"].as_array().map(|a| a.len())),
    })))
}
