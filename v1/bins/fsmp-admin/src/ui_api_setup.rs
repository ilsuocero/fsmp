//! Offline domain initialization wizard and RFC 6238 TOTP secret generator.

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use fsmp_crypto::{build_totp_otpauth_uri, generate_totp_secret_b32, Argon2Params};
use fsmp_identity::{ComplianceMode, DomainPolicy};
use serde::Deserialize;

use crate::{
    commands::{gen_witness_env, init_domain_vault},
    ui_api::{err_json, require_auth},
    ui_state::{render_qr_svg, AdminRuntime},
};

#[derive(Debug, Deserialize)]
pub struct GenTotpReq {
    pub fqdn: String,
    pub issuer: Option<String>,
}

pub async fn generate_totp(
    State(rt): State<AdminRuntime>,
    headers: HeaderMap,
    Json(req): Json<GenTotpReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.session_token)?;
    let fqdn = req.fqdn.trim().to_ascii_lowercase();
    if fqdn.is_empty() || !fqdn.contains('.') {
        return Err(err_json(StatusCode::BAD_REQUEST, "invalid domain FQDN"));
    }
    let issuer = req
        .issuer
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "FSMP Domain Admin".to_string());
    let secret = generate_totp_secret_b32();
    let uri = build_totp_otpauth_uri(&issuer, &fqdn, &secret);
    let qr_svg = render_qr_svg(&uri).ok();
    Ok(Json(serde_json::json!({
        "ok": true,
        "fqdn": fqdn,
        "totp_secret": secret.as_str(),
        "totp_uri": uri,
        "totp_qr_svg": qr_svg,
        "env_line": format!("FSMP_ADMIN_TOTP_SECRET={}", secret.as_str()),
    })))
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
    State(rt): State<AdminRuntime>,
    headers: HeaderMap,
    Json(req): Json<InitDomainReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.session_token)?;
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
    let mut witness_seed_line = String::new();
    if witnesses.is_empty() {
        let w_env = out_dir.join("witness.env");
        let w_pk = gen_witness_env(&w_env)
            .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
        if let Ok(raw_seed) = std::fs::read_to_string(&w_env) {
            if let Some(line) = raw_seed
                .lines()
                .find(|l| l.starts_with("FSMP_WITNESS_SEED_HEX="))
            {
                witness_seed_line = format!("{line}\n");
            }
        }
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
    let sec = generate_totp_secret_b32();
    let uri = build_totp_otpauth_uri("FSMP Domain Admin", &fqdn, &sec);
    let totp_qr_svg = render_qr_svg(&uri).ok();
    let totp_env = format!("FSMP_ADMIN_TOTP_SECRET={}\n", sec.as_str());
    let (totp_secret, totp_uri) = (Some(sec.to_string()), Some(uri));
    let split_txt = if txt.len() <= 255 {
        txt.clone()
    } else if let Some(idx) = txt.find("w=") {
        format!("\"{}\" \"{}\"", &txt[..idx], &txt[idx..])
    } else {
        format!("\"{}\" \"{}\"", &txt[..250], &txt[250..])
    };
    let dir_env = format!(
        "FSMP_BIND_ADDR=127.0.0.1:8101\nFSMP_DATA_DIR=/home/USER/fsmp-v1/data/directory\nFSMP_DOMAIN_VAULT_PATH=/home/USER/fsmp-v1/vaults/{fqdn}.fsmp-vault\nFSMP_VAULT_PASS=<your-vault-passphrase>\nFSMP_ADMIN_TOKEN={admin_token}\n{totp_env}FSMP_DIR_URL={dir_url}\nFSMP_WITNESS_PKS={}\nFSMP_WITNESS_QUORUM={quorum}\nFSMP_WITNESS_URLS=https://w.{fqdn}\nRUST_LOG=info\n",
        witnesses.join(",")
    );
    let dbx_env = format!(
        "FSMP_BIND_ADDR=127.0.0.1:8103\nFSMP_DATA_DIR=/home/USER/fsmp-v1/data/dropbox\nFSMP_ADMIN_TOKEN={admin_token}\n{totp_env}FSMP_MIN_POW_M_KIB=4096\nFSMP_MIN_POW_T_COST=1\nFSMP_MIN_POW_BITS=6\nFSMP_RATE_LIMIT_PER_MIN=600\nRUST_LOG=info\n"
    );
    let ohttp_env = format!(
        "FSMP_BIND_ADDR=127.0.0.1:8104\nFSMP_ADMIN_TOKEN={admin_token}\n{totp_env}FSMP_RATE_LIMIT_PER_MIN=600\nRUST_LOG=info\n"
    );
    let wit_env = format!(
        "{witness_seed_line}FSMP_BIND_ADDR=127.0.0.1:8102\nFSMP_DATA_DIR=/home/USER/fsmp-v1/data/witness\nFSMP_ADMIN_TOKEN={admin_token}\n{totp_env}RUST_LOG=info\n"
    );
    write_env_0600(&out_dir.join("directory.env"), &dir_env);
    write_env_0600(&out_dir.join("dropbox.env"), &dbx_env);
    write_env_0600(&out_dir.join("ohttp.env"), &ohttp_env);
    write_env_0600(&out_dir.join("witness.env"), &wit_env);
    Ok(Json(serde_json::json!({
        "ok": true,
        "fqdn": fqdn,
        "policy": if policy == DomainPolicy::OpenProvider { "open_provider" } else { "org_only" },
        "vault_path": vault_path.display().to_string(),
        "env_dir": out_dir.display().to_string(),
        "witness_env_path": generated_witness_env,
        "dns_a_hosts": [format!("dir.{fqdn}"), format!("dbx.{fqdn}"), format!("ohttp.{fqdn}"), format!("w.{fqdn}")],
        "txt_name": format!("_fsmp.{fqdn}"),
        "txt_value": txt,
        "txt_split_255": split_txt,
        "admin_token": admin_token,
        "totp_secret": totp_secret,
        "totp_uri": totp_uri,
        "totp_qr_svg": totp_qr_svg,
        "directory_env_snippet": dir_env,
        "dropbox_env_snippet": dbx_env,
        "ohttp_env_snippet": ohttp_env,
        "witness_env_snippet": wit_env,
    })))
}

fn write_env_0600(path: &std::path::Path, content: &str) {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    if let Ok(mut f) = opts.open(path) {
        let _ = f.write_all(content.as_bytes());
        let _ = f.sync_all();
    }
}
