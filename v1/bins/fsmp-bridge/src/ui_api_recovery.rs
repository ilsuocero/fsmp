//! Sovereign Account Backup & Recovery — shared helpers & password-protected `.fsmp-backup`.
//! Five passwordless 3-of-5 Feldman VSS share endpoints live in `ui_api_recovery_vss`.

use std::path::Path;

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use fsmp_crypto::{
    derive_password_key, open_xchacha, random_bytes, seal_xchacha, Argon2Params, Ed25519Keypair,
    XWingKeypair, NONCE_SIZE,
};
use fsmp_identity::{ContactCard, DeviceGrant, DomainPolicy, FsmpAddress};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    app_state::AppRuntime,
    config::BridgeProfile,
    pairing_crypto::{
        decode_seed_32, fetch_org_attestation_self_renew, install_account_profile,
        register_device_on_directory, DIRECTORY_USER_NOT_FOUND,
    },
    ui_api::{err_json, now_s, require_auth, sign_register},
};

const PW_BACKUP_MAGIC: &str = "FSMP-BACKUP-PW-V1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct AccountRecoveryPayload {
    pub version: u8,
    pub address: String,
    pub domain_policy: Option<DomainPolicy>,
    pub directory_url: Option<String>,
    pub dropbox_url: String,
    pub ohttp_relay_url: String,
    pub user_root_seed_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PasswordBackupFile {
    magic: String,
    address_hint: String,
    params: Argon2Params,
    salt_hex: String,
    nonce_hex: String,
    ciphertext_b64: String,
}

pub(crate) fn sanitize_name(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn write_mode_0600(path: &Path, data: &[u8]) -> Result<(), std::io::Error> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(data)?;
    f.sync_all()
}

pub(crate) fn maybe_save_desktop_file(
    shell: &str,
    subdir: &str,
    filename: &str,
    content: &str,
) -> Option<String> {
    if shell == "android" {
        return None;
    }
    let home = std::env::var_os("HOME")?;
    let mut dir = std::path::PathBuf::from(home)
        .join("Downloads")
        .join("fsmp-recovery");
    if !subdir.is_empty() {
        dir = dir.join(subdir);
    }
    std::fs::create_dir_all(&dir).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    let path = dir.join(filename);
    write_mode_0600(&path, content.as_bytes()).ok()?;
    Some(path.display().to_string())
}

async fn fallback_open_register(
    dir_url: &str,
    fqdn: &str,
    canonical: &str,
    user_root: &Ed25519Keypair,
    grant: &DeviceGrant,
    now: u64,
) -> Result<(), String> {
    let reg_sig = sign_register(user_root, fqdn, canonical, now)?;
    let client = fsmp_transport::build_http_client(15).map_err(|e| e.to_string())?;
    let resp = client
        .post(format!("{}/v1/register", dir_url.trim_end_matches('/')))
        .json(&serde_json::json!({
            "address": canonical,
            "user_root_pk": user_root.public_key(),
            "devices": [grant],
            "logical_time_s": now,
            "register_sig": reg_sig,
        }))
        .send()
        .await
        .map_err(|e| format!("directory re-register failed: {e}"))?;
    if !resp.status().is_success() {
        let code = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("directory re-register rejected ({code}): {body}"));
    }
    Ok(())
}

pub(crate) async fn resurrect_from_payload(
    rt: &AppRuntime,
    payload: AccountRecoveryPayload,
) -> Result<String, (StatusCode, Json<serde_json::Value>)> {
    let parsed = FsmpAddress::parse(&payload.address)
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e.to_string()))?;
    let canonical = parsed.canonical();
    if rt.find_account(&canonical).is_some() {
        return Err(err_json(
            StatusCode::CONFLICT,
            "account already exists on this device",
        ));
    }
    let user_root = decode_seed_32(&payload.user_root_seed_hex)
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e))?;
    let now = now_s();
    let dev_id = random_bytes::<16>();
    let dev_sign = Ed25519Keypair::generate();
    let dev_spk = XWingKeypair::generate()
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let grant = DeviceGrant::issue(
        &user_root,
        dev_id,
        dev_sign.public_key(),
        dev_spk.public_key(),
        payload.dropbox_url.clone(),
        now,
        now + 365 * 86_400,
    )
    .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e.to_string()))?;

    let mut membership_attestation = None;
    let mut self_card_uri = None;
    if let (Some(dir_url), Some(fqdn)) = (&payload.directory_url, parsed.fqdn()) {
        match register_device_on_directory(dir_url, fqdn, &canonical, &user_root, &grant, now).await
        {
            Ok(_) => {}
            Err(e)
                if e == DIRECTORY_USER_NOT_FOUND
                    && payload.domain_policy == Some(DomainPolicy::OpenProvider) =>
            {
                fallback_open_register(dir_url, fqdn, &canonical, &user_root, &grant, now)
                    .await
                    .map_err(|err| err_json(StatusCode::BAD_GATEWAY, &err))?;
            }
            Err(e) => return Err(err_json(StatusCode::BAD_GATEWAY, &e)),
        }
        if payload.domain_policy == Some(DomainPolicy::OrgOnly) {
            membership_attestation = Some(
                fetch_org_attestation_self_renew(dir_url, fqdn, &canonical, &user_root, now)
                    .await
                    .map_err(|e| err_json(StatusCode::BAD_GATEWAY, &e))?,
            );
        }
    } else if let FsmpAddress::SelfCertifying { local, hint, .. } = &parsed {
        let card = ContactCard::issue(
            &user_root,
            local,
            hint.as_deref(),
            vec![grant.clone()],
            vec![payload.dropbox_url.clone()],
            now,
            now + 365 * 86_400,
        )
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e.to_string()))?;
        self_card_uri = Some(
            card.to_uri()
                .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?,
        );
    }

    let prof = BridgeProfile {
        address: canonical.clone(),
        device_id: dev_id,
        user_root_pk: user_root.public_key(),
        device_sign_seed_hex: hex::encode(dev_sign.seed_bytes()),
        device_spk_sk_hex: hex::encode(&*dev_spk.to_secret_bytes()),
        device_grant: grant,
        membership_attestation,
        dropbox_url: payload.dropbox_url,
        ohttp_relay_url: payload.ohttp_relay_url,
        directory_url: payload.directory_url,
        domain_policy: payload.domain_policy,
        local_password: hex::encode(random_bytes::<12>()),
        vault_master_key_hex: hex::encode(random_bytes::<32>()),
        next_otk_id: 1,
    };
    install_account_profile(rt, &user_root, prof, self_card_uri)
        .map_err(|e| err_json(StatusCode::CONFLICT, &e))?;
    Ok(canonical)
}

pub(crate) fn load_payload(
    rt: &AppRuntime,
    address: &str,
) -> Result<AccountRecoveryPayload, (StatusCode, Json<serde_json::Value>)> {
    let prof = rt
        .find_account(address)
        .ok_or_else(|| err_json(StatusCode::NOT_FOUND, "account not found"))?;
    let user_root = rt
        .load_user_root_kp(&prof.address)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(AccountRecoveryPayload {
        version: 1,
        address: prof.address,
        domain_policy: prof.domain_policy,
        directory_url: prof.directory_url,
        dropbox_url: prof.dropbox_url,
        ohttp_relay_url: prof.ohttp_relay_url,
        user_root_seed_hex: hex::encode(user_root.seed_bytes()),
    })
}

#[derive(Debug, Deserialize)]
pub struct ExportPwReq {
    pub address: String,
    pub passphrase: String,
}

/// Option 1: Exports a single Argon2id + XChaCha20-Poly1305 password-protected `.fsmp-backup`.
pub async fn export_password(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
    Json(req): Json<ExportPwReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    if req.passphrase.len() < 8 {
        return Err(err_json(
            StatusCode::BAD_REQUEST,
            "passphrase must be at least 8 characters",
        ));
    }
    let payload = load_payload(&rt, &req.address)?;
    let plain = Zeroizing::new(
        serde_json::to_vec(&payload)
            .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?,
    );
    let params = Argon2Params::production();
    let salt = random_bytes::<16>();
    let nonce = random_bytes::<NONCE_SIZE>();
    let key = derive_password_key(req.passphrase.as_bytes(), &salt, params)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let mut aad = Vec::from(format!("{PW_BACKUP_MAGIC}:").as_bytes());
    aad.extend_from_slice(&salt);
    let ct = seal_xchacha(&key, &nonce, &plain, &aad)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;

    let file_obj = PasswordBackupFile {
        magic: PW_BACKUP_MAGIC.to_string(),
        address_hint: payload.address.clone(),
        params,
        salt_hex: hex::encode(salt),
        nonce_hex: hex::encode(nonce),
        ciphertext_b64: STANDARD.encode(ct),
    };
    let content = serde_json::to_string_pretty(&file_obj)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let filename = format!(
        "fsmp-backup-{}.fsmp-backup",
        sanitize_name(&payload.address)
    );
    let saved_path = maybe_save_desktop_file(&rt.shell_kind, "", &filename, &content);
    Ok(Json(serde_json::json!({
        "ok": true,
        "filename": filename,
        "content": content,
        "saved_path": saved_path,
    })))
}

#[derive(Debug, Deserialize)]
pub struct RestorePwReq {
    pub content: String,
    pub passphrase: String,
}

/// Restores an account from a password-protected `.fsmp-backup` file.
pub async fn restore_password(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
    Json(req): Json<RestorePwReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    let file_obj: PasswordBackupFile = serde_json::from_str(req.content.trim())
        .map_err(|_| err_json(StatusCode::BAD_REQUEST, "invalid .fsmp-backup file format"))?;
    if file_obj.magic != PW_BACKUP_MAGIC {
        return Err(err_json(
            StatusCode::BAD_REQUEST,
            "unrecognized backup file magic",
        ));
    }
    let salt_v = hex::decode(file_obj.salt_hex.trim())
        .map_err(|_| err_json(StatusCode::BAD_REQUEST, "invalid backup salt"))?;
    let salt: [u8; 16] = salt_v
        .as_slice()
        .try_into()
        .map_err(|_| err_json(StatusCode::BAD_REQUEST, "invalid backup salt length"))?;
    let nonce_v = hex::decode(file_obj.nonce_hex.trim())
        .map_err(|_| err_json(StatusCode::BAD_REQUEST, "invalid backup nonce"))?;
    let nonce: [u8; NONCE_SIZE] = nonce_v
        .as_slice()
        .try_into()
        .map_err(|_| err_json(StatusCode::BAD_REQUEST, "invalid backup nonce length"))?;
    let ct = STANDARD
        .decode(file_obj.ciphertext_b64.trim())
        .map_err(|_| err_json(StatusCode::BAD_REQUEST, "invalid backup ciphertext"))?;
    let key = derive_password_key(req.passphrase.as_bytes(), &salt, file_obj.params)
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e.to_string()))?;
    let mut aad = Vec::from(format!("{PW_BACKUP_MAGIC}:").as_bytes());
    aad.extend_from_slice(&salt);
    let plain = Zeroizing::new(open_xchacha(&key, &nonce, &ct, &aad).map_err(|_| {
        err_json(
            StatusCode::UNAUTHORIZED,
            "wrong passphrase or corrupted backup file",
        )
    })?);
    let payload: AccountRecoveryPayload = serde_json::from_slice(&plain)
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e.to_string()))?;
    let address = resurrect_from_payload(&rt, payload).await?;
    Ok(Json(serde_json::json!({ "ok": true, "address": address })))
}
