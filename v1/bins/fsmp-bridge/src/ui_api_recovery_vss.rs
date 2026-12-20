//! Sovereign Account Backup & Recovery — 5 passwordless `.fsmp-share` files
//! (3-of-5 Feldman VSS over Ristretto255).

use std::collections::HashSet;
use std::path::Path;

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use fsmp_crypto::{
    open_xchacha, random_bytes, reconstruct_secret_32, seal_xchacha, split_secret_32, verify_share,
    GuardianShare, NONCE_SIZE,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    app_state::AppRuntime,
    ui_api::{err_json, require_auth},
    ui_api_recovery::{
        load_payload, maybe_save_desktop_file, resurrect_from_payload, sanitize_name,
        AccountRecoveryPayload,
    },
};

const VSS_BACKUP_MAGIC: &str = "FSMP-VSS-3OF5-V1";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VssShareFile {
    magic: String,
    address_hint: String,
    share: GuardianShare,
    nonce_hex: String,
    ciphertext_b64: String,
}

#[derive(Debug, Deserialize)]
pub struct ExportSharesReq {
    pub address: String,
}

/// Option 2: Exports 5 passwordless `.fsmp-share` files (3-of-5 Feldman VSS over Ristretto255).
pub async fn export_shares(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
    Json(req): Json<ExportSharesReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    let payload = load_payload(&rt, &req.address)?;
    let plain = Zeroizing::new(
        serde_json::to_vec(&payload)
            .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?,
    );
    let recovery_key = Zeroizing::new(random_bytes::<32>());
    let nonce = random_bytes::<NONCE_SIZE>();
    let ct = seal_xchacha(&recovery_key, &nonce, &plain, VSS_BACKUP_MAGIC.as_bytes())
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let (shares, _commit) = split_secret_32(&recovery_key, 3, 5)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;

    let safe = sanitize_name(&payload.address);
    let subdir = format!("{safe}-3of5");
    let mut files = Vec::with_capacity(5);
    let mut saved_dir = None;
    let nonce_hex = hex::encode(nonce);
    let ct_b64 = STANDARD.encode(ct);

    for share in shares {
        let idx = share.index;
        let obj = VssShareFile {
            magic: VSS_BACKUP_MAGIC.to_string(),
            address_hint: payload.address.clone(),
            share,
            nonce_hex: nonce_hex.clone(),
            ciphertext_b64: ct_b64.clone(),
        };
        let content = serde_json::to_string_pretty(&obj)
            .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
        let filename = format!("fsmp-share-{idx}of5-{safe}.fsmp-share");
        if let Some(p) = maybe_save_desktop_file(&rt.shell_kind, &subdir, &filename, &content) {
            if let Some(parent) = Path::new(&p).parent() {
                saved_dir = Some(parent.display().to_string());
            }
        }
        files.push(serde_json::json!({
            "index": idx,
            "filename": filename,
            "content": content,
        }));
    }
    Ok(Json(serde_json::json!({
        "ok": true,
        "address": payload.address,
        "threshold": 3,
        "total_shares": 5,
        "saved_dir": saved_dir,
        "files": files,
    })))
}

#[derive(Debug, Deserialize)]
pub struct RestoreSharesReq {
    pub shares_json: Vec<String>,
}

/// Resurrects an account from any 3 of 5 passwordless `.fsmp-share` files.
pub async fn restore_shares(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
    Json(req): Json<RestoreSharesReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    if req.shares_json.len() < 3 {
        return Err(err_json(
            StatusCode::BAD_REQUEST,
            "at least 3 of 5 .fsmp-share files are required",
        ));
    }
    let mut seen_idx = HashSet::new();
    let mut parsed_files: Vec<VssShareFile> = Vec::with_capacity(req.shares_json.len());
    for raw in &req.shares_json {
        let obj: VssShareFile = serde_json::from_str(raw.trim())
            .map_err(|_| err_json(StatusCode::BAD_REQUEST, "invalid .fsmp-share file format"))?;
        if obj.magic != VSS_BACKUP_MAGIC {
            return Err(err_json(
                StatusCode::BAD_REQUEST,
                "unrecognized share file magic",
            ));
        }
        if seen_idx.insert(obj.share.index) {
            parsed_files.push(obj);
        }
    }
    if parsed_files.len() < 3 {
        return Err(err_json(
            StatusCode::BAD_REQUEST,
            "need at least 3 distinct share indices",
        ));
    }
    let first = &parsed_files[0];
    let expected_commit = &first.share.commitment;
    let mut shares = Vec::with_capacity(parsed_files.len());
    for f in &parsed_files {
        if f.share.commitment != *expected_commit
            || f.nonce_hex != first.nonce_hex
            || f.ciphertext_b64 != first.ciphertext_b64
        {
            return Err(err_json(
                StatusCode::BAD_REQUEST,
                "shares belong to different backups",
            ));
        }
        verify_share(&f.share, expected_commit).map_err(|e| {
            err_json(
                StatusCode::BAD_REQUEST,
                &format!("share verification failed: {e}"),
            )
        })?;
        shares.push(f.share.clone());
    }
    let recovery_key = reconstruct_secret_32(&shares, expected_commit).map_err(|e| {
        err_json(
            StatusCode::BAD_REQUEST,
            &format!("share verification failed: {e}"),
        )
    })?;
    let nonce_v = hex::decode(first.nonce_hex.trim())
        .map_err(|_| err_json(StatusCode::BAD_REQUEST, "invalid share nonce"))?;
    let nonce: [u8; NONCE_SIZE] = nonce_v
        .as_slice()
        .try_into()
        .map_err(|_| err_json(StatusCode::BAD_REQUEST, "invalid share nonce length"))?;
    let ct = STANDARD
        .decode(first.ciphertext_b64.trim())
        .map_err(|_| err_json(StatusCode::BAD_REQUEST, "invalid share ciphertext"))?;
    let plain = Zeroizing::new(
        open_xchacha(&recovery_key, &nonce, &ct, VSS_BACKUP_MAGIC.as_bytes()).map_err(|_| {
            err_json(
                StatusCode::BAD_REQUEST,
                "failed decrypting recovered backup",
            )
        })?,
    );
    let payload: AccountRecoveryPayload = serde_json::from_slice(&plain)
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e.to_string()))?;
    let address = resurrect_from_payload(&rt, payload).await?;
    Ok(Json(serde_json::json!({ "ok": true, "address": address })))
}
