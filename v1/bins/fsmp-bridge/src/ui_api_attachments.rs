//! Attachment staging (raw binary, zero JS base64), OHTTP chunk download with
//! encrypted local cache, and Desktop/Android save endpoints.

use std::path::Path;

use axum::{
    body::Bytes,
    extract::{Query, State},
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use fsmp_crypto::{random_bytes, MAX_ATTACHMENT_BYTES};
use fsmp_transport::{OhttpTransport, SsrfPolicy};
use fsmp_vault::StoredAttachment;
use serde::{Deserialize, Serialize};

use crate::{
    app_state::AppRuntime,
    attachments::{
        download_attachment_chunks, load_cached_blob, save_cached_blob, OutboundAttachment,
    },
    config::BridgeProfile,
    ui_api::{err_json, require_auth},
};

#[derive(Debug, Serialize, Deserialize)]
struct StagedMeta {
    filename: String,
    mime_type: String,
    size: usize,
}

fn sanitize_filename(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("attachment");
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() {
        "attachment".to_string()
    } else {
        trimmed.chars().take(128).collect()
    }
}

fn write_file_0600(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|e| e.to_string())?;
    f.write_all(bytes).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())
}

#[derive(Debug, Deserialize)]
pub struct StageQuery {
    pub filename: String,
    pub mime: Option<String>,
}

/// Stages a raw binary attachment locally (`data_dir/staged/`) prior to send.
pub async fn stage_attachment(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
    Query(q): Query<StageQuery>,
    body: Bytes,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    if body.len() > MAX_ATTACHMENT_BYTES {
        return Err(err_json(
            StatusCode::PAYLOAD_TOO_LARGE,
            "attachment exceeds 25 MiB limit",
        ));
    }
    let staged_dir = rt.data_dir.join("staged");
    std::fs::create_dir_all(&staged_dir)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let stage_id = hex::encode(random_bytes::<12>());
    let filename = sanitize_filename(&q.filename);
    let mime_type = q
        .mime
        .filter(|m| !m.trim().is_empty())
        .unwrap_or_else(|| "application/octet-stream".to_string());
    let bin_path = staged_dir.join(format!("{stage_id}.bin"));
    let meta_path = staged_dir.join(format!("{stage_id}.meta.json"));
    write_file_0600(&bin_path, &body)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    let meta = StagedMeta {
        filename: filename.clone(),
        mime_type: mime_type.clone(),
        size: body.len(),
    };
    let meta_bytes = serde_json::to_vec(&meta)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    write_file_0600(&meta_path, &meta_bytes)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "stage_id": stage_id,
        "filename": filename,
        "mime_type": mime_type,
        "size": body.len(),
    })))
}

#[derive(Debug, Deserialize)]
pub struct UnstageReq {
    pub stage_id: String,
}

pub async fn unstage_attachment(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
    Json(req): Json<UnstageReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    let id = req.stage_id.trim();
    if id.chars().all(|c| c.is_ascii_hexdigit()) && id.len() == 24 {
        let dir = rt.data_dir.join("staged");
        let _ = std::fs::remove_file(dir.join(format!("{id}.bin")));
        let _ = std::fs::remove_file(dir.join(format!("{id}.meta.json")));
    }
    Ok(Json(serde_json::json!({ "ok": true })))
}

/// Loads staged attachments and deletes their temporary staging files.
pub(crate) fn load_and_consume_staged(
    rt: &AppRuntime,
    stage_ids: &[String],
) -> Result<Vec<OutboundAttachment>, String> {
    let dir = rt.data_dir.join("staged");
    let mut out = Vec::with_capacity(stage_ids.len());
    let mut total = 0usize;
    for raw_id in stage_ids {
        let id = raw_id.trim();
        if !id.chars().all(|c| c.is_ascii_hexdigit()) || id.len() != 24 {
            return Err("invalid staged attachment id".to_string());
        }
        let bin_path = dir.join(format!("{id}.bin"));
        let meta_path = dir.join(format!("{id}.meta.json"));
        let meta_raw =
            std::fs::read(&meta_path).map_err(|_| "staged attachment not found".to_string())?;
        let meta: StagedMeta =
            serde_json::from_slice(&meta_raw).map_err(|e| format!("invalid stage meta: {e}"))?;
        let bytes =
            std::fs::read(&bin_path).map_err(|_| "staged attachment bytes missing".to_string())?;
        total = total.saturating_add(bytes.len());
        if total > MAX_ATTACHMENT_BYTES {
            return Err("total attachments exceed 25 MiB limit".to_string());
        }
        let _ = std::fs::remove_file(&bin_path);
        let _ = std::fs::remove_file(&meta_path);
        out.push(OutboundAttachment {
            filename: meta.filename,
            mime_type: meta.mime_type,
            bytes,
        });
    }
    Ok(out)
}

/// Resolves an attachment plaintext from the local encrypted cache or Blind Dropbox via OHTTP.
/// Drops `MailboxDb` strictly before any `.await` so Axum handlers stay `Send`.
pub(crate) async fn resolve_attachment_bytes(
    rt: &AppRuntime,
    prof: &BridgeProfile,
    uid: i64,
    blob_id_hex: &str,
) -> Result<(StoredAttachment, Vec<u8>), String> {
    let target_raw = hex::decode(blob_id_hex.trim()).map_err(|_| "invalid blob_id".to_string())?;
    let target_id: [u8; 32] = target_raw
        .as_slice()
        .try_into()
        .map_err(|_| "blob_id must be 32 bytes".to_string())?;
    let (msg_id, att) = {
        let db = rt.open_account_db(prof)?;
        let (msg, _) = db
            .get_message_by_uid(uid)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "message not found".to_string())?;
        let att = msg
            .attachments
            .into_iter()
            .find(|a| a.blob_id == target_id)
            .ok_or_else(|| "attachment not found on message".to_string())?;
        (msg.msg_id, att)
    };
    let mk = prof.vault_master_key().map_err(|e| e.to_string())?;
    if let Some(cached) = load_cached_blob(&rt.data_dir, &mk, &att.blob_id)? {
        return Ok((att, cached));
    }
    let ssrf = if rt.allow_local {
        SsrfPolicy::for_local_tests()
    } else {
        SsrfPolicy::default()
    };
    let cfg = OhttpTransport::fetch_config(&prof.ohttp_relay_url, ssrf)
        .await
        .map_err(|e| format!("ohttp config failed: {e}"))?;
    let transport =
        OhttpTransport::new(prof.ohttp_relay_url.clone(), cfg, ssrf).map_err(|e| e.to_string())?;
    let dbx_url = if att.dropbox_url.trim().is_empty() {
        prof.dropbox_url.as_str()
    } else {
        att.dropbox_url.as_str()
    };
    let plain = download_attachment_chunks(&transport, dbx_url, msg_id, &att).await?;
    let _ = save_cached_blob(&rt.data_dir, &mk, &att.blob_id, &plain);
    Ok((att, plain))
}

#[derive(Debug, Deserialize)]
pub struct AttachmentQuery {
    pub account: String,
    pub uid: i64,
    pub blob_id: String,
}

/// Streams raw decrypted attachment bytes (used by Android 8 KiB streaming downloader & tests).
pub async fn download_attachment_raw(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
    Query(q): Query<AttachmentQuery>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    let prof = rt
        .find_account(&q.account)
        .ok_or_else(|| err_json(StatusCode::NOT_FOUND, "account not found"))?;
    let (att, plain) = resolve_attachment_bytes(&rt, &prof, q.uid, &q.blob_id)
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, &e))?;
    let safe = sanitize_filename(&att.filename);
    let disp = format!("attachment; filename=\"{safe}\"");
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, att.mime_type),
            (header::CONTENT_DISPOSITION, disp),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
        plain,
    ))
}

#[derive(Debug, Deserialize)]
pub struct SaveAttachmentReq {
    pub account: String,
    pub uid: i64,
    pub blob_id_hex: String,
}

/// Downloads & decrypts an attachment and saves it to `~/Downloads/fsmp-attachments/` on Desktop.
pub async fn save_attachment_desktop(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
    Json(req): Json<SaveAttachmentReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    let prof = rt
        .find_account(&req.account)
        .ok_or_else(|| err_json(StatusCode::NOT_FOUND, "account not found"))?;
    let (att, plain) = resolve_attachment_bytes(&rt, &prof, req.uid, &req.blob_id_hex)
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, &e))?;
    let safe = sanitize_filename(&att.filename);
    let mut saved_path: Option<String> = None;
    if rt.shell_kind != "android" {
        if let Some(home) = std::env::var_os("HOME") {
            let dir = std::path::PathBuf::from(home)
                .join("Downloads")
                .join("fsmp-attachments");
            if std::fs::create_dir_all(&dir).is_ok() {
                let mut target = dir.join(&safe);
                if target.exists() {
                    let prefix = hex::encode(random_bytes::<3>());
                    target = dir.join(format!("{prefix}-{safe}"));
                }
                if write_file_0600(&target, &plain).is_ok() {
                    saved_path = Some(target.display().to_string());
                }
            }
        }
    }
    Ok(Json(serde_json::json!({
        "ok": true,
        "filename": safe,
        "mime_type": att.mime_type,
        "plain_size": att.plain_size,
        "saved_path": saved_path,
    })))
}
