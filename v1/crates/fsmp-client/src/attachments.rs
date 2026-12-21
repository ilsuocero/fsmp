//! PADMÉ-padded, 256 KiB chunked E2EE attachment upload/download over OHTTP
//! plus encrypted-at-rest local blob cache (`data_dir/blobs/<blob_id>.enc`).

use std::path::Path;
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine};
use fsmp_crypto::{
    derive_key, open_chunk, open_xchacha, padme_padded_len, random_bytes, seal_chunk, seal_xchacha,
    ChunkMetadata, BLOB_CHUNK_PLAIN_SIZE, MAX_ATTACHMENT_BYTES, NONCE_SIZE,
};
use fsmp_envelope::AttachmentRef;
use fsmp_transport::TransportAdapter;
use fsmp_vault::StoredAttachment;
use serde::{Deserialize, Serialize};

pub const OVERFLOW_MANIFEST_MIME: &str = "x-fsmp/manifest";
pub const OVERFLOW_MANIFEST_FILENAME: &str = "m";
pub const INLINE_BODY_SOFT_LIMIT: usize = 250;
/// 160 KiB plaintext chunk fits cleanly inside a live `fsmp-ohttp` 2 MiB JSON limit
/// (zero VPS redeploy needed) while staying strictly <= `BLOB_CHUNK_PLAIN_SIZE`.
pub const UPLOAD_CHUNK_PLAIN_SIZE: usize = 160 * 1024;
const _: () = assert!(UPLOAD_CHUNK_PLAIN_SIZE <= BLOB_CHUNK_PLAIN_SIZE);

/// Packed overflow manifest carrying arbitrary body text and attachment references
/// as a single compact `AttachmentRef` inside the fixed `2786 B` `FSM1` inner payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverflowManifest {
    pub body_text: String,
    pub attachments: Vec<AttachmentRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundAttachment {
    pub filename: String,
    pub mime_type: String,
    pub bytes: Vec<u8>,
}

/// Derives a unique deterministic blob ID for each chunk of an attachment.
pub fn derive_chunk_blob_id(blob_id: &[u8; 32], chunk_index: u32) -> [u8; 32] {
    let mut mat = [0u8; 36];
    mat[..32].copy_from_slice(blob_id);
    mat[32..].copy_from_slice(&chunk_index.to_le_bytes());
    derive_key("FSMP-V1-CHUNK-BLOB-ID", &mat)
}

/// Encrypts (PADMÉ + XChaCha20-Poly1305 per 256 KiB chunk) and uploads an attachment
/// to Blind Dropbox via OHTTP with retry on transient errors / HTTP 429.
pub async fn upload_attachment_chunks(
    transport: &dyn TransportAdapter,
    dbx_base: &str,
    msg_id: [u8; 16],
    att: &OutboundAttachment,
) -> Result<AttachmentRef, String> {
    if att.bytes.len() > MAX_ATTACHMENT_BYTES {
        return Err(format!(
            "attachment '{}' exceeds 25 MiB limit",
            att.filename
        ));
    }
    let blob_id = random_bytes::<32>();
    let content_key = random_bytes::<32>();
    let padded_len = padme_padded_len(att.bytes.len()).max(1);
    let total_chunks = padded_len.div_ceil(UPLOAD_CHUNK_PLAIN_SIZE) as u32;
    let base = dbx_base.trim_end_matches('/');

    for chunk_index in 0..total_chunks {
        let start = (chunk_index as usize) * UPLOAD_CHUNK_PLAIN_SIZE;
        let end = (start + UPLOAD_CHUNK_PLAIN_SIZE).min(padded_len);
        let mut plain_chunk = vec![0u8; end.saturating_sub(start)];
        if start < att.bytes.len() {
            let copy_len = (att.bytes.len() - start).min(plain_chunk.len());
            plain_chunk[..copy_len].copy_from_slice(&att.bytes[start..start + copy_len]);
        }
        let meta = ChunkMetadata {
            blob_id,
            msg_id,
            chunk_index,
            total_chunks,
        };
        let sealed = seal_chunk(&content_key, meta, &plain_chunk).map_err(|e| e.to_string())?;
        let chunk_id = derive_chunk_blob_id(&blob_id, chunk_index);
        let body = serde_json::to_vec(&serde_json::json!({
            "blob_id_hex": hex::encode(chunk_id),
            "data_b64": STANDARD.encode(sealed),
        }))
        .map_err(|e| e.to_string())?;
        let url = format!("{base}/v1/blobs");

        let backoffs_429 = [3u64, 6, 15, 35];
        let mut last_err = String::new();
        let mut ok = false;
        for attempt in 0..5 {
            match transport.post_json(&url, &body).await {
                Ok(resp) if resp.status == 200 => {
                    ok = true;
                    break;
                }
                Ok(resp) if resp.status == 429 => {
                    last_err = format!("chunk {chunk_index}: HTTP 429 rate limited");
                    if attempt < backoffs_429.len() {
                        tokio::time::sleep(Duration::from_secs(backoffs_429[attempt])).await;
                    }
                }
                Ok(resp) => {
                    return Err(format!(
                        "attachment chunk {chunk_index} rejected with HTTP {}",
                        resp.status
                    ));
                }
                Err(e) => {
                    last_err = format!("chunk {chunk_index}: {e}");
                    if attempt < 4 {
                        tokio::time::sleep(Duration::from_millis(400)).await;
                    }
                }
            }
        }
        if !ok {
            return Err(format!(
                "failed uploading attachment '{}' ({last_err})",
                att.filename
            ));
        }
    }

    Ok(AttachmentRef {
        blob_id,
        filename: att.filename.clone(),
        mime_type: att.mime_type.clone(),
        plain_size: att.bytes.len() as u64,
        total_chunks,
        content_key,
    })
}

/// Downloads and authenticates every PADMÉ chunk of an attachment via OHTTP,
/// verifying AAD binding (`blob_id`, `msg_id`, `chunk_index`, `total_chunks`).
pub async fn download_attachment_chunks(
    transport: &dyn TransportAdapter,
    dbx_base: &str,
    msg_id: [u8; 16],
    att: &StoredAttachment,
) -> Result<Vec<u8>, String> {
    if att.plain_size as usize > MAX_ATTACHMENT_BYTES {
        return Err("attachment exceeds 25 MiB limit".to_string());
    }
    let base = dbx_base.trim_end_matches('/');
    let mut out = Vec::with_capacity(att.plain_size as usize);

    for chunk_index in 0..att.total_chunks {
        let chunk_id = derive_chunk_blob_id(&att.blob_id, chunk_index);
        let url = format!("{base}/v1/blobs/{}", hex::encode(chunk_id));
        let resp = transport
            .get_bytes(&url)
            .await
            .map_err(|e| format!("chunk {chunk_index} fetch failed: {e}"))?;
        if resp.status != 200 {
            return Err(format!(
                "chunk {chunk_index} download returned HTTP {}",
                resp.status
            ));
        }
        let val: serde_json::Value =
            serde_json::from_slice(&resp.body).map_err(|e| format!("invalid blob json: {e}"))?;
        let b64 = val["data_b64"].as_str().ok_or("missing data_b64")?;
        let sealed = STANDARD
            .decode(b64.trim())
            .map_err(|e| format!("invalid data_b64: {e}"))?;
        let meta = ChunkMetadata {
            blob_id: att.blob_id,
            msg_id,
            chunk_index,
            total_chunks: att.total_chunks,
        };
        let chunk = open_chunk(&att.content_key, meta, &sealed)
            .map_err(|e| format!("chunk {chunk_index} auth failed: {e}"))?;
        out.extend_from_slice(&chunk);
    }

    out.truncate(att.plain_size as usize);
    Ok(out)
}

fn cache_path(data_dir: &Path, blob_id: &[u8; 32]) -> std::path::PathBuf {
    data_dir
        .join("blobs")
        .join(format!("{}.enc", hex::encode(blob_id)))
}

/// Saves decrypted attachment plaintext encrypted at rest under `vault_mk`.
pub fn save_cached_blob(
    data_dir: &Path,
    vault_mk: &[u8; 32],
    blob_id: &[u8; 32],
    plain: &[u8],
) -> Result<(), String> {
    let dir = data_dir.join("blobs");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let key = derive_key("FSMP-V1-LOCAL-BLOB-CACHE", vault_mk);
    let nonce = random_bytes::<NONCE_SIZE>();
    let ct = seal_xchacha(&key, &nonce, plain, blob_id).map_err(|e| e.to_string())?;
    let mut buf = Vec::with_capacity(NONCE_SIZE + ct.len());
    buf.extend_from_slice(&nonce);
    buf.extend_from_slice(&ct);

    let path = cache_path(data_dir, blob_id);
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&path).map_err(|e| e.to_string())?;
    f.write_all(&buf).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())
}

/// Loads an encrypted cached attachment from `data_dir/blobs/`, if present.
pub fn load_cached_blob(
    data_dir: &Path,
    vault_mk: &[u8; 32],
    blob_id: &[u8; 32],
) -> Result<Option<Vec<u8>>, String> {
    let path = cache_path(data_dir, blob_id);
    if !path.exists() {
        return Ok(None);
    }
    let buf = std::fs::read(&path).map_err(|e| e.to_string())?;
    if buf.len() < NONCE_SIZE + 16 {
        return Err("cached blob truncated".to_string());
    }
    let nonce: [u8; NONCE_SIZE] = buf[..NONCE_SIZE]
        .try_into()
        .map_err(|_| "invalid cached nonce".to_string())?;
    let key = derive_key("FSMP-V1-LOCAL-BLOB-CACHE", vault_mk);
    open_xchacha(&key, &nonce, &buf[NONCE_SIZE..], blob_id)
        .map(Some)
        .map_err(|_| "cached blob decryption failed".to_string())
}

/// Best-effort removal of a locally cached encrypted attachment blob.
pub fn delete_cached_blob(data_dir: &Path, blob_id: &[u8; 32]) {
    let _ = std::fs::remove_file(cache_path(data_dir, blob_id));
}
