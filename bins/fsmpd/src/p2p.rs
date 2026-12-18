use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State},
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use fsmp_identity::has_leading_zero_bits;
use fsmp_wire::{blake3_hash, compute_frame_stamp_hash, BLOB_CHUNK_SIZE, FRAME_MAGIC, FRAME_SIZE};
use std::path::PathBuf;
use std::sync::Arc;
use tracing::{info, warn};

use crate::registry::AccountRegistry;
use crate::state::IngestOutcome;

const MAX_P2P_BLOBS: usize = 512;
const P2P_BLOB_MAX_AGE_SECS: u64 = 1800;

pub async fn run_p2p_server(registry: Arc<AccountRegistry>, bind_addr: String) {
    let p2p_blobs_dir = registry.root_data_dir.join("p2p_blobs");
    if let Err(e) = std::fs::create_dir_all(&p2p_blobs_dir) {
        warn!(
            "Failed creating p2p_blobs dir {}: {e}",
            p2p_blobs_dir.display()
        );
        return;
    }

    let app = Router::new()
        .route("/fsmp/v1/p2p-health", get(p2p_health))
        .route(
            "/fsmp/v1/direct-blob",
            post(post_direct_blob).layer(DefaultBodyLimit::max(BLOB_CHUNK_SIZE + 64)),
        )
        .route("/fsmp/v1/direct-blob/:locator", get(get_direct_blob))
        .route("/fsmp/v1/direct-frame", post(post_direct_frame))
        .with_state(registry.clone());

    let listener = match tokio::net::TcpListener::bind(&bind_addr).await {
        Ok(l) => l,
        Err(e) => {
            warn!("Direct P2P ingress failed to bind on {bind_addr}: {e}");
            return;
        }
    };
    info!("Direct P2P Zero-Knowledge Ingress listening on http://{bind_addr}");
    if let Err(e) = axum::serve(listener, app).await {
        warn!("Direct P2P ingress exited: {e}");
    }
}

async fn p2p_health() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "protocol": "FSMP-P2P", "version": "0.7" }))
}

fn verify_blob_pow(locator: &[u8; 32], nonce: u64, bits: u32) -> bool {
    if bits == 0 {
        return true;
    }
    let mut h = blake3::Hasher::new();
    h.update(b"FSMP-BLOB-STAMP-v1");
    h.update(locator);
    h.update(&nonce.to_be_bytes());
    let digest = h.finalize();
    has_leading_zero_bits(digest.as_bytes(), bits)
}

fn prune_p2p_blobs(dir: &PathBuf) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let now = std::time::SystemTime::now();
    let mut kept: Vec<(PathBuf, std::time::SystemTime)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("bin") {
            continue;
        }
        let mtime = entry.metadata().and_then(|m| m.modified()).unwrap_or(now);
        let age = now.duration_since(mtime).map(|d| d.as_secs()).unwrap_or(0);
        if age > P2P_BLOB_MAX_AGE_SECS {
            let _ = std::fs::remove_file(&path);
        } else {
            kept.push((path, mtime));
        }
    }
    if kept.len() > MAX_P2P_BLOBS {
        kept.sort_by_key(|(_, t)| *t);
        let remove_n = kept.len() - MAX_P2P_BLOBS;
        for (p, _) in kept.into_iter().take(remove_n) {
            let _ = std::fs::remove_file(p);
        }
    }
}

async fn post_direct_blob(
    State(registry): State<Arc<AccountRegistry>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    if body.len() != BLOB_CHUNK_SIZE {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": format!("Blobs must be strictly {BLOB_CHUNK_SIZE} bytes")
            })),
        ));
    }
    let nonce_str = headers
        .get("x-fsmp-blob-nonce")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            (
                StatusCode::PAYMENT_REQUIRED,
                Json(serde_json::json!({ "error": "Missing X-FSMP-Blob-Nonce header" })),
            )
        })?;
    let nonce: u64 = nonce_str.trim().parse().map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid X-FSMP-Blob-Nonce" })),
        )
    })?;

    let locator = blake3_hash(&body);
    if !verify_blob_pow(&locator, nonce, registry.default_stamp_pow_bits) {
        return Err((
            StatusCode::PAYMENT_REQUIRED,
            Json(serde_json::json!({ "error": "Blob PoW stamp insufficient" })),
        ));
    }

    let loc_hex = hex::encode(locator);
    let dir = registry.root_data_dir.join("p2p_blobs");
    let _ = std::fs::create_dir_all(&dir);
    prune_p2p_blobs(&dir);
    let blob_path = dir.join(format!("{loc_hex}.bin"));
    if !blob_path.exists() {
        std::fs::write(&blob_path, &body).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": format!("Failed storing direct blob: {e}") })),
            )
        })?;
    }

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "locatorId": loc_hex,
            "size": BLOB_CHUNK_SIZE,
            "direct": true
        })),
    ))
}

async fn get_direct_blob(
    State(registry): State<Arc<AccountRegistry>>,
    Path(locator): Path<String>,
) -> impl IntoResponse {
    let clean = locator.trim().to_ascii_lowercase();
    if clean.len() != 64
        || !clean
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return (StatusCode::BAD_REQUEST, "Invalid locator").into_response();
    }
    let blob_path = registry
        .root_data_dir
        .join("p2p_blobs")
        .join(format!("{clean}.bin"));
    match std::fs::read(&blob_path) {
        Ok(bytes) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/octet-stream")],
            bytes,
        )
            .into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "Blob not found").into_response(),
    }
}

async fn post_direct_frame(
    State(registry): State<Arc<AccountRegistry>>,
    body: Bytes,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    if body.len() != FRAME_SIZE {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": format!("Expected {FRAME_SIZE} bytes") })),
        ));
    }
    let frame_arr: [u8; FRAME_SIZE] = body.to_vec().try_into().map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid frame length" })),
        )
    })?;
    if frame_arr[0..6] != FRAME_MAGIC {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid FSMP02 magic" })),
        ));
    }
    let target_tag: [u8; 32] = frame_arr[6..38].try_into().unwrap();
    let target_state = {
        let guard = registry.accounts.read().await;
        guard
            .iter()
            .find(|e| e.state.mailbox_tag == target_tag)
            .map(|e| e.state.clone())
    }
    .ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Unknown mailbox tag on this P2P endpoint" })),
        )
    })?;

    let blind_pass = &frame_arr[48..80];
    let is_zero_pass = blind_pass.iter().all(|&b| b == 0);
    let mut lane_is_priority = false;
    if !is_zero_pass {
        let pass_commit_hex = hex::encode(blake3_hash(blind_pass));
        if target_state
            .consume_local_pass_commitment(&pass_commit_hex)
            .await
        {
            lane_is_priority = true;
        }
    }
    if !lane_is_priority {
        let stamp_hash = compute_frame_stamp_hash(&frame_arr);
        if !has_leading_zero_bits(&stamp_hash, target_state.config.stamp_pow_bits) {
            return Err((
                StatusCode::PAYMENT_REQUIRED,
                Json(serde_json::json!({ "error": "Anti-spam check failed on direct P2P frame" })),
            ));
        }
    }

    let outcome = target_state
        .ingest_inbound_mail_frame(&frame_arr, lane_is_priority, "direct-p2p")
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e })),
            )
        })?;
    if outcome == IngestOutcome::Undecryptable {
        return Err((
            StatusCode::CONFLICT,
            Json(
                serde_json::json!({ "error": "Recipient device lacks target prekey; retry via relay" }),
            ),
        ));
    }

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "accepted": true,
            "delivery": "direct-p2p",
            "parked": false
        })),
    ))
}
