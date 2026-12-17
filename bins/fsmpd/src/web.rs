use crate::registry::{
    constant_time_eq, AccountRegistry, AccountSummary, AddAccountRequest,
};
use crate::state::AppState;
use axum::{
    extract::{Path, Query, Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use fsmp_crdt::{CrdtMutation, DeviceRevocation, Folder, StoredMessage};
use fsmp_identity::EnterprisePolicy;
use fsmp_recovery::{
    export_shamir_share_kit, parse_any_shamir_share_json, recover_from_shamir_share_files,
    SovereignShamirShareFile,
};
use fsmp_wire::{encrypt_sovereign_cert, AuthMode, MailboxCertPayload};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Deserialize, Default)]
struct AccountQuery {
    account: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StatusResponse {
    protocol: &'static str,
    address: String,
    bridge_email: String,
    mnemonic_tag: String,
    device_id_hex: String,
    policy: String,
    merkle_root: Option<String>,
    crdt_ops_count: usize,
    message_count: usize,
    shredded_count: usize,
    imap_addr: String,
    smtp_addr: String,
    relays: Vec<String>,
    cached_contacts_count: usize,
    kt_pinned_relays_count: usize,
    local_one_time_prekeys_count: usize,
    identity_error: Option<String>,
    local_auth_enabled: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PrimaryAccountRequest {
    address: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CertExportRequest {
    passphrase: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ShamirKitRequest {
    threshold: Option<u8>,
    total: Option<u8>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ShamirVerifyRequest {
    shares: Vec<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SendRequest {
    to: String,
    subject: String,
    body: String,
    auth_mode: Option<String>,
    request_delivery_receipt: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FlagRequest {
    read: Option<bool>,
    starred: Option<bool>,
    folder: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TrustContactRequest {
    address: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PolicyUpdateRequest {
    policy: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeviceRevokeRequest {
    device_pk_hex: String,
    reason: Option<String>,
    #[serde(default)]
    allow_self: bool,
}

fn extract_host_only(raw: &str) -> String {
    let s = raw.trim().to_ascii_lowercase();
    if let Some(after_open) = s.strip_prefix('[') {
        if let Some(close) = after_open.find(']') {
            return after_open[..close].to_string();
        }
    }
    match s.split_once(':') {
        Some((h, _)) => h.to_string(),
        None => s,
    }
}

fn is_allowed_local_host(host: &str, bind_addr: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    if matches!(
        host,
        "127.0.0.1"
            | "localhost"
            | "::1"
            | "alice-pc"
            | "alice-phone"
            | "bob-acme"
            | "fsmp-alice-pc"
            | "fsmp-alice-phone"
            | "fsmp-bob-acme"
    ) {
        return true;
    }
    let bind_host = extract_host_only(bind_addr);
    !bind_host.is_empty()
        && !matches!(bind_host.as_str(), "0.0.0.0" | "::" | "*")
        && host == bind_host
}

fn extract_origin_host(origin: &str) -> Option<String> {
    let trimmed = origin.trim().to_ascii_lowercase();
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))?;
    let host_port = rest.split('/').next().unwrap_or("");
    let host = extract_host_only(host_port);
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

fn extract_bearer_or_header_token(headers: &HeaderMap) -> Option<String> {
    if let Some(val) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        let trimmed = val.trim();
        if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
            return Some(trimmed[7..].trim().to_string());
        }
    }
    if let Some(val) = headers
        .get("x-fsmp-admin-token")
        .and_then(|v| v.to_str().ok())
    {
        return Some(val.trim().to_string());
    }
    None
}

async fn security_middleware(
    State(registry): State<Arc<AccountRegistry>>,
    req: Request,
    next: Next,
) -> Response {
    let headers = req.headers();
    let host_ok = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(extract_host_only)
        .is_some_and(|h| is_allowed_local_host(&h, &registry.http_addr));
    if !host_ok {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Forbidden Host header (DNS-rebinding guard)" })),
        )
            .into_response();
    }

    let path = req.uri().path();
    if path.starts_with("/api/") {
        if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
            if sfs.trim().eq_ignore_ascii_case("cross-site") {
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({ "error": "Cross-site request blocked" })),
                )
                    .into_response();
            }
        }
        if let Some(origin_raw) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
            let origin_ok = extract_origin_host(origin_raw)
                .is_some_and(|h| is_allowed_local_host(&h, &registry.http_addr));
            if !origin_ok {
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({ "error": "Forbidden Origin header (CSRF guard)" })),
                )
                    .into_response();
            }
        }

        let supplied = extract_bearer_or_header_token(headers).unwrap_or_default();
        if supplied.is_empty()
            || !constant_time_eq(supplied.as_bytes(), registry.admin_token.as_bytes())
        {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "Unauthorized: valid Bearer admin token required" })),
            )
                .into_response();
        }
    }

    next.run(req).await
}

pub fn build_router(registry: Arc<AccountRegistry>) -> Router {
    Router::new()
        .route("/", get(index_html))
        .route("/healthz", get(healthz))
        .route("/api/accounts", get(get_accounts).post(post_add_account))
        .route("/api/accounts/primary", post(post_set_primary_account))
        .route("/api/accounts/:address", delete(delete_account))
        .route("/api/status", get(get_status))
        .route("/api/messages", get(get_messages))
        .route("/api/messages/:msg_id/attachments/:idx", get(get_attachment))
        .route("/api/send", post(post_send))
        .route("/api/messages/:msg_id/flag", post(post_flag))
        .route("/api/messages/:msg_id/shred", post(post_shred))
        .route("/api/crdt/ops", get(get_crdt_ops))
        .route("/api/cert/export", post(post_cert_export))
        .route("/api/recovery/shamir-kit", post(post_shamir_kit))
        .route("/api/recovery/shamir-verify", post(post_shamir_verify))
        .route("/api/contacts", get(get_contacts))
        .route("/api/contacts/trust", post(post_trust_contact))
        .route("/api/contacts/policy", post(post_inbound_policy))
        .route("/api/devices", get(get_devices))
        .route("/api/devices/revoke", post(post_revoke_device))
        .layer(middleware::from_fn_with_state(
            registry.clone(),
            security_middleware,
        ))
        .with_state(registry)
}

async fn resolve_target_state(
    registry: &AccountRegistry,
    query: &AccountQuery,
    headers: &HeaderMap,
) -> Result<Arc<AppState>, (StatusCode, Json<serde_json::Value>)> {
    let requested = query.account.as_deref().or_else(|| {
        headers
            .get("x-fsmp-account")
            .and_then(|v| v.to_str().ok())
    });
    registry.resolve_account(requested).await.ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Requested FSMP account not found" })),
        )
    })
}

async fn healthz() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "ok": true }))
}

async fn index_html() -> Html<&'static str> {
    Html(DASHBOARD_HTML)
}

async fn get_accounts(State(registry): State<Arc<AccountRegistry>>) -> Json<Vec<AccountSummary>> {
    Json(registry.list_summaries().await)
}

async fn post_add_account(
    State(registry): State<Arc<AccountRegistry>>,
    Json(req): Json<AddAccountRequest>,
) -> Result<Json<AccountSummary>, (StatusCode, Json<serde_json::Value>)> {
    registry
        .add_account(req)
        .await
        .map(Json)
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))))
}

async fn post_set_primary_account(
    State(registry): State<Arc<AccountRegistry>>,
    Json(req): Json<PrimaryAccountRequest>,
) -> Result<Json<Vec<AccountSummary>>, (StatusCode, Json<serde_json::Value>)> {
    registry
        .set_primary_account(&req.address)
        .await
        .map(Json)
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))))
}

async fn delete_account(
    State(registry): State<Arc<AccountRegistry>>,
    Path(address): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    registry
        .remove_account(&address)
        .await
        .map(|_| Json(serde_json::json!({ "removed": true })))
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))))
}

async fn get_status(
    State(registry): State<Arc<AccountRegistry>>,
    Query(q): Query<AccountQuery>,
    headers: HeaderMap,
) -> Result<Json<StatusResponse>, (StatusCode, Json<serde_json::Value>)> {
    let state = resolve_target_state(&registry, &q, &headers).await?;
    let crdt = state.crdt.read().await;
    let merkle_root = state.merkle_root.read().await.clone();
    let relays = state.active_relays().await;
    let cached_contacts_count = state.verified_claims.read().await.len();
    let kt_pinned_relays_count = state.pinned_relay_sths.read().await.len();
    let local_one_time_prekeys_count = state.active_one_time_prekeys_count().await;
    let identity_error = state.identity_error.read().await.clone();
    let policy_str = match &state.policy {
        EnterprisePolicy::ModelAPureZk => "Model A (Pure Zero-Knowledge)".to_string(),
        EnterprisePolicy::ModelBThresholdEscrow { threshold, total, .. } => {
            format!("Model B (Transparent {threshold}-of-{total} Legal Escrow)")
        }
    };
    Ok(Json(StatusResponse {
        protocol: "FSMP v0.7.1",
        address: state.config.address.canonical(),
        bridge_email: state.config.address.to_bridge_email(),
        mnemonic_tag: format!("#{}", state.mnemonic_tag),
        device_id_hex: hex::encode(state.device_id),
        policy: policy_str,
        merkle_root,
        crdt_ops_count: crdt.ops_log.len(),
        message_count: crdt.messages.len(),
        shredded_count: crdt.shredded_ids.len(),
        imap_addr: state.config.imap_addr.clone(),
        smtp_addr: state.config.smtp_addr.clone(),
        relays,
        cached_contacts_count,
        kt_pinned_relays_count,
        local_one_time_prekeys_count,
        identity_error,
        local_auth_enabled: state.config.local_password.is_some(),
    }))
}

async fn get_messages(
    State(registry): State<Arc<AccountRegistry>>,
    Query(q): Query<AccountQuery>,
    headers: HeaderMap,
) -> Result<Json<Vec<StoredMessage>>, (StatusCode, Json<serde_json::Value>)> {
    let state = resolve_target_state(&registry, &q, &headers).await?;
    let crdt = state.crdt.read().await;
    let mut list: Vec<StoredMessage> = crdt.messages.values().cloned().collect();
    list.sort_by(|a, b| b.sent_at_utc.cmp(&a.sent_at_utc));
    Ok(Json(list))
}

async fn post_send(
    State(registry): State<Arc<AccountRegistry>>,
    Query(q): Query<AccountQuery>,
    headers: HeaderMap,
    Json(req): Json<SendRequest>,
) -> Result<Json<StoredMessage>, (StatusCode, Json<serde_json::Value>)> {
    let state = resolve_target_state(&registry, &q, &headers).await?;
    let mode = match req.auth_mode.as_deref() {
        Some("deniable") | Some("DeniableConfidential") => AuthMode::DeniableConfidential,
        _ => AuthMode::SignedNonRepudiable,
    };
    state
        .send_message_with_options(
            &req.to,
            &req.subject,
            &req.body,
            Vec::new(),
            mode,
            req.request_delivery_receipt.unwrap_or(false),
        )
        .await
        .map(Json)
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))))
}

async fn post_flag(
    State(registry): State<Arc<AccountRegistry>>,
    Query(q): Query<AccountQuery>,
    headers: HeaderMap,
    Path(msg_id): Path<String>,
    Json(req): Json<FlagRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let state = resolve_target_state(&registry, &q, &headers).await?;
    if let Some(read) = req.read {
        state
            .apply_and_broadcast_mutation(CrdtMutation::SetReadFlag {
                msg_id: msg_id.clone(),
                read,
            })
            .await
            .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))))?;
    }
    if let Some(starred) = req.starred {
        state
            .apply_and_broadcast_mutation(CrdtMutation::SetStarredFlag {
                msg_id: msg_id.clone(),
                starred,
            })
            .await
            .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))))?;
    }
    if let Some(folder_str) = req.folder {
        let folder = match folder_str.to_ascii_lowercase().as_str() {
            "requests" => Folder::Requests,
            "archive" => Folder::Archive,
            "trash" => Folder::Trash,
            "sent" => Folder::Sent,
            _ => Folder::Inbox,
        };
        state
            .apply_and_broadcast_mutation(CrdtMutation::MoveFolder { msg_id, folder })
            .await
            .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))))?;
    }
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn get_contacts(
    State(registry): State<Arc<AccountRegistry>>,
    Query(q): Query<AccountQuery>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let state = resolve_target_state(&registry, &q, &headers).await?;
    let inbound_policy = state.inbound_policy.read().await.clone();
    let trusted_contacts: Vec<String> = {
        let crdt = state.crdt.read().await;
        crdt.trusted_contacts.iter().cloned().collect()
    };
    Ok(Json(serde_json::json!({
        "inboundPolicy": inbound_policy,
        "trustedContacts": trusted_contacts,
    })))
}

async fn post_trust_contact(
    State(registry): State<Arc<AccountRegistry>>,
    Query(q): Query<AccountQuery>,
    headers: HeaderMap,
    Json(req): Json<TrustContactRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let state = resolve_target_state(&registry, &q, &headers).await?;
    let addr = fsmp_identity::FsmpAddress::parse(&req.address)
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e.to_string() }))))?;
    state
        .apply_and_broadcast_mutation(CrdtMutation::TrustContact {
            address: addr.canonical(),
        })
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))))?;
    let trusted_contacts: Vec<String> = {
        let crdt = state.crdt.read().await;
        crdt.trusted_contacts.iter().cloned().collect()
    };
    Ok(Json(serde_json::json!({
        "ok": true,
        "trustedContacts": trusted_contacts,
    })))
}

async fn post_inbound_policy(
    State(registry): State<Arc<AccountRegistry>>,
    Query(q): Query<AccountQuery>,
    headers: HeaderMap,
    Json(req): Json<PolicyUpdateRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let state = resolve_target_state(&registry, &q, &headers).await?;
    let clean = req.policy.trim().to_ascii_lowercase();
    if !matches!(clean.as_str(), "requests-triage" | "open-pow" | "strict-allowlist") {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "policy must be requests-triage, open-pow, or strict-allowlist"
            })),
        ));
    }
    *state.inbound_policy.write().await = clean.clone();
    state.persist_state().await;
    Ok(Json(serde_json::json!({
        "ok": true,
        "inboundPolicy": clean,
    })))
}

async fn get_devices(
    State(registry): State<Arc<AccountRegistry>>,
    Query(q): Query<AccountQuery>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let state = resolve_target_state(&registry, &q, &headers).await?;
    let crdt = state.crdt.read().await;
    let current_pk_hex = hex::encode(state.device_sk.verifying_key().to_bytes());
    let authorized: Vec<serde_json::Value> = crdt
        .authorized_devices
        .values()
        .map(|g| {
            let dev_pk_hex = hex::encode(g.device_pk);
            serde_json::json!({
                "deviceIdHex": hex::encode(g.device_id),
                "devicePkHex": dev_pk_hex,
                "label": g.label,
                "issuedAtMs": g.issued_at_ms,
                "expiresAtMs": g.expires_at_ms,
                "isCurrent": dev_pk_hex == current_pk_hex,
            })
        })
        .collect();
    let revoked: Vec<serde_json::Value> = crdt
        .revoked_devices
        .values()
        .map(|r| {
            serde_json::json!({
                "devicePkHex": hex::encode(r.device_pk),
                "deviceIdHex": r.device_id.map(hex::encode),
                "reason": r.reason,
                "revokedAtMs": r.revoked_at_ms,
            })
        })
        .collect();
    Ok(Json(serde_json::json!({
        "currentDeviceIdHex": hex::encode(state.device_id),
        "currentDevicePkHex": current_pk_hex,
        "masterPkHex": hex::encode(state.master_sk.verifying_key().to_bytes()),
        "authorizedDevices": authorized,
        "revokedDevices": revoked,
    })))
}

async fn post_revoke_device(
    State(registry): State<Arc<AccountRegistry>>,
    Query(q): Query<AccountQuery>,
    headers: HeaderMap,
    Json(req): Json<DeviceRevokeRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let state = resolve_target_state(&registry, &q, &headers).await?;
    let pk_bytes = hex::decode(req.device_pk_hex.trim())
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": format!("invalid devicePkHex: {e}") }))))?;
    let device_pk: [u8; 32] = pk_bytes.try_into().map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "devicePkHex must be 32 bytes (64 hex chars)" })),
        )
    })?;
    let current_pk = state.device_sk.verifying_key().to_bytes();
    if device_pk == current_pk && !req.allow_self {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Refusing to revoke active device without allowSelf=true" })),
        ));
    }
    let existing_id = {
        state
            .crdt
            .read()
            .await
            .authorized_devices
            .get(&device_pk)
            .map(|g| g.device_id)
    };
    let now_ms = chrono::Utc::now().timestamp_millis().max(0) as u64;
    let reason = req
        .reason
        .unwrap_or_else(|| "revoked-by-master".to_string());
    let revocation = DeviceRevocation::sign(
        &state.master_sk,
        device_pk,
        existing_id,
        reason,
        now_ms,
    );
    state
        .apply_and_broadcast_mutation(CrdtMutation::RevokeDevice { revocation })
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))))?;
    Ok(Json(serde_json::json!({
        "revoked": true,
        "devicePkHex": hex::encode(device_pk),
    })))
}

async fn get_attachment(
    State(registry): State<Arc<AccountRegistry>>,
    Query(q): Query<AccountQuery>,
    headers: HeaderMap,
    Path((msg_id, idx)): Path<(String, usize)>,
) -> impl IntoResponse {
    let state = match resolve_target_state(&registry, &q, &headers).await {
        Ok(s) => s,
        Err((code, err)) => return (code, err).into_response(),
    };
    let meta = {
        let crdt = state.crdt.read().await;
        crdt.messages
            .get(&msg_id)
            .and_then(|m| m.attachments.get(idx))
            .cloned()
    };
    let Some(att) = meta else {
        return (StatusCode::NOT_FOUND, "Attachment not found").into_response();
    };
    match state.load_attachment_bytes(&att).await {
        Ok(bytes) => {
            let safe_name = att.filename.replace(['"', '\r', '\n'], "_");
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, att.mime_type),
                    (
                        header::CONTENT_DISPOSITION,
                        format!("attachment; filename=\"{safe_name}\""),
                    ),
                ],
                bytes,
            )
                .into_response()
        }
        Err(e) => (StatusCode::BAD_GATEWAY, e).into_response(),
    }
}

async fn post_shred(
    State(registry): State<Arc<AccountRegistry>>,
    Query(q): Query<AccountQuery>,
    headers: HeaderMap,
    Path(msg_id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let state = resolve_target_state(&registry, &q, &headers).await?;
    state
        .shred_message_and_attachments(msg_id)
        .await
        .map(|_| Json(serde_json::json!({ "shredded": true })))
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))))
}

async fn get_crdt_ops(
    State(registry): State<Arc<AccountRegistry>>,
    Query(q): Query<AccountQuery>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let state = resolve_target_state(&registry, &q, &headers).await?;
    let crdt = state.crdt.read().await;
    let ops: Vec<serde_json::Value> = crdt
        .ops_log
        .iter()
        .map(|op| {
            serde_json::json!({
                "opId": hex::encode(op.op_id),
                "hlcWallMs": op.hlc.wall_ms,
                "hlcCounter": op.hlc.counter,
                "deviceId": hex::encode(op.hlc.device_id),
                "parentsCount": op.parents.len(),
            })
        })
        .collect();
    Ok(Json(serde_json::json!({ "ops": ops })))
}

async fn post_cert_export(
    State(registry): State<Arc<AccountRegistry>>,
    Query(q): Query<AccountQuery>,
    headers: HeaderMap,
    Json(req): Json<CertExportRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let state = resolve_target_state(&registry, &q, &headers).await?;
    let fsmp_org_cert = state
        .config
        .org_cert
        .as_ref()
        .map(|(pk, sig)| format!("{pk}:{sig}"));
    let payload = MailboxCertPayload {
        version: 1,
        address: state.config.address.canonical(),
        seed_hex: hex::encode(state.config.self_sync_seed),
        relay_urls: state.active_relays().await,
        policy_mode: state.config.org_policy_mode.clone(),
        claim_epoch: state.config.claim_epoch,
        fsmp_org_cert,
    };
    let env = encrypt_sovereign_cert(
        "personal-or-mailbox",
        &payload.address,
        req.passphrase.trim(),
        &payload,
    )
    .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e.to_string() }))))?;
    let file_name = format!(
        "{}.fsmpid",
        payload
            .address
            .replace("p:", "")
            .replace("o:", "")
            .replace(['@', '#'], "_")
    );
    Ok(Json(serde_json::json!({
        "fileName": file_name,
        "certificate": env,
    })))
}

async fn post_shamir_kit(
    State(registry): State<Arc<AccountRegistry>>,
    Query(q): Query<AccountQuery>,
    headers: HeaderMap,
    Json(req): Json<ShamirKitRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let state = resolve_target_state(&registry, &q, &headers).await?;
    let threshold = req.threshold.unwrap_or(3);
    let total = req.total.unwrap_or(5);
    let addr = state.config.address.canonical();
    let scope = if addr.starts_with("p:") {
        "personal"
    } else {
        "org-mailbox"
    };
    let kit = export_shamir_share_kit(
        scope,
        &addr,
        &state.config.self_sync_seed,
        state.active_relays().await,
        threshold,
        total,
    )
    .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e.to_string() }))))?;

    let files: Vec<serde_json::Value> = kit
        .into_iter()
        .map(|(file_name, share_file)| {
            serde_json::json!({
                "fileName": file_name,
                "shareFile": share_file,
            })
        })
        .collect();
    Ok(Json(serde_json::json!({
        "scope": scope,
        "target": addr,
        "threshold": threshold,
        "total": total,
        "files": files,
    })))
}

async fn post_shamir_verify(
    State(registry): State<Arc<AccountRegistry>>,
    Query(q): Query<AccountQuery>,
    headers: HeaderMap,
    Json(req): Json<ShamirVerifyRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let state = resolve_target_state(&registry, &q, &headers).await?;
    let mut parsed: Vec<SovereignShamirShareFile> = Vec::with_capacity(req.shares.len());
    for val in req.shares {
        let raw = serde_json::to_string(&val)
            .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e.to_string() }))))?;
        let share_file = parse_any_shamir_share_json(&raw)
            .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e.to_string() }))))?;
        parsed.push(share_file);
    }
    let (target, _, recovered_seed) = recover_from_shamir_share_files(&parsed)
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e.to_string() }))))?;
    let matches = constant_time_eq(&recovered_seed, &state.config.self_sync_seed);
    Ok(Json(serde_json::json!({
        "ok": true,
        "target": target,
        "matchesAccountSeed": matches,
    })))
}

const DASHBOARD_HTML: &str = r####"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>FSMP — Free Sovereign Mail Protocol</title>
<style>
  :root { color-scheme: dark; --bg:#0b1020; --card:#131b33; --border:#253156; --accent:#38bdf8; --ok:#34d399; --warn:#fbbf24; --danger:#f87171; --text:#e2e8f0; --muted:#94a3b8; }
  body { margin:0; font-family: system-ui, -apple-system, sans-serif; background:var(--bg); color:var(--text); }
  header { padding:16px 24px; border-bottom:1px solid var(--border); display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; }
  .brand { font-weight:700; font-size:18px; color:var(--accent); }
  .pill { font-size:12px; padding:4px 10px; border-radius:999px; border:1px solid var(--border); background:#0f172a; }
  .pill.ok { border-color:var(--ok); color:var(--ok); }
  .auth-bar { padding:12px 24px; background:#0f172a; border-bottom:1px solid var(--border); display:flex; gap:10px; align-items:center; flex-wrap:wrap; }
  .auth-bar input { max-width:340px; }
  main { max-width:1100px; margin:20px auto; padding:0 16px; display:grid; grid-template-columns:1fr 1.5fr; gap:16px; }
  @media (max-width:850px){ main { grid-template-columns:1fr; } }
  .card { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:16px; margin-bottom:16px; }
  h2 { margin:0 0 12px; font-size:15px; color:var(--accent); text-transform:uppercase; letter-spacing:0.05em; }
  label { display:block; font-size:12px; color:var(--muted); margin:8px 0 4px; }
  input, textarea, select { width:100%; box-sizing:border-box; padding:8px 10px; border-radius:8px; border:1px solid var(--border); background:#0b1224; color:var(--text); font-size:14px; }
  button { margin-top:10px; padding:8px 14px; border:0; border-radius:8px; background:var(--accent); color:#04101f; font-weight:600; cursor:pointer; }
  button.secondary { background:#1e293b; color:var(--text); border:1px solid var(--border); }
  button.danger { background:var(--danger); color:#1a0505; }
  .pw-wrap { position:relative; display:flex; align-items:center; }
  .pw-wrap input { padding-right:38px; }
  .pw-eye { position:absolute; right:4px; top:50%; transform:translateY(-50%); margin:0; padding:4px; width:28px; height:28px; display:flex; align-items:center; justify-content:center; background:transparent; border:0; color:var(--muted); cursor:pointer; }
  .pw-eye:hover { color:var(--accent); }
  .msg { border:1px solid var(--border); border-radius:10px; padding:12px; margin-bottom:10px; background:#0d1428; }
  .msg.unread { border-left:4px solid var(--accent); }
  .meta { font-size:12px; color:var(--muted); display:flex; justify-content:space-between; flex-wrap:wrap; gap:8px; }
  .badge { font-size:11px; padding:2px 7px; border-radius:6px; background:#1e293b; }
  .badge.signed { color:var(--ok); }
  .badge.deniable { color:#c084fc; }
  .badge.warn { color:var(--warn); }
  pre { background:#060a14; padding:10px; border-radius:8px; overflow:auto; font-size:11px; color:#93c5fd; }
  code { background:#060a14; padding:2px 6px; border-radius:4px; color:#93c5fd; font-size:12px; }
</style>
</head>
<body>
<header>
  <div>
    <div class="brand">FSMP — Free Sovereign Mail Protocol</div>
    <div id="identityLine" style="font-size:13px;color:var(--muted)">Locked — enter local admin token</div>
  </div>
  <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
    <select id="accountSelect" style="width:auto;min-width:180px;display:none" onchange="onAccountChange()"></select>
    <span class="pill ok">X-Wing PQ-Hybrid</span>
    <span class="pill ok">4096B FSMP01 Frames</span>
    <span id="policyPill" class="pill">Policy</span>
  </div>
</header>

<div id="authBar" class="auth-bar">
  <span style="font-size:12px;color:var(--warn)">Local Admin Bearer Token:</span>
  <input id="adminTokenInput" type="password" placeholder="Paste token from $FSMP_DATA_DIR/admin_token" />
  <button style="margin:0" onclick="unlockWithToken()">Unlock Dashboard</button>
  <span id="authStatus" style="font-size:12px;color:var(--muted)"></span>
</div>

<main id="mainGrid" style="display:none">
  <section>
    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center">
        <h2 style="margin:0">Active Account &amp; MUA Loopback</h2>
        <button class="secondary" style="margin:0;padding:4px 10px;font-size:12px" onclick="toggleAddAccount()">+ Add Account</button>
      </div>
      <div id="muaInfo" style="font-size:12px;color:var(--muted);margin-top:8px;line-height:1.6"></div>
      <div id="addAccountPanel" style="display:none;margin-top:12px;border-top:1px solid var(--border);padding-top:10px">
        <label>Sovereign Address (e.g. p:alice.work or o:bob@acme)</label>
        <input id="addAddrInput" placeholder="p:alice.work" />
        <label>64-Hex Master Seed (leave empty to generate CSPRNG seed)</label>
        <input id="addSeedInput" placeholder="Optional 64 hex characters" />
        <label>Org Delegation Cert (only for o: addresses)</label>
        <input id="addOrgCertInput" placeholder="orgRootPkHex:orgCertSigHex" />
        <label>Local IMAP/SMTP Password (min 12 chars, or leave empty to auto-generate 128-bit)</label>
        <input id="addLocalPwInput" type="password" placeholder="Auto-generated if empty" />
        <button onclick="submitAddAccount()">Create &amp; Activate Account</button>
        <div id="addAccountStatus" style="font-size:12px;margin-top:6px;color:var(--muted)"></div>
      </div>
    </div>

    <div class="card">
      <h2>Compose Sovereign Mail</h2>
      <label>Recipient (native p:/o: or Thunderbird @p.fsmp / .o.fsmp)</label>
      <input id="toInput" placeholder="o:bob@acme" value="o:bob@acme" />
      <label>Subject</label>
      <input id="subjectInput" placeholder="Subject" />
      <label>Message (Markdown, zero HTML tracking)</label>
      <textarea id="bodyInput" rows="4" placeholder="Write sovereign message..."></textarea>
      <label>Authentication Mode</label>
      <select id="modeInput">
        <option value="signed">SignedNonRepudiable (Cryptographically Signed — Verifiable Origin)</option>
        <option value="deniable">DeniableConfidential (Off-the-Record MAC)</option>
      </select>
      <label style="display:flex;align-items:center;gap:8px;margin-top:8px;text-transform:none;font-size:12px;color:var(--text)">
        <input id="receiptInput" type="checkbox" style="width:auto;margin:0" /> Request signed proof-of-delivery receipt (optional, recipient bridge signed)
      </label>
      <button onclick="sendMsg()">Seal 4096B Frame &amp; Send</button>
      <div id="sendStatus" style="font-size:12px;margin-top:8px;color:var(--muted)"></div>
    </div>

    <div class="card">
      <h2>Export Encrypted .fsmpid Certificate</h2>
      <p style="font-size:12px;color:var(--muted);margin-top:0">Back up this identity (<code>p:</code> or <code>o:</code>) encrypted with XChaCha20-Poly1305 for multi-device pairing or offline recovery.</p>
      <label>Passphrase (min 16 chars)</label>
      <div class="pw-wrap">
        <input id="certPassInput" type="password" minlength="16" placeholder="Strong passphrase (min 16 chars, e.g. 4 words)" oninput="checkCertPw()" />
        <button class="pw-eye" type="button" onclick="togglePw('certPassInput', this)"></button>
      </div>
      <label>Confirm Passphrase</label>
      <div class="pw-wrap">
        <input id="certPassInput2" type="password" minlength="16" placeholder="Re-enter passphrase" oninput="checkCertPw()" />
        <button class="pw-eye" type="button" onclick="togglePw('certPassInput2', this)"></button>
      </div>
      <div id="certPassHint" style="font-size:12px;margin-top:6px;color:var(--muted)">Minimum 16 characters required.</div>
      <button class="secondary" onclick="exportFsmpId()">Download Encrypted .fsmpid</button>
      <div id="certStatus" style="font-size:12px;margin-top:6px;color:var(--muted)"></div>
    </div>

    <div class="card">
      <h2>Unified 3-of-5 Shamir Recovery Kit (.fsmp-share)</h2>
      <p style="font-size:12px;color:var(--muted);margin-top:0">High-entropy 3-of-5 Shamir Secret Sharing over GF(2^8) for both <code>p:</code> and <code>o:</code> mailboxes. Store the 5 <code>.fsmp-share</code> files across separate offline drives or trusted custodians.</p>
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <button class="secondary" onclick="exportShamirKit()">Download 5 .fsmp-share Kit</button>
        <button class="secondary" onclick="verifyShamirKitSelfTest()">Verify 3-of-5 Roundtrip</button>
      </div>
      <pre id="shamirOut" style="display:none;margin-top:10px"></pre>
    </div>

    <div class="card">
      <h2>CRDT Multi-Device Merkle-DAG &amp; Anti-Spam Triage</h2>
      <div id="crdtStats" style="font-size:12px;color:var(--muted)">Loading...</div>
      <label>Inbound Screening Policy</label>
      <div style="display:flex;gap:8px;align-items:center">
        <select id="policyModeSelect" style="flex:1;margin:0">
          <option value="requests-triage">Requests Triage (Unknown senders -> Requests folder)</option>
          <option value="open-pow">Open PoW (All PoW frames -> Inbox)</option>
          <option value="strict-allowlist">Strict Allowlist (Trusted contacts &amp; passes only)</option>
        </select>
        <button class="secondary" style="margin:0;white-space:nowrap" onclick="saveInboundPolicy()">Save Policy</button>
      </div>
    </div>
  </section>

  <section>
    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
        <h2 style="margin:0">Mailbox (Encrypted CRDT State)</h2>
        <button class="secondary" style="margin:0" onclick="refresh()">Refresh</button>
      </div>
      <div id="messagesList"></div>
    </div>
  </section>
</main>

<script>
let adminToken = sessionStorage.getItem('fsmp_admin_token') || '';
let activeAccount = sessionStorage.getItem('fsmp_active_account') || '';
let lastKitFiles = [];
const EYE_OPEN_SVG = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>';
const EYE_OFF_SVG = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/><line x1="1" y1="1" x2="23" y2="23"/></svg>';
document.querySelectorAll('.pw-eye').forEach((b) => { b.innerHTML = EYE_OPEN_SVG; });

function togglePw(id, btn) {
  const inp = document.getElementById(id);
  if (!inp) return;
  const show = inp.type === 'password';
  inp.type = show ? 'text' : 'password';
  btn.innerHTML = show ? EYE_OFF_SVG : EYE_OPEN_SVG;
}

function checkCertPw() {
  const p1 = document.getElementById('certPassInput').value;
  const p2 = document.getElementById('certPassInput2').value;
  const h = document.getElementById('certPassHint');
  const l = [...p1].length;
  if (l < 16) { h.style.color = 'var(--warn)'; h.textContent = `${l}/16 chars minimum`; return false; }
  if (p1 !== p2) { h.style.color = 'var(--danger)'; h.textContent = 'Passphrases do not match.'; return false; }
  h.style.color = 'var(--ok)'; h.textContent = `Passphrases match (${l} chars).`;
  return true;
}

function toggleAddAccount() {
  const el = document.getElementById('addAccountPanel');
  el.style.display = el.style.display === 'none' ? 'block' : 'none';
}

function apiUrl(path) {
  if (!activeAccount) return path;
  const sep = path.includes('?') ? '&' : '?';
  return `${path}${sep}account=${encodeURIComponent(activeAccount)}`;
}

async function apiFetch(path, opts = {}) {
  const headers = Object.assign({}, opts.headers || {}, {
    Authorization: `Bearer ${adminToken}`,
  });
  const res = await fetch(apiUrl(path), { ...opts, headers });
  if (res.status === 401) {
    document.getElementById('mainGrid').style.display = 'none';
    document.getElementById('authBar').style.display = 'flex';
    document.getElementById('authStatus').textContent = 'Invalid or missing Bearer token.';
    throw new Error('Unauthorized');
  }
  return res;
}

async function unlockWithToken() {
  const tok = document.getElementById('adminTokenInput').value.trim();
  if (!tok) return;
  adminToken = tok;
  sessionStorage.setItem('fsmp_admin_token', tok);
  await refresh();
}

function onAccountChange() {
  activeAccount = document.getElementById('accountSelect').value;
  sessionStorage.setItem('fsmp_active_account', activeAccount);
  refresh();
}

async function refresh() {
  if (!adminToken) return;
  try {
    const accRes = await fetch('/api/accounts', { headers: { Authorization: `Bearer ${adminToken}` } });
    if (accRes.status === 401) {
      document.getElementById('mainGrid').style.display = 'none';
      document.getElementById('authBar').style.display = 'flex';
      document.getElementById('authStatus').textContent = 'Invalid admin token.';
      return;
    }
    const accounts = await accRes.json();
    document.getElementById('authBar').style.display = 'none';
    document.getElementById('mainGrid').style.display = 'grid';

    const sel = document.getElementById('accountSelect');
    if (accounts.length > 0) {
      if (!activeAccount || !accounts.some((a) => a.address === activeAccount)) {
        const prim = accounts.find((a) => a.isPrimary) || accounts[0];
        activeAccount = prim.address;
      }
      sel.style.display = 'inline-block';
      sel.innerHTML = accounts
        .map((a) => `<option value="${escapeHtml(a.address)}" ${a.address === activeAccount ? 'selected' : ''}>${escapeHtml(a.address)} (${escapeHtml(a.mnemonicTag)})</option>`)
        .join('');
    }
    const curAcc = accounts.find((a) => a.address === activeAccount) || accounts[0];
    if (curAcc) {
      document.getElementById('muaInfo').innerHTML =
        `Bridge Email: <code>${escapeHtml(curAcc.bridgeEmail)}</code><br/>` +
        `IMAP: <code>${escapeHtml(curAcc.imapAddr)}</code> | SMTP: <code>${escapeHtml(curAcc.smtpAddr)}</code><br/>` +
        `Local Password: <code>${escapeHtml(curAcc.localPassword)}</code>`;
    }

    const st = await (await apiFetch('/api/status')).json();
    const contactsInfo = await (await apiFetch('/api/contacts')).json();
    const pSel = document.getElementById('policyModeSelect');
    if (pSel && contactsInfo.inboundPolicy) pSel.value = contactsInfo.inboundPolicy;
    document.getElementById('identityLine').textContent =
      `${st.address} (${st.mnemonicTag}) | Thunderbird: ${st.bridgeEmail} | Device: ${st.deviceIdHex.slice(0,8)}`;
    document.getElementById('policyPill').textContent = st.policy;
    document.getElementById('crdtStats').textContent =
      `Ops in DAG: ${st.crdtOpsCount} | Active messages: ${st.messageCount} | Shredded: ${st.shreddedCount} | Relays: ${(st.relays || []).length} | Pinned keys: ${st.cachedContactsCount || 0}`;

    const msgs = await (await apiFetch('/api/messages')).json();
    const root = document.getElementById('messagesList');
    if (!msgs.length) {
      root.innerHTML = '<div style="color:var(--muted);font-size:13px">No messages yet.</div>';
      return;
    }
    root.innerHTML = msgs.map(m => `
      <div class="msg ${m.read ? '' : 'unread'}">
        <div class="meta">
          <span><strong>${escapeHtml(m.folder)}</strong> | From: <code>${escapeHtml(m.from)}</code> &rarr; <code>${escapeHtml(m.to)}</code></span>
          <span>${escapeHtml(m.sent_at_utc)}</span>
        </div>
        <div style="margin:6px 0;font-weight:600">${escapeHtml(m.subject)}</div>
        <div style="font-size:13px;white-space:pre-wrap">${escapeHtml(m.body_markdown)}</div>
        ${(m.attachments && m.attachments.length) ? `<div style="margin-top:8px;display:flex;gap:6px;flex-wrap:wrap">${m.attachments.map((a, idx) => `<a class="badge" style="color:var(--accent);text-decoration:none" href="#" onclick="downloadAttachment('${escapeHtml(m.msg_id)}', ${idx}, '${escapeHtml(a.filename)}');return false;">&#128206; ${escapeHtml(a.filename)} (${Math.max(1, Math.round(a.real_size / 1024))} KB)</a>`).join('')}</div>` : ''}
        <div style="margin-top:8px;display:flex;gap:6px;flex-wrap:wrap;align-items:center">
          <span class="badge ${m.auth_mode === 'DeniableConfidential' ? 'deniable' : 'signed'}">${escapeHtml(m.auth_mode)}</span>
          ${m.folder === 'Requests' ? `<span class="badge warn">Untrusted Request</span>` : ''}
          ${m.delivery_transport ? `<span class="badge">${escapeHtml(m.delivery_transport)}</span>` : ''}
          ${m.delivery_receipt ? `<span class="badge ok">Delivery Receipt Signed (${escapeHtml(m.delivery_receipt.recipient_address)})</span>` : ''}
          ${m.compliance_audited ? `<span class="badge warn">${escapeHtml(m.compliance_notice || 'Model B Escrow')}</span>` : ''}
          ${m.legacy_downgraded ? `<span class="badge warn">Legacy SMTP Downgrade</span>` : ''}
          ${m.folder === 'Requests' ? `<button class="secondary" style="margin:0;padding:4px 8px;font-size:12px" onclick="trustSender('${escapeHtml(m.from)}')">Trust Sender &amp; Move to Inbox</button>` : ''}
          <button class="secondary" style="margin:0;padding:4px 8px;font-size:12px" onclick="toggleRead('${escapeHtml(m.msg_id)}', ${!m.read})">${m.read ? 'Mark Unread' : 'Mark Read'}</button>
          <button class="danger" style="margin:0;padding:4px 8px;font-size:12px" onclick="shredMsg('${escapeHtml(m.msg_id)}')">Right-to-Shred</button>
        </div>
      </div>
    `).join('');
  } catch (e) {
    // Wait for valid token
  }
}

function escapeHtml(s){ return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }

async function downloadAttachment(msgId, idx, filename) {
  const res = await apiFetch(`/api/messages/${encodeURIComponent(msgId)}/attachments/${idx}`);
  if (!res.ok) return;
  const blob = await res.blob();
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
}

async function submitAddAccount() {
  const st = document.getElementById('addAccountStatus');
  const payload = {
    address: document.getElementById('addAddrInput').value.trim(),
    seedHex: document.getElementById('addSeedInput').value.trim() || null,
    orgCert: document.getElementById('addOrgCertInput').value.trim() || null,
    localPassword: document.getElementById('addLocalPwInput').value.trim() || null,
  };
  const res = await apiFetch('/api/accounts', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const data = await res.json();
  if (!res.ok) {
    st.textContent = 'Error: ' + data.error;
    return;
  }
  activeAccount = data.address;
  sessionStorage.setItem('fsmp_active_account', activeAccount);
  st.textContent = `Activated ${data.address} (password: ${data.localPassword})`;
  refresh();
}

async function sendMsg() {
  const status = document.getElementById('sendStatus');
  status.textContent = 'Sealing X-Wing PQ envelope & mining anti-spam stamp...';
  const res = await apiFetch('/api/send', {
    method: 'POST',
    headers: {'Content-Type':'application/json'},
    body: JSON.stringify({
      to: document.getElementById('toInput').value,
      subject: document.getElementById('subjectInput').value,
      body: document.getElementById('bodyInput').value,
      authMode: document.getElementById('modeInput').value,
      requestDeliveryReceipt: document.getElementById('receiptInput').checked
    })
  });
  const data = await res.json();
  status.textContent = res.ok ? `Sent ${data.msg_id} via 4096B blind frame!` : `Error: ${data.error}`;
  refresh();
}
async function toggleRead(id, read) {
  await apiFetch(`/api/messages/${encodeURIComponent(id)}/flag`, {
    method: 'POST',
    headers: {'Content-Type':'application/json'},
    body: JSON.stringify({ read })
  });
  refresh();
}
async function shredMsg(id) {
  await apiFetch(`/api/messages/${encodeURIComponent(id)}/shred`, { method: 'POST' });
  refresh();
}
async function trustSender(address) {
  await apiFetch('/api/contacts/trust', {
    method: 'POST',
    headers: {'Content-Type':'application/json'},
    body: JSON.stringify({ address })
  });
  refresh();
}
async function saveInboundPolicy() {
  const policy = document.getElementById('policyModeSelect').value;
  await apiFetch('/api/contacts/policy', {
    method: 'POST',
    headers: {'Content-Type':'application/json'},
    body: JSON.stringify({ policy })
  });
  refresh();
}
async function exportShamirKit() {
  const res = await apiFetch('/api/recovery/shamir-kit', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ threshold: 3, total: 5 }),
  });
  const data = await res.json();
  if (!res.ok) return;
  lastKitFiles = data.files || [];
  const el = document.getElementById('shamirOut');
  el.style.display = 'block';
  el.textContent = `Exported ${lastKitFiles.length} high-entropy .fsmp-share files for ${data.target}.`;
  lastKitFiles.forEach((item, idx) => {
    setTimeout(() => {
      const blob = new Blob([JSON.stringify(item.shareFile, null, 2)], { type: 'application/json' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = item.fileName;
      a.click();
    }, idx * 180);
  });
}
async function verifyShamirKitSelfTest() {
  if (lastKitFiles.length < 3) {
    const res = await apiFetch('/api/recovery/shamir-kit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ threshold: 3, total: 5 }),
    });
    const data = await res.json();
    lastKitFiles = data.files || [];
  }
  const subset = [lastKitFiles[0].shareFile, lastKitFiles[2].shareFile, lastKitFiles[4].shareFile];
  const res = await apiFetch('/api/recovery/shamir-verify', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ shares: subset }),
  });
  const data = await res.json();
  const el = document.getElementById('shamirOut');
  el.style.display = 'block';
  el.textContent = JSON.stringify(data, null, 2);
}
async function exportFsmpId() {
  const pass = document.getElementById('certPassInput').value;
  const pass2 = document.getElementById('certPassInput2').value;
  const st = document.getElementById('certStatus');
  if ([...pass].length < 16) { st.textContent = 'Enter a strong passphrase (>= 16 chars, e.g. 4 words).'; return; }
  if (pass !== pass2) { st.textContent = 'Passphrases do not match — please verify both fields.'; return; }
  const res = await apiFetch('/api/cert/export', {
    method: 'POST', headers: {'Content-Type':'application/json'},
    body: JSON.stringify({ passphrase: pass })
  });
  const data = await res.json();
  if (!res.ok) { st.textContent = 'Error: ' + data.error; return; }
  const blob = new Blob([JSON.stringify(data.certificate, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = data.fileName;
  a.click();
  st.textContent = 'Downloaded ' + data.fileName;
}
if (adminToken) {
  refresh();
}
setInterval(() => { if (adminToken) refresh(); }, 3000);
</script>
</body>
</html>
"####;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_and_origin_guards_reject_rebinding_and_external_sites() {
        assert!(is_allowed_local_host("127.0.0.1", "127.0.0.1:7780"));
        assert!(is_allowed_local_host("localhost", "127.0.0.1:7780"));
        assert!(!is_allowed_local_host("evil.rebind.invalid", "127.0.0.1:7780"));
        assert_eq!(extract_host_only("127.0.0.1:7780"), "127.0.0.1");
        assert_eq!(extract_host_only("[::1]:7780"), "::1");
        assert_eq!(
            extract_origin_host("http://127.0.0.1:7780").as_deref(),
            Some("127.0.0.1")
        );
        assert!(extract_origin_host("null").is_none());
        assert_eq!(
            extract_origin_host("https://attacker.invalid").as_deref(),
            Some("attacker.invalid")
        );
    }
}
