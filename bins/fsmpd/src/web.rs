use crate::registry::{constant_time_eq, AccountRegistry, AccountSummary, AddAccountRequest};
use crate::state::{AppState, CdsConflictAlert, OutgoingAttachment, RelayOpenDomainSummary};
use axum::{
    extract::{DefaultBodyLimit, Path, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use fsmp_crdt::{CrdtMutation, DeviceRevocation, Folder, StoredMessage};
use fsmp_identity::EnterprisePolicy;
use fsmp_recovery::{
    export_shamir_share_kit, parse_any_shamir_share_json, recover_from_shamir_share_files,
    SovereignShamirShareFile, UsbQuestionInput,
};
use fsmp_wire::{
    decrypt_any_vault_or_cert, encrypt_multi_account_vault, encrypt_sovereign_cert,
    generate_memorable_recovery_passphrase, parse_qr_pairing_uri, seal_qr_pairing_payload,
    AuthMode, MailboxCertPayload, MultiAccountVaultPayload, QrPairingReceiver,
    SovereignCertEnvelope,
};
use qrcode::{render::svg, QrCode};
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
    relay_mesh: Vec<crate::state::RelayMeshMetric>,
    cached_contacts_count: usize,
    kt_pinned_relays_count: usize,
    local_one_time_prekeys_count: usize,
    identity_error: Option<String>,
    local_auth_enabled: bool,
    cds_conflicts: Vec<CdsConflictAlert>,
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
struct SendAttachmentInput {
    filename: String,
    mime_type: Option<String>,
    data_base64: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SendRequest {
    account: Option<String>,
    to: String,
    subject: String,
    body: String,
    auth_mode: Option<String>,
    request_delivery_receipt: Option<bool>,
    attachments: Option<Vec<SendAttachmentInput>>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct UnifiedMailQuery {
    account: Option<String>,
    folder: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VaultExportRequest {
    passphrase: String,
    account: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VaultImportRequest {
    envelope: SovereignCertEnvelope,
    passphrase: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct PairingStartRequest {
    relay_url: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PairingApproveRequest {
    pairing_uri: String,
    account: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NetworkSettingsRequest {
    relay_urls: Vec<String>,
    cover_traffic_secs: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DesktopSaveFileRequest {
    file_name: String,
    content_base64: Option<String>,
    text_content: Option<String>,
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

fn is_allowed_local_host_with_flag(host: &str, bind_addr: &str, allow_lab_hosts: bool) -> bool {
    if host.is_empty() {
        return false;
    }
    if matches!(host, "127.0.0.1" | "localhost" | "::1") {
        return true;
    }
    if allow_lab_hosts
        && matches!(
            host,
            "alice-pc"
                | "alice-phone"
                | "bob-acme"
                | "fsmp-alice-pc"
                | "fsmp-alice-phone"
                | "fsmp-bob-acme"
        )
    {
        return true;
    }
    let bind_host = extract_host_only(bind_addr);
    !bind_host.is_empty()
        && !matches!(bind_host.as_str(), "0.0.0.0" | "::" | "*")
        && host == bind_host
}

fn is_allowed_local_host(host: &str, bind_addr: &str) -> bool {
    let allow_lab = std::env::var("FSMP_ALLOW_LAB_HOSTS").ok().as_deref() == Some("1");
    is_allowed_local_host_with_flag(host, bind_addr, allow_lab)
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
    if let Some(val) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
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
    let is_index_html = path == "/" || path == "/index.html";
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

    let mut resp = next.run(req).await;
    let resp_headers = resp.headers_mut();
    resp_headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    resp_headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp_headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp_headers.insert(
        header::HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    if is_index_html {
        resp_headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(
                "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data: blob:; base-uri 'none'; form-action 'none'; object-src 'none'; frame-ancestors 'none'",
            ),
        );
    }
    resp
}

pub fn build_router(registry: Arc<AccountRegistry>) -> Router {
    Router::new()
        .route("/", get(index_html))
        .route("/fsmp-cert.js", get(cert_js))
        .route("/healthz", get(healthz))
        .route("/api/accounts", get(get_accounts).post(post_add_account))
        .route("/api/accounts/primary", post(post_set_primary_account))
        .route("/api/accounts/:address", delete(delete_account))
        .route("/api/cds/open-domains", get(get_cds_open_domains))
        .route("/api/status", get(get_status))
        .route("/api/mail/unified", get(get_unified_mail))
        .route("/api/mail/sync", post(post_mail_sync))
        .route("/api/messages", get(get_messages))
        .route(
            "/api/messages/:msg_id/attachments/:idx",
            get(get_attachment),
        )
        .route(
            "/api/send",
            post(post_send).layer(DefaultBodyLimit::max(40 * 1024 * 1024)),
        )
        .route("/api/messages/:msg_id/flag", post(post_flag))
        .route("/api/messages/:msg_id/shred", post(post_shred))
        .route("/api/crdt/ops", get(get_crdt_ops))
        .route("/api/cert/export", post(post_cert_export))
        .route(
            "/api/backup/passphrase/suggest",
            post(post_suggest_passphrase),
        )
        .route("/api/backup/vault/export", post(post_vault_export))
        .route(
            "/api/backup/vault/import",
            post(post_vault_import).layer(DefaultBodyLimit::max(8 * 1024 * 1024)),
        )
        .route("/api/pairing/start", post(post_pairing_start))
        .route("/api/pairing/poll", post(post_pairing_poll))
        .route("/api/pairing/approve", post(post_pairing_approve))
        .route("/api/mua/k9s", get(get_mua_k9s))
        .route("/api/settings/network", post(post_network_settings))
        .route(
            "/api/desktop/save-file",
            post(post_desktop_save_file).layer(DefaultBodyLimit::max(32 * 1024 * 1024)),
        )
        .route("/api/recovery/shamir-kit", post(post_shamir_kit))
        .route("/api/recovery/shamir-verify", post(post_shamir_verify))
        .route(
            "/api/recovery/usb-legacy-export",
            post(post_usb_legacy_export),
        )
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
    let requested = query
        .account
        .as_deref()
        .or_else(|| headers.get("x-fsmp-account").and_then(|v| v.to_str().ok()));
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

async fn cert_js() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        CERT_JS,
    )
}

async fn get_accounts(State(registry): State<Arc<AccountRegistry>>) -> Json<Vec<AccountSummary>> {
    Json(registry.list_summaries().await)
}

async fn post_add_account(
    State(registry): State<Arc<AccountRegistry>>,
    Json(req): Json<AddAccountRequest>,
) -> Result<Json<AccountSummary>, (StatusCode, Json<serde_json::Value>)> {
    registry.add_account(req).await.map(Json).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e })),
        )
    })
}

async fn post_set_primary_account(
    State(registry): State<Arc<AccountRegistry>>,
    Json(req): Json<PrimaryAccountRequest>,
) -> Result<Json<Vec<AccountSummary>>, (StatusCode, Json<serde_json::Value>)> {
    registry
        .set_primary_account(&req.address)
        .await
        .map(Json)
        .map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e })),
            )
        })
}

async fn delete_account(
    State(registry): State<Arc<AccountRegistry>>,
    Path(address): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    registry
        .remove_account(&address)
        .await
        .map(|_| Json(serde_json::json!({ "removed": true })))
        .map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e })),
            )
        })
}

async fn get_status(
    State(registry): State<Arc<AccountRegistry>>,
    Query(q): Query<AccountQuery>,
    headers: HeaderMap,
) -> Result<Json<StatusResponse>, (StatusCode, Json<serde_json::Value>)> {
    let state_opt = {
        let requested = q
            .account
            .as_deref()
            .or_else(|| headers.get("x-fsmp-account").and_then(|v| v.to_str().ok()));
        registry.resolve_account(requested).await
    };
    let Some(state) = state_opt else {
        if registry.accounts.read().await.is_empty() && q.account.is_none() {
            return Ok(Json(StatusResponse {
                protocol: "FSMP v0.9.2",
                address: String::new(),
                bridge_email: String::new(),
                mnemonic_tag: String::new(),
                device_id_hex: String::new(),
                policy: "Unconfigured".to_string(),
                merkle_root: None,
                crdt_ops_count: 0,
                message_count: 0,
                shredded_count: 0,
                imap_addr: registry.imap_addr.clone(),
                smtp_addr: registry.smtp_addr.clone(),
                relays: registry.default_relay_urls.clone(),
                relay_mesh: Vec::new(),
                cached_contacts_count: 0,
                kt_pinned_relays_count: 0,
                local_one_time_prekeys_count: 0,
                identity_error: None,
                local_auth_enabled: true,
                cds_conflicts: Vec::new(),
            }));
        }
        return Err((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Requested FSMP account not found" })),
        ));
    };
    let crdt = state.crdt.read().await;
    let merkle_root = state.merkle_root.read().await.clone();
    let relays = state.active_relays().await;
    let relay_mesh = state.relay_metrics.read().await.clone();
    let cached_contacts_count = state.verified_claims.read().await.len();
    let kt_pinned_relays_count = state.pinned_relay_sths.read().await.len();
    let local_one_time_prekeys_count = state.active_one_time_prekeys_count().await;
    let identity_error = state.identity_error.read().await.clone();
    let cds_conflicts = state.cds_conflicts.read().await.clone();
    let policy_str = match &state.policy {
        EnterprisePolicy::ModelAPureZk => "Model A (Pure Zero-Knowledge)".to_string(),
        EnterprisePolicy::ModelBThresholdEscrow {
            threshold, total, ..
        } => {
            format!("Model B (Transparent {threshold}-of-{total} Legal Escrow)")
        }
    };
    Ok(Json(StatusResponse {
        protocol: "FSMP v0.9.2",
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
        relay_mesh,
        cached_contacts_count,
        kt_pinned_relays_count,
        local_one_time_prekeys_count,
        identity_error,
        local_auth_enabled: state.config.local_password.is_some(),
        cds_conflicts,
    }))
}

#[derive(Deserialize, Default)]
struct OpenDomainsQuery {
    relay: Option<String>,
}

async fn get_cds_open_domains(
    State(registry): State<Arc<AccountRegistry>>,
    Query(q): Query<OpenDomainsQuery>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if let Some(raw_relay) = q.relay.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let base = raw_relay.trim_end_matches('/');
        let url = format!("{base}/api/v1/cds/domains?mode=open&status=active");
        if let Ok(resp) = registry.http_client.get(&url).send().await {
            if resp.status().is_success() {
                if let Ok(val) = resp.json::<serde_json::Value>().await {
                    return Ok(Json(val));
                }
            }
        }
    }
    if let Some(state) = registry.resolve_account(None).await {
        match state.fetch_open_domains().await {
            Ok(domains) => return Ok(Json(serde_json::json!({ "domains": domains }))),
            Err(e) => {
                return Err((
                    StatusCode::BAD_GATEWAY,
                    Json(serde_json::json!({ "error": e })),
                ));
            }
        }
    }
    for relay in &registry.default_relay_urls {
        let base = relay.trim_end_matches('/');
        let url = format!("{base}/api/v1/cds/domains?mode=open&status=active");
        if let Ok(resp) = registry.http_client.get(&url).send().await {
            if resp.status().is_success() {
                if let Ok(parsed) = resp.json::<serde_json::Value>().await {
                    let domains: Vec<RelayOpenDomainSummary> = parsed
                        .get("domains")
                        .and_then(|d| serde_json::from_value(d.clone()).ok())
                        .unwrap_or_default();
                    return Ok(Json(serde_json::json!({ "domains": domains })));
                }
            }
        }
    }
    Ok(Json(serde_json::json!({ "domains": [] })))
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
    let effective_q = AccountQuery {
        account: q.account.or(req.account.clone()),
    };
    let state = resolve_target_state(&registry, &effective_q, &headers).await?;
    let mode = match req.auth_mode.as_deref() {
        Some("deniable") | Some("DeniableConfidential") => AuthMode::DeniableConfidential,
        _ => AuthMode::SignedNonRepudiable,
    };
    let mut outgoing_attachments = Vec::new();
    if let Some(att_list) = req.attachments {
        for att in att_list {
            let safe_name = att
                .filename
                .replace(['/', '\\', '"', '\r', '\n', '\0'], "_")
                .trim()
                .to_string();
            let filename = if safe_name.is_empty() {
                "attachment.bin".to_string()
            } else {
                safe_name
            };
            let mime_type = att
                .mime_type
                .map(|m| m.trim().to_string())
                .filter(|m| !m.is_empty())
                .unwrap_or_else(|| "application/octet-stream".to_string());
            let clean_b64 = att.data_base64.trim();
            let payload_b64 = clean_b64
                .split_once("base64,")
                .map(|(_, rest)| rest)
                .unwrap_or(clean_b64);
            let data = BASE64_STD.decode(payload_b64).map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": format!("Invalid attachment base64 for {filename}: {e}") })),
                )
            })?;
            outgoing_attachments.push(OutgoingAttachment {
                filename,
                mime_type,
                data,
            });
        }
    }
    state
        .send_message_with_options(
            &req.to,
            &req.subject,
            &req.body,
            outgoing_attachments,
            mode,
            req.request_delivery_receipt.unwrap_or(false),
        )
        .await
        .map(Json)
        .map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e })),
            )
        })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UnifiedMailItem {
    account_address: String,
    account_bridge_email: String,
    message: StoredMessage,
}

async fn get_unified_mail(
    State(registry): State<Arc<AccountRegistry>>,
    Query(q): Query<UnifiedMailQuery>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let filter_acc = q
        .account
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "*")
        .map(|s| {
            fsmp_identity::FsmpAddress::parse(s)
                .map(|a| a.canonical())
                .unwrap_or_else(|_| s.to_ascii_lowercase())
        });
    let folder_filter = q
        .folder
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());

    let summaries = registry.list_summaries().await;
    let states: Vec<(String, String, Arc<AppState>)> = {
        let guard = registry.accounts.read().await;
        guard
            .iter()
            .map(|e| {
                (
                    e.record.address.clone(),
                    e.state.config.address.to_bridge_email(),
                    e.state.clone(),
                )
            })
            .collect()
    };

    let mut inbox_unread = 0usize;
    let mut inbox_total = 0usize;
    let mut requests_count = 0usize;
    let mut sent_count = 0usize;
    let mut starred_count = 0usize;
    let mut archive_count = 0usize;
    let mut trash_count = 0usize;
    let mut per_account_counts = serde_json::Map::new();
    let mut items: Vec<UnifiedMailItem> = Vec::new();

    for (addr, bridge_email, st) in states {
        let crdt = st.crdt.read().await;
        let mut acc_unread = 0usize;
        let mut acc_requests = 0usize;
        let mut acc_total = 0usize;
        let include_in_view = filter_acc.as_deref().is_none_or(|f| f == addr);

        for msg in crdt.messages.values() {
            if msg.shredded {
                continue;
            }
            if msg.folder == Folder::Inbox && !msg.read {
                acc_unread += 1;
            }
            if msg.folder == Folder::Requests {
                acc_requests += 1;
            }
            acc_total += 1;

            if include_in_view {
                match msg.folder {
                    Folder::Inbox => {
                        inbox_total += 1;
                        if !msg.read {
                            inbox_unread += 1;
                        }
                    }
                    Folder::Requests => requests_count += 1,
                    Folder::Sent => sent_count += 1,
                    Folder::Archive => archive_count += 1,
                    Folder::Trash => trash_count += 1,
                    Folder::Drafts => {}
                }
                if msg.starred && msg.folder != Folder::Trash {
                    starred_count += 1;
                }

                let matches_folder = match folder_filter.as_deref() {
                    None | Some("inbox") => msg.folder == Folder::Inbox,
                    Some("requests") => msg.folder == Folder::Requests,
                    Some("sent") => msg.folder == Folder::Sent,
                    Some("starred") => msg.starred && msg.folder != Folder::Trash,
                    Some("archive") => msg.folder == Folder::Archive,
                    Some("trash") => msg.folder == Folder::Trash,
                    Some("all") => true,
                    Some(_) => msg.folder == Folder::Inbox,
                };
                if matches_folder {
                    items.push(UnifiedMailItem {
                        account_address: addr.clone(),
                        account_bridge_email: bridge_email.clone(),
                        message: msg.clone(),
                    });
                }
            }
        }
        per_account_counts.insert(
            addr,
            serde_json::json!({
                "unread": acc_unread,
                "requests": acc_requests,
                "total": acc_total,
            }),
        );
    }

    items.sort_by(|a, b| b.message.sent_at_utc.cmp(&a.message.sent_at_utc));
    Ok(Json(serde_json::json!({
        "accounts": summaries,
        "counts": {
            "inboxUnread": inbox_unread,
            "inboxTotal": inbox_total,
            "requests": requests_count,
            "sent": sent_count,
            "starred": starred_count,
            "archive": archive_count,
            "trash": trash_count,
            "perAccount": per_account_counts,
        },
        "messages": items,
    })))
}

async fn post_mail_sync(
    State(registry): State<Arc<AccountRegistry>>,
    Query(q): Query<AccountQuery>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let filter = q
        .account
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "*")
        .map(|s| {
            fsmp_identity::FsmpAddress::parse(s)
                .map(|a| a.canonical())
                .unwrap_or_else(|_| s.to_ascii_lowercase())
        });
    let targets: Vec<Arc<AppState>> = {
        let guard = registry.accounts.read().await;
        guard
            .iter()
            .filter(|e| filter.as_deref().is_none_or(|f| f == e.record.address))
            .map(|e| e.state.clone())
            .collect()
    };
    let mut synced = 0usize;
    for st in targets {
        st.poll_once().await;
        synced += 1;
    }
    Ok(Json(serde_json::json!({
        "ok": true,
        "syncedAccounts": synced,
    })))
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
            .map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": e })),
                )
            })?;
    }
    if let Some(starred) = req.starred {
        state
            .apply_and_broadcast_mutation(CrdtMutation::SetStarredFlag {
                msg_id: msg_id.clone(),
                starred,
            })
            .await
            .map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": e })),
                )
            })?;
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
            .map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": e })),
                )
            })?;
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
    let addr = fsmp_identity::FsmpAddress::parse(&req.address).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
    })?;
    state
        .apply_and_broadcast_mutation(CrdtMutation::TrustContact {
            address: addr.canonical(),
        })
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e })),
            )
        })?;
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
    if !matches!(
        clean.as_str(),
        "requests-triage" | "open-pow" | "strict-allowlist"
    ) {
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
    let pk_bytes = hex::decode(req.device_pk_hex.trim()).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": format!("invalid devicePkHex: {e}") })),
        )
    })?;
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
            Json(
                serde_json::json!({ "error": "Refusing to revoke active device without allowSelf=true" }),
            ),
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
    let revocation =
        DeviceRevocation::sign(&state.master_sk, device_pk, existing_id, reason, now_ms);
    state
        .apply_and_broadcast_mutation(CrdtMutation::RevokeDevice { revocation })
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e })),
            )
        })?;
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
        .map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e })),
            )
        })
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
    .map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
    })?;
    let file_name = format!("{}.fsmpid", payload.address.replace('@', "_"));
    Ok(Json(serde_json::json!({
        "fileName": file_name,
        "certificate": env,
    })))
}

async fn post_suggest_passphrase() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "passphrase": generate_memorable_recovery_passphrase(),
    }))
}

async fn post_vault_export(
    State(registry): State<Arc<AccountRegistry>>,
    Json(req): Json<VaultExportRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let filter_clean = req
        .account
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "*");
    let payloads = registry
        .export_account_payloads(filter_clean)
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e })),
            )
        })?;
    let addresses: Vec<String> = payloads.iter().map(|p| p.address.clone()).collect();
    let pass = req.passphrase.trim();
    if filter_clean.is_some() && payloads.len() == 1 {
        let single = &payloads[0];
        let env = encrypt_sovereign_cert("personal-or-mailbox", &single.address, pass, single)
            .map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": e.to_string() })),
                )
            })?;
        let file_name = format!("{}.fsmpid", single.address.replace('@', "_"));
        return Ok(Json(serde_json::json!({
            "fileName": file_name,
            "accountCount": 1,
            "addresses": addresses,
            "envelope": env,
        })));
    }
    let exported_at = chrono::Utc::now().to_rfc3339();
    let count = payloads.len();
    let env = encrypt_multi_account_vault(pass, payloads, exported_at).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
    })?;
    Ok(Json(serde_json::json!({
        "fileName": "fsmp-mail-backup.fsmp-vault",
        "accountCount": count,
        "addresses": addresses,
        "envelope": env,
    })))
}

async fn post_vault_import(
    State(registry): State<Arc<AccountRegistry>>,
    Json(req): Json<VaultImportRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let payloads =
        decrypt_any_vault_or_cert(&req.envelope, req.passphrase.trim()).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": format!("Vault decryption failed: {e}") })),
            )
        })?;
    let (imported, skipped_existing) =
        registry
            .import_account_payloads(payloads)
            .await
            .map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": e })),
                )
            })?;
    let accounts = registry.list_summaries().await;
    Ok(Json(serde_json::json!({
        "ok": true,
        "imported": imported,
        "skippedExisting": skipped_existing,
        "accounts": accounts,
    })))
}

async fn post_pairing_start(
    State(registry): State<Arc<AccountRegistry>>,
    Json(req): Json<PairingStartRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let candidate_relay = req
        .relay_url
        .as_deref()
        .map(str::trim)
        .map(|s| s.trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| registry.default_relay_urls.first().cloned())
        .unwrap_or_else(|| "http://127.0.0.1:8787".to_string());
    let now_ms = chrono::Utc::now().timestamp_millis().max(0) as u64;
    let receiver = QrPairingReceiver::generate(&candidate_relay, now_ms).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
    })?;

    let init_url = format!("{}/api/v1/pairing/init", receiver.relay_url);
    let init_body = serde_json::json!({
        "sessionIdHex": hex::encode(receiver.session_id),
        "xwingPkHex": hex::encode(receiver.xwing_pk_bytes()),
        "writeTokenCommitHex": hex::encode(receiver.write_token_commit()),
        "readTokenCommitHex": hex::encode(receiver.read_token_commit()),
    });
    let resp = registry
        .http_client
        .post(&init_url)
        .json(&init_body)
        .send()
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({ "error": format!("Failed reaching relay {init_url}: {e}") })),
            )
        })?;
    if !resp.status().is_success() {
        let txt = resp.text().await.unwrap_or_default();
        return Err((
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({ "error": format!("Relay rejected pairing init: {txt}") })),
        ));
    }

    let uri = receiver.pairing_uri();
    let code = QrCode::new(uri.as_bytes()).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("QR encode failed: {e}") })),
        )
    })?;
    let qr_svg = code
        .render::<svg::Color>()
        .min_dimensions(220, 220)
        .dark_color(svg::Color("#04101f"))
        .light_color(svg::Color("#ffffff"))
        .build();

    let session_id_hex = hex::encode(receiver.session_id);
    let relay_url = receiver.relay_url.clone();
    let expires_at_ms = receiver.expires_at_ms;
    *registry.active_pairing.write().await = Some(receiver);

    Ok(Json(serde_json::json!({
        "sessionIdHex": session_id_hex,
        "relayUrl": relay_url,
        "pairingUri": uri,
        "qrSvg": qr_svg,
        "expiresAtMs": expires_at_ms,
    })))
}

async fn post_pairing_poll(
    State(registry): State<Arc<AccountRegistry>>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let receiver = { registry.active_pairing.read().await.clone() }.ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "No active QR pairing session" })),
        )
    })?;
    let now_ms = chrono::Utc::now().timestamp_millis().max(0) as u64;
    if now_ms > receiver.expires_at_ms {
        *registry.active_pairing.write().await = None;
        return Err((
            StatusCode::GONE,
            Json(serde_json::json!({ "error": "Pairing QR session expired" })),
        ));
    }

    let consume_url = format!(
        "{}/api/v1/pairing/{}/consume",
        receiver.relay_url,
        hex::encode(receiver.session_id)
    );
    let resp = registry
        .http_client
        .post(&consume_url)
        .json(&serde_json::json!({ "readTokenHex": hex::encode(receiver.read_token()) }))
        .send()
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({ "error": format!("Relay poll error: {e}") })),
            )
        })?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND || resp.status() == reqwest::StatusCode::GONE
    {
        *registry.active_pairing.write().await = None;
        return Err((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Pairing session expired on relay" })),
        ));
    }
    if !resp.status().is_success() {
        let txt = resp.text().await.unwrap_or_default();
        return Err((
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({ "error": format!("Relay pairing consume error: {txt}") })),
        ));
    }
    let val: serde_json::Value = resp.json().await.map_err(|e| {
        (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({ "error": format!("Invalid relay pairing response: {e}") })),
        )
    })?;
    if val.get("status").and_then(|v| v.as_str()) != Some("ready") {
        return Ok(Json(serde_json::json!({
            "status": "pending",
            "expiresAtMs": receiver.expires_at_ms,
        })));
    }

    let kem_ct =
        hex::decode(val.get("kemCtHex").and_then(|v| v.as_str()).unwrap_or("")).map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({ "error": format!("Bad kemCtHex: {e}") })),
            )
        })?;
    let nonce =
        hex::decode(val.get("nonceHex").and_then(|v| v.as_str()).unwrap_or("")).map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({ "error": format!("Bad nonceHex: {e}") })),
            )
        })?;
    let ct = hex::decode(
        val.get("ciphertextHex")
            .and_then(|v| v.as_str())
            .unwrap_or(""),
    )
    .map_err(|e| {
        (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({ "error": format!("Bad ciphertextHex: {e}") })),
        )
    })?;

    let vault = receiver.open_fulfilled(&kem_ct, &nonce, &ct).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(
                serde_json::json!({ "error": format!("X-Wing QR pairing decryption failed: {e}") }),
            ),
        )
    })?;
    *registry.active_pairing.write().await = None;

    let (imported, skipped_existing) = registry
        .import_account_payloads(vault.accounts)
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e })),
            )
        })?;
    let accounts = registry.list_summaries().await;
    Ok(Json(serde_json::json!({
        "status": "paired",
        "imported": imported,
        "skippedExisting": skipped_existing,
        "accounts": accounts,
    })))
}

async fn post_pairing_approve(
    State(registry): State<Arc<AccountRegistry>>,
    Json(req): Json<PairingApproveRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let parsed = parse_qr_pairing_uri(&req.pairing_uri).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
    })?;
    let session_hex = hex::encode(parsed.session_id);
    let get_url = format!("{}/api/v1/pairing/{session_hex}", parsed.relay_url);
    let info_resp = registry
        .http_client
        .get(&get_url)
        .send()
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                Json(
                    serde_json::json!({ "error": format!("Failed contacting pairing relay: {e}") }),
                ),
            )
        })?;
    if !info_resp.status().is_success() {
        let txt = info_resp.text().await.unwrap_or_default();
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": format!("Pairing session unavailable: {txt}") })),
        ));
    }
    let info_json: serde_json::Value = info_resp.json().await.map_err(|e| {
        (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({ "error": format!("Invalid relay JSON: {e}") })),
        )
    })?;
    let xwing_pk_hex = info_json
        .get("xwingPkHex")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({ "error": "Relay missing xwingPkHex" })),
            )
        })?;
    let xwing_pk_bytes = hex::decode(xwing_pk_hex).map_err(|e| {
        (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({ "error": format!("Malformed relay xwingPkHex: {e}") })),
        )
    })?;

    let filter = req
        .account
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "*");
    let accounts = registry
        .export_account_payloads(filter)
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e })),
            )
        })?;
    let transferred_addresses: Vec<String> = accounts.iter().map(|a| a.address.clone()).collect();
    let payload = MultiAccountVaultPayload {
        version: 1,
        exported_at_utc: chrono::Utc::now().to_rfc3339(),
        accounts,
    };
    let bundle = seal_qr_pairing_payload(&parsed, &xwing_pk_bytes, &payload).map_err(|e| {
        (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
    })?;

    let fulfill_url = format!("{}/api/v1/pairing/{session_hex}/fulfill", parsed.relay_url);
    let fulfill_resp = registry
        .http_client
        .post(&fulfill_url)
        .json(&bundle)
        .send()
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({ "error": format!("Failed fulfilling pairing session: {e}") })),
            )
        })?;
    if !fulfill_resp.status().is_success() {
        let txt = fulfill_resp.text().await.unwrap_or_default();
        return Err((
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({ "error": format!("Relay rejected pairing transfer: {txt}") })),
        ));
    }

    Ok(Json(serde_json::json!({
        "ok": true,
        "transferredAccounts": transferred_addresses,
    })))
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn deterministic_k9_uuid(seed: &str) -> String {
    let h = blake3::hash(seed.as_bytes());
    let b = h.as_bytes();
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-4{:01x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6] & 0x0f, b[7], (b[8] & 0x3f) | 0x80, b[9],
        b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

async fn get_mua_k9s(
    State(registry): State<Arc<AccountRegistry>>,
    Query(q): Query<AccountQuery>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let summaries = registry.list_summaries().await;
    let filter = q
        .account
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "*")
        .map(|s| s.to_ascii_lowercase());
    let selected: Vec<&AccountSummary> = summaries
        .iter()
        .filter(|s| filter.as_deref().is_none_or(|f| s.address == f))
        .collect();
    if selected.is_empty() {
        return Err((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "No matching active mailboxes for .k9s export" })),
        ));
    }

    let (imap_host, imap_port) = registry
        .imap_addr
        .rsplit_once(':')
        .unwrap_or(("127.0.0.1", "1143"));
    let (smtp_host, smtp_port) = registry
        .smtp_addr
        .rsplit_once(':')
        .unwrap_or(("127.0.0.1", "1025"));
    let mut accounts_xml = String::new();
    for acc in &selected {
        let uuid = deterministic_k9_uuid(&format!("fsmp:{}", acc.address));
        let pass = if acc.local_password.is_empty() {
            "fsmp"
        } else {
            acc.local_password.as_str()
        };
        accounts_xml.push_str(&format!(
            "    <account uuid=\"{uuid}\">\n      <name>FSMP ({addr})</name>\n      <incoming-server type=\"IMAP\">\n        <host>{imap_host}</host>\n        <port>{imap_port}</port>\n        <connection-security>NONE</connection-security>\n        <authentication-type>PLAIN</authentication-type>\n        <username>{user}</username>\n        <password>{pw}</password>\n      </incoming-server>\n      <outgoing-server type=\"SMTP\">\n        <host>{smtp_host}</host>\n        <port>{smtp_port}</port>\n        <connection-security>NONE</connection-security>\n        <authentication-type>PLAIN</authentication-type>\n        <username>{user}</username>\n        <password>{pw}</password>\n      </outgoing-server>\n      <settings>\n        <value key=\"sentFolderName\">Sent</value>\n        <value key=\"trashFolderName\">Trash</value>\n        <value key=\"draftsFolderName\">Drafts</value>\n        <value key=\"archiveFolderName\">Archive</value>\n      </settings>\n      <identities>\n        <identity>\n          <name>{addr}</name>\n          <email>{user}</email>\n        </identity>\n      </identities>\n    </account>\n",
            uuid = xml_escape(&uuid),
            addr = xml_escape(&acc.address),
            imap_host = xml_escape(imap_host),
            imap_port = xml_escape(imap_port),
            smtp_host = xml_escape(smtp_host),
            smtp_port = xml_escape(smtp_port),
            user = xml_escape(&acc.bridge_email),
            pw = xml_escape(pass),
        ));
    }

    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<k9settings format=\"1\" version=\"101\">\n  <accounts>\n{accounts_xml}  </accounts>\n</k9settings>\n"
    );
    let file_name = if selected.len() > 1 {
        "fsmp-thunderbird-all.k9s".to_string()
    } else {
        let safe: String = selected[0]
            .address
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        format!("fsmp-thunderbird-{safe}.k9s")
    };
    Ok(Json(serde_json::json!({
        "fileName": file_name,
        "count": selected.len(),
        "xml": xml,
    })))
}

async fn post_network_settings(
    State(registry): State<Arc<AccountRegistry>>,
    Json(req): Json<NetworkSettingsRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let updated = registry
        .update_network_settings(req.relay_urls, req.cover_traffic_secs)
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e })),
            )
        })?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "relayUrls": updated,
    })))
}

async fn post_desktop_save_file(
    Json(req): Json<DesktopSaveFileRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if std::env::var("FSMP_DESKTOP_APP").ok().as_deref() != Some("1") {
        return Err((
            StatusCode::FORBIDDEN,
            Json(
                serde_json::json!({ "error": "Desktop save endpoint disabled outside Desktop shell" }),
            ),
        ));
    }
    let raw_base = req
        .file_name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("fsmp-export.dat");
    let safe_name: String = raw_base
        .chars()
        .filter(|&c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .collect();
    let safe_name = if safe_name.is_empty() || safe_name.starts_with('.') {
        "fsmp-export.dat".to_string()
    } else {
        safe_name
    };
    let bytes: Vec<u8> = if let Some(b64) = req.content_base64 {
        BASE64_STD.decode(b64.trim()).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": format!("Invalid base64 content: {e}") })),
            )
        })?
    } else if let Some(txt) = req.text_content {
        txt.into_bytes()
    } else {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Missing contentBase64 or textContent" })),
        ));
    };

    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(std::path::PathBuf::from)
        .ok_or_else(|| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": "Could not determine user home directory" })),
            )
        })?;
    let downloads = home.join("Downloads");
    std::fs::create_dir_all(&downloads).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("Failed creating Downloads dir: {e}") })),
        )
    })?;
    let mut dest = downloads.join(&safe_name);
    if dest.exists() {
        let ts = chrono::Utc::now().timestamp();
        dest = downloads.join(format!("{ts}-{safe_name}"));
    }
    std::fs::write(&dest, &bytes).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("Failed saving file: {e}") })),
        )
    })?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "savedPath": dest.to_string_lossy(),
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
    let scope = if state.config.org_cert.is_none() && state.config.org_root_seed.is_none() {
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
    .map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
    })?;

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
        let raw = serde_json::to_string(&val).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e.to_string() })),
            )
        })?;
        let share_file = parse_any_shamir_share_json(&raw).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e.to_string() })),
            )
        })?;
        parsed.push(share_file);
    }
    let (target, _, recovered_seed) = recover_from_shamir_share_files(&parsed).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
    })?;
    let matches = constant_time_eq(&recovered_seed, &state.config.self_sync_seed);
    Ok(Json(serde_json::json!({
        "ok": true,
        "target": target,
        "matchesAccountSeed": matches,
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UsbLegacyExportRequest {
    qa_list: Vec<UsbQuestionInput>,
}

#[allow(deprecated)]
async fn post_usb_legacy_export(
    State(registry): State<Arc<AccountRegistry>>,
    Query(q): Query<AccountQuery>,
    headers: HeaderMap,
    Json(req): Json<UsbLegacyExportRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let state = resolve_target_state(&registry, &q, &headers).await?;
    let addr = state.config.address.canonical();
    let relays = state.active_relays().await;
    let vault = fsmp_recovery::create_personal_usb_recovery(
        &addr,
        &state.config.self_sync_seed,
        relays,
        &req.qa_list,
    )
    .map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
    })?;
    Ok(Json(serde_json::to_value(vault).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
    })?))
}

const DASHBOARD_HTML: &str = include_str!("../ui/index.html");
const CERT_JS: &str = include_str!("../ui/fsmp-cert.js");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_and_origin_guards_reject_rebinding_and_external_sites() {
        assert!(is_allowed_local_host_with_flag(
            "127.0.0.1",
            "127.0.0.1:7780",
            false
        ));
        assert!(is_allowed_local_host_with_flag(
            "localhost",
            "127.0.0.1:7780",
            false
        ));
        assert!(!is_allowed_local_host_with_flag(
            "alice-pc",
            "127.0.0.1:7780",
            false
        ));
        assert!(is_allowed_local_host_with_flag(
            "alice-pc",
            "127.0.0.1:7780",
            true
        ));
        assert!(!is_allowed_local_host(
            "evil.rebind.invalid",
            "127.0.0.1:7780"
        ));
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
