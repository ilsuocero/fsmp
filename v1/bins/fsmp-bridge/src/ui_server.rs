//! Combined local loopback WebUI router & daemon bootstrap for `fsmp-bridge app`.

use std::net::SocketAddr;
use std::path::PathBuf;

use axum::{
    extract::DefaultBodyLimit,
    http::{header, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Router,
};
use tokio::net::TcpListener;

use crate::{
    app_state::AppRuntime,
    ui_api, ui_api_admin, ui_api_attachments, ui_api_mail, ui_api_pairing, ui_api_pairing_rx,
    ui_api_recovery, ui_api_recovery_vss,
    ui_daemon::{spawn_poller_thread, spawn_primary_imap_smtp},
};

const INDEX_HTML: &str = include_str!("../ui/index.html");
const STYLE_CSS: &str = include_str!("../ui/style.css");
const APP_JS: &str = include_str!("../ui/app.js");
const MAIL_JS: &str = include_str!("../ui/mail.js");
const COMPOSE_JS: &str = include_str!("../ui/compose.js");
const PAIRING_JS: &str = include_str!("../ui/pairing.js");
const ADMIN_JS: &str = include_str!("../ui/admin.js");

pub struct AppDaemonConfig {
    pub data_dir: PathBuf,
    pub http_addr: SocketAddr,
    pub imap_addr: SocketAddr,
    pub smtp_addr: SocketAddr,
    pub shell_kind: String,
    pub vault_pass: Option<String>,
    pub admin_token: Option<String>,
    pub strict_dnssec: bool,
    pub allow_local: bool,
}

pub struct AppDaemonHandle {
    pub http_addr: SocketAddr,
    pub admin_token: String,
}

async fn serve_index() -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        INDEX_HTML,
    )
}

async fn serve_css() -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        STYLE_CSS,
    )
}

async fn serve_js_body(body: &'static str) -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
}

pub fn build_app_router(rt: AppRuntime) -> Router {
    Router::new()
        .route("/", get(serve_index))
        .route("/style.css", get(serve_css))
        .route("/app.js", get(|| serve_js_body(APP_JS)))
        .route("/mail.js", get(|| serve_js_body(MAIL_JS)))
        .route("/compose.js", get(|| serve_js_body(COMPOSE_JS)))
        .route("/pairing.js", get(|| serve_js_body(PAIRING_JS)))
        .route("/admin.js", get(|| serve_js_body(ADMIN_JS)))
        .route("/health", get(ui_api::health))
        .route("/api/status", get(ui_api::get_status))
        .route("/api/accounts/open", post(ui_api::create_open_account))
        .route(
            "/api/accounts/invite",
            post(ui_api::activate_invite_account),
        )
        .route(
            "/api/accounts/self-cert",
            post(ui_api::create_self_cert_account),
        )
        .route("/api/accounts/delete", post(ui_api::delete_account))
        .route("/api/messages", get(ui_api_mail::list_messages))
        .route("/api/messages/send", post(ui_api_mail::send_message_api))
        .route("/api/messages/poll", post(ui_api_mail::trigger_poll))
        .route("/api/messages/read", post(ui_api_mail::mark_read))
        .route("/api/messages/move", post(ui_api_mail::move_message))
        .route("/api/messages/retry", post(ui_api_mail::retry_message))
        .route("/api/messages/delete", post(ui_api_mail::delete_message))
        .route(
            "/api/messages/attachments/stage",
            post(ui_api_attachments::stage_attachment),
        )
        .route(
            "/api/messages/attachments/unstage",
            post(ui_api_attachments::unstage_attachment),
        )
        .route(
            "/api/messages/attachment/raw",
            get(ui_api_attachments::download_attachment_raw),
        )
        .route(
            "/api/messages/attachment/save",
            post(ui_api_attachments::save_attachment_desktop),
        )
        .route("/api/contacts", get(ui_api_mail::list_contacts))
        .route("/api/contacts/import", post(ui_api_mail::import_card))
        .route("/api/admin/orgs", get(ui_api_admin::list_orgs))
        .route("/api/admin/orgs/connect", post(ui_api_admin::connect_org))
        .route("/api/admin/orgs/remove", post(ui_api_admin::remove_org))
        .route(
            "/api/admin/init-domain",
            post(ui_api_admin::admin_init_domain),
        )
        .route(
            "/api/admin/invites/create",
            post(ui_api_admin::admin_create_invite),
        )
        .route(
            "/api/admin/invites/list",
            post(ui_api_admin::admin_list_invites),
        )
        .route(
            "/api/admin/users/revoke",
            post(ui_api_admin::admin_revoke_user),
        )
        .route("/api/admin/health", post(ui_api_admin::admin_health))
        .route(
            "/api/pairing/export-start",
            post(ui_api_pairing::export_start),
        )
        .route("/api/pairing/import", post(ui_api_pairing::import_pairing))
        .route(
            "/api/pairing/receive-start",
            post(ui_api_pairing_rx::receive_start),
        )
        .route(
            "/api/pairing/fulfill-desktop",
            post(ui_api_pairing_rx::fulfill_desktop),
        )
        .route(
            "/api/pairing/receive-poll",
            post(ui_api_pairing_rx::receive_poll),
        )
        .route(
            "/api/pairing/receive-cancel",
            post(ui_api_pairing_rx::receive_cancel),
        )
        .route(
            "/api/recovery/export-password",
            post(ui_api_recovery::export_password),
        )
        .route(
            "/api/recovery/restore-password",
            post(ui_api_recovery::restore_password),
        )
        .route(
            "/api/recovery/export-shares",
            post(ui_api_recovery_vss::export_shares),
        )
        .route(
            "/api/recovery/restore-shares",
            post(ui_api_recovery_vss::restore_shares),
        )
        .layer(DefaultBodyLimit::max(28 * 1024 * 1024))
        .with_state(rt)
}

pub async fn start_app_daemon(
    cfg: AppDaemonConfig,
) -> Result<AppDaemonHandle, Box<dyn std::error::Error>> {
    let rt = AppRuntime::load_or_init(
        cfg.data_dir,
        cfg.vault_pass,
        cfg.admin_token,
        cfg.shell_kind,
        cfg.smtp_addr,
        cfg.imap_addr,
        cfg.strict_dnssec,
        cfg.allow_local,
    )?;

    let http_listener = match TcpListener::bind(cfg.http_addr).await {
        Ok(l) => l,
        Err(_) => {
            let fallback = SocketAddr::from(([127, 0, 0, 1], 0));
            TcpListener::bind(fallback).await?
        }
    };
    let bound_http = http_listener.local_addr()?;
    let router = build_app_router(rt.clone());
    tokio::spawn(async move {
        let _ = axum::serve(http_listener, router).await;
    });

    spawn_poller_thread(rt.clone());
    spawn_primary_imap_smtp(rt.clone(), cfg.imap_addr, cfg.smtp_addr);

    tracing::info!(
        http = %bound_http,
        imap = %cfg.imap_addr,
        smtp = %cfg.smtp_addr,
        shell = %rt.shell_kind,
        "FSMP 0.10.0 local app daemon ready"
    );
    Ok(AppDaemonHandle {
        http_addr: bound_http,
        admin_token: rt.admin_token,
    })
}
