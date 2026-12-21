//! Local loopback Axum server for standalone `FSMP Domain Admin`.

use std::net::SocketAddr;
use std::path::PathBuf;

use axum::{
    http::{header, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Router,
};
use tokio::net::TcpListener;

use crate::{
    ui_api, ui_api_ops, ui_api_setup,
    ui_state::{open_system_browser, AdminRuntime},
};

const INDEX_HTML: &str = include_str!("../ui/index.html");
const STYLE_CSS: &str = include_str!("../ui/style.css");
const ADMIN_APP_JS: &str = include_str!("../ui/admin_app.js");
const ADMIN_OPS_JS: &str = include_str!("../ui/admin_ops.js");

async fn serve_static(ct: &'static str, body: &'static str) -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, ct),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
}

pub fn build_admin_router(rt: AdminRuntime) -> Router {
    Router::new()
        .route(
            "/",
            get(|| serve_static("text/html; charset=utf-8", INDEX_HTML)),
        )
        .route(
            "/style.css",
            get(|| serve_static("text/css; charset=utf-8", STYLE_CSS)),
        )
        .route(
            "/admin_app.js",
            get(|| serve_static("application/javascript; charset=utf-8", ADMIN_APP_JS)),
        )
        .route(
            "/admin_ops.js",
            get(|| serve_static("application/javascript; charset=utf-8", ADMIN_OPS_JS)),
        )
        .route("/health", get(ui_api::health))
        .route("/api/orgs", get(ui_api::list_orgs))
        .route("/api/orgs/connect", post(ui_api::connect_org))
        .route("/api/orgs/remove", post(ui_api::remove_org))
        .route("/api/health", post(ui_api::admin_health))
        .route("/api/ops/metrics", post(ui_api_ops::ops_metrics))
        .route("/api/ops/gc", post(ui_api_ops::ops_gc))
        .route("/api/ops/tune", post(ui_api_ops::ops_tune))
        .route("/api/invites/list", post(ui_api::admin_list_invites))
        .route("/api/invites/create", post(ui_api::admin_create_invite))
        .route("/api/users/revoke", post(ui_api::admin_revoke_user))
        .route("/api/totp/generate", post(ui_api_setup::generate_totp))
        .route("/api/init-domain", post(ui_api_setup::admin_init_domain))
        .with_state(rt)
}

pub async fn start_admin_ui(
    data_dir: PathBuf,
    http_addr: SocketAddr,
    open_browser: bool,
    allow_local: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let rt = AdminRuntime::load_or_init(data_dir, None, None, allow_local)?;
    let listener = match TcpListener::bind(http_addr).await {
        Ok(l) => l,
        Err(_) => TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?,
    };
    let bound = listener.local_addr()?;
    let url = format!("http://{bound}/#token={}", rt.session_token);
    tracing::info!(addr = %bound, "FSMP Domain Admin UI listening on loopback");
    println!("FSMP Domain Admin UI ready at http://{bound}/ (token passed via URL hash)");
    if open_browser {
        open_system_browser(&url);
    } else {
        println!("Open in browser: {url}");
    }
    axum::serve(listener, build_admin_router(rt)).await?;
    Ok(())
}
