mod imap;
mod p2p;
mod registry;
mod smtp;
mod state;
mod web;

use registry::AccountRegistry;
use tracing::info;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .init();

    let registry = AccountRegistry::load_or_bootstrap().await?;
    let primary_label = registry
        .primary_address
        .read()
        .await
        .clone()
        .unwrap_or_else(|| "none".to_string());
    let account_count = registry.accounts.read().await.len();

    tokio::spawn(imap::run_imap_server(registry.clone()));
    tokio::spawn(smtp::run_smtp_server(registry.clone()));
    if let Some(ref p2p_addr) = registry.p2p_addr {
        tokio::spawn(p2p::run_p2p_server(registry.clone(), p2p_addr.clone()));
    }

    let app = web::build_router(registry.clone());
    let listener = tokio::net::TcpListener::bind(&registry.http_addr).await?;
    info!(
        "FSMP Daemon ({primary_label}, accounts={account_count}) Web UI listening on http://{} (admin token in {}/admin_token)",
        registry.http_addr,
        registry.root_data_dir.display()
    );
    axum::serve(listener, app).await?;
    Ok(())
}
