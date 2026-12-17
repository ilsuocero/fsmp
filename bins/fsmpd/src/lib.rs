pub mod imap;
pub mod p2p;
pub mod registry;
pub mod smtp;
pub mod state;
pub mod web;

use registry::AccountRegistry;
use std::net::SocketAddr;
use std::sync::Arc;
use tracing::info;

pub async fn start_daemon_services(
) -> Result<(Arc<AccountRegistry>, SocketAddr), Box<dyn std::error::Error + Send + Sync>> {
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
    let listener = match tokio::net::TcpListener::bind(&registry.http_addr).await {
        Ok(l) => l,
        Err(err) if std::env::var("FSMP_DESKTOP_APP").ok().as_deref() == Some("1") => {
            tracing::warn!(
                "Preferred HTTP addr {} busy ({err}); falling back to ephemeral 127.0.0.1:0",
                registry.http_addr
            );
            tokio::net::TcpListener::bind("127.0.0.1:0").await?
        }
        Err(err) => return Err(err.into()),
    };
    let local_addr = listener.local_addr()?;
    info!(
        "FSMP Daemon ({primary_label}, accounts={account_count}) Web UI listening on http://{local_addr} (admin token in {}/admin_token)",
        registry.root_data_dir.display()
    );

    tokio::spawn(async move {
        if let Err(err) = axum::serve(listener, app).await {
            tracing::error!("FSMP Web UI server stopped: {err}");
        }
    });

    Ok((registry, local_addr))
}

pub async fn run_cli_daemon() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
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
