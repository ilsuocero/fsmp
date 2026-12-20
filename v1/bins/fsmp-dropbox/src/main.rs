use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fsmp_crypto::Ed25519Keypair;
use fsmp_dropbox::{
    build_router, db::DropboxDb, rate_limit::IpRateLimiter, DropboxConfig, DropboxState,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();

    let bind: SocketAddr = std::env::var("FSMP_BIND_ADDR")
        .unwrap_or_else(|_| "0.0.0.0:8103".to_string())
        .parse()?;
    let data_dir =
        PathBuf::from(std::env::var("FSMP_DATA_DIR").unwrap_or_else(|_| "./data".into()));
    let pass_issuer_pk = match std::env::var("FSMP_PASS_ISSUER_PK_HEX") {
        Ok(h) if !h.trim().is_empty() => fsmp_crypto::Ed25519PublicKey::from_hex(&h)?,
        _ => Ed25519Keypair::generate().public_key(),
    };
    let admin_token = std::env::var("FSMP_ADMIN_TOKEN")
        .unwrap_or_else(|_| hex::encode(fsmp_crypto::random_bytes::<32>()));

    let db = DropboxDb::open(&data_dir.join("dropbox.sqlite"))?;
    let state = DropboxState {
        config: DropboxConfig {
            pass_issuer_pk,
            min_pow_m_kib: 16_384,
            min_pow_t_cost: 2,
            min_pow_bits: 10,
            pass_lane_cap_per_mailbox: 5_000,
            pow_lane_cap_per_mailbox: 1_000,
            max_blobs_total: 8_192,
            admin_token,
            archive_gateway: None,
        },
        db: Arc::new(Mutex::new(db)),
        limiter: Arc::new(IpRateLimiter::from_env(Duration::from_secs(60), 120)),
    };
    tracing::info!(%bind, "starting fsmp-dropbox (blind split-plane)");
    let listener = tokio::net::TcpListener::bind(bind).await?;
    axum::serve(listener, build_router(state)).await?;
    Ok(())
}
