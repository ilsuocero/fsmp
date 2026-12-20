use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use fsmp_crypto::Ed25519Keypair;
use fsmp_witness::{build_router, db::WitnessDb, WitnessServiceState};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();

    let bind: SocketAddr = std::env::var("FSMP_BIND_ADDR")
        .unwrap_or_else(|_| "0.0.0.0:8102".to_string())
        .parse()?;
    let data_dir =
        PathBuf::from(std::env::var("FSMP_DATA_DIR").unwrap_or_else(|_| "./data".into()));
    let kp = match std::env::var("FSMP_WITNESS_SEED_HEX") {
        Ok(h) if !h.trim().is_empty() => {
            let bytes = hex::decode(h.trim())?;
            let seed: [u8; 32] = bytes
                .try_into()
                .map_err(|_| "FSMP_WITNESS_SEED_HEX must be 32 bytes")?;
            Ed25519Keypair::from_seed(seed)
        }
        _ => Ed25519Keypair::generate(),
    };

    let db = WitnessDb::open(&data_dir.join("witness.sqlite"))?;
    let state = WitnessServiceState {
        kp,
        db: Arc::new(Mutex::new(db)),
    };
    tracing::info!(%bind, witness_pk = %state.kp.public_key().to_hex(), "starting fsmp-witness");
    let listener = tokio::net::TcpListener::bind(bind).await?;
    axum::serve(listener, build_router(state)).await?;
    Ok(())
}
