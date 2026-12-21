use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

use fsmp_crypto::Ed25519Keypair;
use fsmp_transport::{unix_now_s, OpsAuth, OpsLogRing};
use fsmp_witness::{build_router, db::WitnessDb, WitnessServiceState};
use zeroize::Zeroizing;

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
    let admin_token = std::env::var("FSMP_ADMIN_TOKEN")
        .unwrap_or_else(|_| hex::encode(fsmp_crypto::random_bytes::<32>()));
    let admin_totp_secret = match std::env::var("FSMP_ADMIN_TOTP_SECRET") {
        Ok(raw) if !raw.trim().is_empty() => {
            let trimmed = raw.trim().to_string();
            let _ = fsmp_crypto::totp_code_at(&trimmed, 0)
                .map_err(|e| format!("invalid FSMP_ADMIN_TOTP_SECRET: {e}"))?;
            Some(Zeroizing::new(trimmed))
        }
        _ => None,
    };

    let db_path = data_dir.join("witness.sqlite");
    let db = WitnessDb::open(&db_path)?;
    let ops_log = OpsLogRing::new();
    ops_log.push("info", "fsmp-witness started");
    let state = WitnessServiceState {
        kp,
        db: Arc::new(Mutex::new(db)),
        ops_auth: OpsAuth::new(admin_token, admin_totp_secret),
        started_at_s: unix_now_s(),
        data_dir: Some(data_dir),
        db_path: Some(db_path),
        ops_log,
        cosigs_issued: Arc::new(AtomicU64::new(0)),
        equivocations_detected: Arc::new(AtomicU64::new(0)),
    };
    tracing::info!(%bind, witness_pk = %state.kp.public_key().to_hex(), "starting fsmp-witness");
    let listener = tokio::net::TcpListener::bind(bind).await?;
    axum::serve(listener, build_router(state)).await?;
    Ok(())
}
