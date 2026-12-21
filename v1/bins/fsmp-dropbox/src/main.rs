use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fsmp_admin::commands::DomainVault;
use fsmp_crypto::{
    Ed25519Keypair, XWingKeypair, DEFAULT_POW_BITS, DEFAULT_POW_M_KIB, DEFAULT_POW_T_COST,
};
use fsmp_dropbox::{
    archive_gw::ArchiveGatewayConfig, build_router, db::DropboxDb, DropboxConfig, DropboxState,
    LivePow,
};
use fsmp_transport::{unix_now_s, IpRateLimiter, OpsAuth, OpsLogRing};
use fsmp_vault::read_encrypted_file;
use zeroize::Zeroizing;

fn load_archive_gateway() -> Result<Option<ArchiveGatewayConfig>, Box<dyn std::error::Error>> {
    let Ok(vault_path) = std::env::var("FSMP_ARCHIVE_VAULT_PATH") else {
        return Ok(None);
    };
    if vault_path.trim().is_empty() {
        return Ok(None);
    }
    let pass = std::env::var("FSMP_VAULT_PASS")?;
    let raw = Zeroizing::new(read_encrypted_file(
        std::path::Path::new(vault_path.trim()),
        pass.as_bytes(),
    )?);
    let vault: DomainVault = serde_json::from_slice(&raw)?;
    let archive_hex = vault
        .archive_sk_hex
        .ok_or("archive vault does not contain archive_sk_hex")?;
    let archive_sk = Zeroizing::new(hex::decode(archive_hex.trim())?);
    let archive_kp = XWingKeypair::from_secret_bytes(&archive_sk)?;
    let org_fqdn = std::env::var("FSMP_ARCHIVE_ORG_FQDN").unwrap_or(vault.fqdn);
    let gateway_sign_kp = Ed25519Keypair::generate();
    Ok(Some(ArchiveGatewayConfig {
        org_fqdn,
        archive_kp,
        gateway_sign_kp,
    }))
}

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
    let archive_gateway = load_archive_gateway()?;

    let db_path = data_dir.join("dropbox.sqlite");
    let db = Arc::new(Mutex::new(DropboxDb::open(&db_path)?));
    let gc_db = Arc::clone(&db);
    let ops_log = OpsLogRing::new();
    let gc_log = ops_log.clone();
    let last_gc_purged = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let gc_counter = Arc::clone(&last_gc_purged);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(600));
        loop {
            interval.tick().await;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            if let Ok(guard) = gc_db.lock() {
                if let Ok((f, b, p)) = guard.purge_expired(now) {
                    if f + b + p > 0 {
                        gc_counter.store((f + b + p) as u64, std::sync::atomic::Ordering::Relaxed);
                        gc_log.push(
                            "info",
                            format!("scheduled GC: frames={f} blobs={b} passes={p}"),
                        );
                        tracing::info!(frames = f, blobs = b, passes = p, "purged expired rows");
                    }
                }
            }
        }
    });

    let min_pow_m_kib: u32 = std::env::var("FSMP_MIN_POW_M_KIB")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_POW_M_KIB)
        .clamp(1_024, 65_536);
    let min_pow_t_cost: u32 = std::env::var("FSMP_MIN_POW_T_COST")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_POW_T_COST)
        .clamp(1, 8);
    let min_pow_bits: u8 = std::env::var("FSMP_MIN_POW_BITS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_POW_BITS)
        .clamp(4, 20);
    let max_per_min: u32 = std::env::var("FSMP_RATE_LIMIT_PER_MIN")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(600);
    let admin_totp_secret = match std::env::var("FSMP_ADMIN_TOTP_SECRET") {
        Ok(raw) if !raw.trim().is_empty() => {
            let trimmed = raw.trim().to_string();
            let _ = fsmp_crypto::totp_code_at(&trimmed, 0)
                .map_err(|e| format!("invalid FSMP_ADMIN_TOTP_SECRET: {e}"))?;
            Some(Zeroizing::new(trimmed))
        }
        _ => None,
    };
    ops_log.push(
        "info",
        format!(
            "fsmp-dropbox started (pow={min_pow_m_kib}/{min_pow_t_cost}/{min_pow_bits} rate_limit={max_per_min}/min)"
        ),
    );

    let state = DropboxState {
        config: DropboxConfig {
            pass_issuer_pk,
            min_pow_m_kib,
            min_pow_t_cost,
            min_pow_bits,
            pass_lane_cap_per_mailbox: 5_000,
            pow_lane_cap_per_mailbox: 1_000,
            max_blobs_total: 8_192,
            admin_token: admin_token.clone(),
            archive_gateway,
        },
        db,
        limiter: Arc::new(IpRateLimiter::from_env(
            Duration::from_secs(60),
            max_per_min,
        )),
        live_pow: Arc::new(Mutex::new(LivePow {
            m_cost_kib: min_pow_m_kib,
            t_cost: min_pow_t_cost,
            difficulty_bits: min_pow_bits,
        })),
        ops_auth: OpsAuth::new(admin_token, admin_totp_secret),
        started_at_s: unix_now_s(),
        data_dir: Some(data_dir),
        db_path: Some(db_path),
        ops_log,
        frames_deposited: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        blobs_uploaded: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        last_gc_purged,
    };
    tracing::info!(%bind, "starting fsmp-dropbox (blind split-plane)");
    let listener = tokio::net::TcpListener::bind(bind).await?;
    axum::serve(listener, build_router(state)).await?;
    Ok(())
}
