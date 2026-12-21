use std::net::SocketAddr;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::Duration;

use fsmp_crypto::OhttpKeypair;
use fsmp_ohttp::{build_router, OhttpState};
use fsmp_transport::{
    build_http_client, unix_now_s, IpRateLimiter, OpsAuth, OpsLogRing, SsrfPolicy,
};
use zeroize::Zeroizing;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();

    let bind: SocketAddr = std::env::var("FSMP_BIND_ADDR")
        .unwrap_or_else(|_| "0.0.0.0:8104".to_string())
        .parse()?;
    let allow_local = std::env::var("FSMP_OHTTP_ALLOW_LOCAL").as_deref() == Ok("1");
    let max_per_min: u32 = std::env::var("FSMP_RATE_LIMIT_PER_MIN")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(600);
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
    let ssrf_policy = if allow_local {
        SsrfPolicy::for_local_tests()
    } else {
        SsrfPolicy::default()
    };
    let ops_log = OpsLogRing::new();
    ops_log.push(
        "info",
        format!("fsmp-ohttp started (rate_limit={max_per_min}/min)"),
    );
    let state = OhttpState {
        kp: OhttpKeypair::generate(1)?,
        ssrf_policy,
        client: build_http_client(15)?,
        limiter: Arc::new(IpRateLimiter::from_env(
            Duration::from_secs(60),
            max_per_min,
        )),
        ops_auth: OpsAuth::new(admin_token, admin_totp_secret),
        started_at_s: unix_now_s(),
        ops_log,
        relayed_ok: Arc::new(AtomicU64::new(0)),
        upstream_errors: Arc::new(AtomicU64::new(0)),
    };
    tracing::info!(%bind, "starting fsmp-ohttp relay");
    let listener = tokio::net::TcpListener::bind(bind).await?;
    axum::serve(listener, build_router(state)).await?;
    Ok(())
}
