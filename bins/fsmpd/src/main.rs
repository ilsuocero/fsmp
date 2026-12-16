mod imap;
mod smtp;
mod state;
mod web;

use fsmp_identity::FsmpAddress;
use state::{AppState, DaemonConfig};
use std::path::PathBuf;
use tracing::info;

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

fn parse_csv_list(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for item in raw.split(',') {
        let cleaned = item.trim().trim_end_matches('/').to_string();
        if !cleaned.is_empty() && !out.contains(&cleaned) {
            out.push(cleaned);
        }
    }
    out
}

fn parse_seed_hex(hex_str: &str) -> [u8; 32] {
    if let Ok(bytes) = hex::decode(hex_str.trim()) {
        if bytes.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            return arr;
        }
    }
    *blake3::hash(hex_str.as_bytes()).as_bytes()
}

fn parse_opt_seed_hex(raw: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(raw.trim()).ok()?;
    bytes.try_into().ok()
}

fn parse_org_cert(raw: &str) -> Option<(String, String)> {
    let cleaned = raw.trim().to_lowercase();
    let (rpk, sig) = cleaned.split_once(':')?;
    if rpk.len() == 64
        && sig.len() == 128
        && rpk.bytes().all(|b| b.is_ascii_hexdigit())
        && sig.bytes().all(|b| b.is_ascii_hexdigit())
    {
        Some((rpk.to_string(), sig.to_string()))
    } else {
        None
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .init();

    let raw_addr = env_or("FSMP_ADDRESS", "p:alice");
    let address = FsmpAddress::parse(&raw_addr)?;
    let seed_input = env_or("FSMP_SELF_SYNC_SEED_HEX", &format!("default-seed:{raw_addr}"));
    let raw_relays = std::env::var("FSMP_RELAYS")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| env_or("FSMP_RELAY_URL", "http://127.0.0.1:7700"));
    let relay_urls = parse_csv_list(&raw_relays);
    let relay_resolve = std::env::var("FSMP_RELAY_RESOLVE")
        .ok()
        .map(|s| parse_csv_list(&s))
        .unwrap_or_default();

    let config = DaemonConfig {
        address,
        relay_urls,
        relay_resolve,
        data_dir: PathBuf::from(env_or("FSMP_DATA_DIR", "./data/fsmpd")),
        self_sync_seed: parse_seed_hex(&seed_input),
        claim_pow_bits: env_or("FSMP_POW_BITS", "14").parse().unwrap_or(14),
        stamp_pow_bits: env_or("FSMP_STAMP_BITS", "12").parse().unwrap_or(12),
        org_policy_mode: env_or("FSMP_ORG_POLICY", "model-a"),
        http_addr: env_or("FSMP_HTTP_ADDR", "0.0.0.0:7780"),
        imap_addr: env_or("FSMP_IMAP_ADDR", "0.0.0.0:1143"),
        smtp_addr: env_or("FSMP_SMTP_ADDR", "0.0.0.0:1025"),
        cover_traffic_secs: env_or("FSMP_COVER_SECS", "30").parse().unwrap_or(30),
        org_cert: std::env::var("FSMP_ORG_CERT").ok().and_then(|s| parse_org_cert(&s)),
        org_root_seed: std::env::var("FSMP_ORG_ROOT_SEED_HEX")
            .ok()
            .and_then(|s| parse_opt_seed_hex(&s)),
        claim_epoch: env_or("FSMP_CLAIM_EPOCH", "1").parse().unwrap_or(1).max(1),
    };

    let state = AppState::init(config.clone()).await?;

    // Register PoW NameClaim asynchronously across configured relays
    let reg_state = state.clone();
    tokio::spawn(async move {
        reg_state.register_claim_with_retry().await;
    });

    // Background multi-relay peer gossip discovery
    let peer_state = state.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        loop {
            peer_state.refresh_peers().await;
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        }
    });

    // Background mail + CRDT sync loop
    let poll_state = state.clone();
    tokio::spawn(async move {
        loop {
            poll_state.poll_once().await;
            tokio::time::sleep(std::time::Duration::from_millis(800)).await;
        }
    });

    // Background cover traffic loop (0xFF 4096B Poisson-style frames)
    if config.cover_traffic_secs > 0 {
        let cover_state = state.clone();
        let secs = config.cover_traffic_secs;
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
                cover_state.send_cover_traffic_once().await;
            }
        });
    }

    // Start Thunderbird-compatible IMAP and SMTP loopback bridges
    tokio::spawn(imap::run_imap_server(state.clone()));
    tokio::spawn(smtp::run_smtp_server(state.clone()));

    let app = web::build_router(state);
    let listener = tokio::net::TcpListener::bind(&config.http_addr).await?;
    info!(
        "FSMP Daemon ({}) Web UI listening on http://{}",
        config.address, config.http_addr
    );
    axum::serve(listener, app).await?;
    Ok(())
}
