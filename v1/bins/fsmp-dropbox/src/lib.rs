//! Blind Dropbox & optional fail-closed Model B Org Archive Gateway.
//!
//! Strict split-plane: NEVER queries Key Directories and NEVER stores emails.

pub mod archive_gw;
pub mod db;
pub mod handlers;
pub mod rate_limit;

use std::sync::{Arc, Mutex};

use axum::{
    routing::{get, post},
    Router,
};
use fsmp_crypto::Ed25519PublicKey;

use crate::{archive_gw::ArchiveGatewayConfig, db::DropboxDb, rate_limit::IpRateLimiter};

/// Uniform server-side frame TTL: 14 days regardless of client headers.
pub const UNIFORM_FRAME_TTL_S: u64 = 14 * 86_400;

#[derive(Clone)]
pub struct DropboxConfig {
    pub pass_issuer_pk: Ed25519PublicKey,
    pub min_pow_m_kib: u32,
    pub min_pow_t_cost: u32,
    pub min_pow_bits: u8,
    pub pass_lane_cap_per_mailbox: usize,
    pub pow_lane_cap_per_mailbox: usize,
    pub max_blobs_total: usize,
    pub admin_token: String,
    pub archive_gateway: Option<ArchiveGatewayConfig>,
}

#[derive(Clone)]
pub struct DropboxState {
    pub config: DropboxConfig,
    pub db: Arc<Mutex<DropboxDb>>,
    pub limiter: Arc<IpRateLimiter>,
}

pub fn build_router(state: DropboxState) -> Router {
    Router::new()
        .route("/v1/health", get(handlers::health))
        .route("/v1/otk/upload", post(handlers::upload_otks))
        .route("/v1/otk/claim", post(handlers::claim_otk))
        .route("/v1/frames", post(handlers::deposit_frame))
        .route("/v1/frames/poll", post(handlers::poll_frames))
        .route("/v1/frames/ack", post(handlers::ack_frame))
        .route("/v1/blobs", post(handlers::upload_blob))
        .route("/v1/blobs/:id", get(handlers::get_blob))
        .route("/v1/archive/log", get(handlers::get_archive_log))
        .with_state(state)
}
