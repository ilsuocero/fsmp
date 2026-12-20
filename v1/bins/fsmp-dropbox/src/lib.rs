//! Blind Dropbox & optional fail-closed Model B Org Archive Gateway.
//!
//! Strict split-plane: NEVER queries Key Directories and NEVER stores emails.

pub mod archive_gw;
pub mod auth;
pub mod db;
pub mod handlers_frames;
pub mod handlers_owner;

use std::sync::{Arc, Mutex};

use axum::{
    extract::DefaultBodyLimit,
    routing::{get, post},
    Router,
};
use fsmp_crypto::Ed25519PublicKey;
use fsmp_transport::IpRateLimiter;

use crate::{archive_gw::ArchiveGatewayConfig, db::DropboxDb};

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
        .route("/v1/health", get(handlers_owner::health))
        .route("/v1/otk/upload", post(handlers_owner::upload_otks))
        .route("/v1/otk/claim", post(handlers_owner::claim_otk))
        .route("/v1/frames", post(handlers_frames::deposit_frame))
        .route("/v1/frames/poll", post(handlers_owner::poll_frames))
        .route("/v1/frames/ack", post(handlers_owner::ack_frame))
        .route("/v1/blobs", post(handlers_frames::upload_blob))
        .route("/v1/blobs/:id", get(handlers_frames::get_blob))
        .route("/v1/archive/log", get(handlers_frames::get_archive_log))
        .layer(DefaultBodyLimit::max(4 * 1024 * 1024))
        .with_state(state)
}
