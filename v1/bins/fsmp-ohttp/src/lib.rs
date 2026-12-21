//! Level 2 Oblivious HTTP single-hop relay over X-Wing.

pub mod handlers;

use std::sync::atomic::AtomicU64;
use std::sync::Arc;

use axum::{
    extract::DefaultBodyLimit,
    routing::{get, post},
    Router,
};
use fsmp_crypto::OhttpKeypair;
use fsmp_transport::{IpRateLimiter, OpsAuth, OpsLogRing, SsrfPolicy};

#[derive(Clone)]
pub struct OhttpState {
    pub kp: OhttpKeypair,
    pub ssrf_policy: SsrfPolicy,
    pub client: reqwest::Client,
    pub limiter: Arc<IpRateLimiter>,
    pub ops_auth: OpsAuth,
    pub started_at_s: u64,
    pub ops_log: OpsLogRing,
    pub relayed_ok: Arc<AtomicU64>,
    pub upstream_errors: Arc<AtomicU64>,
}

pub fn build_router(state: OhttpState) -> Router {
    Router::new()
        .route("/v1/health", get(handlers::health))
        .route("/v1/ohttp-config", get(handlers::get_config))
        .route("/v1/ops/metrics", get(handlers::ops_metrics))
        .route("/v1/ops/tune", post(handlers::ops_tune))
        .route("/v1/relay", post(handlers::relay))
        .layer(DefaultBodyLimit::max(8 * 1024 * 1024))
        .with_state(state)
}
