//! Level 2 Oblivious HTTP single-hop relay over X-Wing.

pub mod handlers;

use axum::{
    routing::{get, post},
    Router,
};
use fsmp_crypto::OhttpKeypair;
use fsmp_transport::SsrfPolicy;

#[derive(Clone)]
pub struct OhttpState {
    pub kp: OhttpKeypair,
    pub ssrf_policy: SsrfPolicy,
    pub client: reqwest::Client,
}

pub fn build_router(state: OhttpState) -> Router {
    Router::new()
        .route("/v1/health", get(handlers::health))
        .route("/v1/ohttp-config", get(handlers::get_config))
        .route("/v1/relay", post(handlers::relay))
        .with_state(state)
}
