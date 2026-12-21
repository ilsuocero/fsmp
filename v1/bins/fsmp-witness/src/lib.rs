//! Independent Key Transparency Witness service.

pub mod db;
pub mod handlers;

use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

use axum::{
    routing::{get, post},
    Router,
};
use fsmp_crypto::Ed25519Keypair;
use fsmp_transport::{OpsAuth, OpsLogRing};

use crate::db::WitnessDb;

#[derive(Clone)]
pub struct WitnessServiceState {
    pub kp: Ed25519Keypair,
    pub db: Arc<Mutex<WitnessDb>>,
    pub ops_auth: OpsAuth,
    pub started_at_s: u64,
    pub data_dir: Option<PathBuf>,
    pub db_path: Option<PathBuf>,
    pub ops_log: OpsLogRing,
    pub cosigs_issued: Arc<AtomicU64>,
    pub equivocations_detected: Arc<AtomicU64>,
}

pub fn build_router(state: WitnessServiceState) -> Router {
    Router::new()
        .route("/v1/health", get(handlers::health))
        .route("/v1/info", get(handlers::info))
        .route("/v1/ops/metrics", get(handlers::ops_metrics))
        .route("/v1/cosign", post(handlers::cosign))
        .route("/v1/checkpoint/:domain", get(handlers::get_checkpoint))
        .with_state(state)
}
