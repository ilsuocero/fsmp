//! Independent Key Transparency Witness service.

pub mod db;
pub mod handlers;

use std::sync::{Arc, Mutex};

use axum::{
    routing::{get, post},
    Router,
};
use fsmp_crypto::Ed25519Keypair;

use crate::db::WitnessDb;

#[derive(Clone)]
pub struct WitnessServiceState {
    pub kp: Ed25519Keypair,
    pub db: Arc<Mutex<WitnessDb>>,
}

pub fn build_router(state: WitnessServiceState) -> Router {
    Router::new()
        .route("/v1/health", get(handlers::health))
        .route("/v1/info", get(handlers::info))
        .route("/v1/cosign", post(handlers::cosign))
        .route("/v1/checkpoint/:domain", get(handlers::get_checkpoint))
        .with_state(state)
}
