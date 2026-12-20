//! Federated per-domain Key Directory + deterministic RFC 6962 KT log.
//!
//! Deliberately omits `/export`, `/presence`, and any prefix/wildcard listing.

pub mod db;
pub mod handlers;

use std::sync::{Arc, Mutex};

use axum::{
    routing::{get, post},
    Router,
};
use fsmp_crypto::Ed25519Keypair;
use fsmp_identity::DomainManifest;

use crate::db::DirectoryDb;

#[derive(Clone)]
pub struct DirectoryState {
    pub fqdn: String,
    pub domain_kp: Ed25519Keypair,
    pub manifest: DomainManifest,
    pub admin_token: String,
    pub db: Arc<Mutex<DirectoryDb>>,
}

pub fn build_router(state: DirectoryState) -> Router {
    Router::new()
        .route("/v1/health", get(handlers::health))
        .route("/v1/manifest", get(handlers::get_manifest))
        .route("/v1/lookup", post(handlers::lookup))
        .route("/v1/register", post(handlers::register_user))
        .route("/v1/attest/renew", post(handlers::renew_attestation))
        .route("/v1/revoke", post(handlers::revoke_user))
        .route("/v1/kt/sth", get(handlers::get_sth))
        .route("/v1/kt/consistency", get(handlers::get_consistency))
        .route("/v1/kt/cosign", post(handlers::store_cosignature))
        .with_state(state)
}
