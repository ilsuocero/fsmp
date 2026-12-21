//! Federated per-domain Key Directory + deterministic RFC 6962 KT log.
//!
//! Deliberately omits `/export`, `/presence`, and any prefix/wildcard listing.

pub mod cosigner;
pub mod db;
pub mod handlers_invites;
pub mod handlers_kt;
pub mod handlers_users;

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::{
    routing::{get, post},
    Router,
};
use fsmp_crypto::Ed25519Keypair;
use fsmp_identity::DomainManifest;
use fsmp_transport::OpsLogRing;
use zeroize::Zeroizing;

use crate::db::DirectoryDb;

#[derive(Clone)]
pub struct DirectoryState {
    pub fqdn: String,
    pub domain_kp: Ed25519Keypair,
    pub manifest: DomainManifest,
    pub admin_token: String,
    pub admin_totp_secret: Option<Zeroizing<String>>,
    pub used_totp_steps: Arc<Mutex<HashSet<(u64, String)>>>,
    pub db: Arc<Mutex<DirectoryDb>>,
    pub witness_notify: Arc<tokio::sync::Notify>,
    pub started_at_s: u64,
    pub data_dir: Option<PathBuf>,
    pub db_path: Option<PathBuf>,
    pub ops_log: OpsLogRing,
}

pub fn build_router(state: DirectoryState) -> Router {
    Router::new()
        .route("/v1/health", get(handlers_kt::health))
        .route("/v1/manifest", get(handlers_kt::get_manifest))
        .route("/v1/ops/metrics", get(handlers_kt::ops_metrics))
        .route("/v1/lookup", post(handlers_users::lookup))
        .route("/v1/register", post(handlers_users::register_user))
        .route(
            "/v1/register-invited",
            post(handlers_invites::register_invited),
        )
        .route("/v1/invites/create", post(handlers_invites::create_invite))
        .route("/v1/invites/list", get(handlers_invites::list_invites))
        .route("/v1/devices/update", post(handlers_users::update_devices))
        .route("/v1/attest/renew", post(handlers_users::renew_attestation))
        .route(
            "/v1/attest/self-renew",
            post(handlers_invites::self_renew_attestation),
        )
        .route("/v1/revoke", post(handlers_users::revoke_user))
        .route("/v1/kt/sth", get(handlers_kt::get_sth))
        .route("/v1/kt/consistency", get(handlers_kt::get_consistency))
        .route("/v1/kt/cosign", post(handlers_kt::store_cosignature))
        .with_state(state)
}
