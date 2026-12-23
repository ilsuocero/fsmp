//! High-level Free Sovereign Mail Protocol (FSMP 0.11.1) Rust Client SDK.
//!
//! Reusable across desktop apps, mobile clients (Android/iOS), native mail plugins,
//! and the C-ABI / UniFFI library (`fsmp-ffi`). Contains ZERO HTTP UI or CLI code.

pub mod attachments;
pub mod backup;
pub mod client;
pub mod config;
pub mod engine;
pub mod outbound;
pub mod poller;
pub mod types;

pub use client::FsmpClient;
pub use config::BridgeProfile;
pub use config::BridgeProfile as ClientProfile;
pub use outbound::OutboundMailRequest;
pub use types::{
    AccountSummary, AddressInfo, MessageSummary, MessageView, OpenRegisterRequest,
    ShamirBackupBundle, DEFAULT_DOH_ENDPOINTS,
};
