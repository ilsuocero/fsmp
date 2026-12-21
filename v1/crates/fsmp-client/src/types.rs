//! Public DTO types for the `fsmp-client` SDK.

use serde::{Deserialize, Serialize};

pub const DEFAULT_DOH_ENDPOINTS: &[&str] = &[
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
    "https://doh.sb/dns-query",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressInfo {
    pub canonical: String,
    pub kind: String,
    pub fqdn: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountSummary {
    pub address: String,
    pub dropbox_url: String,
    pub ohttp_relay_url: String,
    pub directory_url: Option<String>,
    pub domain_policy: Option<String>,
    pub local_password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageSummary {
    pub uid: i64,
    pub folder: String,
    pub from: String,
    pub to: Vec<String>,
    pub subject: String,
    pub sent_at_s: u64,
    pub read: bool,
    pub attachment_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageView {
    pub uid: i64,
    pub folder: String,
    pub from: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub subject: String,
    pub body_text: String,
    pub body_html: Option<String>,
    pub sent_at_s: u64,
    pub read: bool,
    pub attachments: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenRegisterRequest {
    pub address: String,
    pub directory_url: String,
    pub dropbox_url: String,
    pub ohttp_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShamirBackupBundle {
    pub address: String,
    pub threshold: u8,
    pub total: u8,
    pub commitment_hex: String,
    pub shares_json: Vec<String>,
}
