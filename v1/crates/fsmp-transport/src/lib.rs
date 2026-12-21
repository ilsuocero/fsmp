//! Transport abstraction (`TransportAdapter`), SSRF guard, Level 2 OHTTP client,
//! and Level 3 Sphinx mixnet drop-in contract.

pub mod mixnet_stub;
pub mod ohttp_client;
pub mod ops;
pub mod rate_limit;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use async_trait::async_trait;
use thiserror::Error;

pub use mixnet_stub::{SphinxMixnetConfig, SphinxMixnetTransport};
pub use ohttp_client::OhttpTransport;
pub use ops::{
    collect_system_metrics, unix_now_s, OpsAuth, OpsLogEntry, OpsLogRing, SystemMetrics,
};
pub use rate_limit::IpRateLimiter;

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("crypto error: {0}")]
    Crypto(#[from] fsmp_crypto::CryptoError),
    #[error("ssrf policy blocked url: {0}")]
    SsrfBlocked(String),
    #[error("http error: {0}")]
    Http(String),
    #[error("mixnet transport not enabled in v1.0: {0}")]
    MixnetNotEnabled(String),
    #[error("encoding error: {0}")]
    Encoding(String),
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SsrfPolicy {
    pub allow_loopback_for_tests: bool,
    pub allow_http_for_tests: bool,
}

impl SsrfPolicy {
    pub fn for_local_tests() -> Self {
        Self {
            allow_loopback_for_tests: true,
            allow_http_for_tests: true,
        }
    }

    pub fn validate_url(&self, raw: &str) -> Result<reqwest::Url, TransportError> {
        let url = reqwest::Url::parse(raw.trim())
            .map_err(|e| TransportError::SsrfBlocked(e.to_string()))?;
        let scheme = url.scheme();
        if scheme != "https" && !(self.allow_http_for_tests && scheme == "http") {
            return Err(TransportError::SsrfBlocked(format!(
                "disallowed scheme: {scheme}"
            )));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(TransportError::SsrfBlocked(
                "embedded URL credentials forbidden".to_string(),
            ));
        }
        let host = url
            .host_str()
            .ok_or_else(|| TransportError::SsrfBlocked("missing host".to_string()))?;
        let host_lower = host.trim_matches(['[', ']']).to_ascii_lowercase();
        if host_lower == "localhost" && !self.allow_loopback_for_tests {
            return Err(TransportError::SsrfBlocked("localhost blocked".to_string()));
        }
        if host_lower.ends_with(".local") || host_lower.ends_with(".internal") {
            return Err(TransportError::SsrfBlocked(format!(
                "internal hostname blocked: {host_lower}"
            )));
        }
        if let Ok(ip) = host_lower.parse::<IpAddr>() {
            if self.is_ip_blocked(ip) {
                return Err(TransportError::SsrfBlocked(format!(
                    "blocked IP literal: {ip}"
                )));
            }
        }
        Ok(url)
    }

    pub fn is_ip_blocked(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.is_v4_blocked(v4),
            IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    return self.is_v4_blocked(mapped);
                }
                if v6.is_loopback() {
                    return !self.allow_loopback_for_tests;
                }
                v6.is_unspecified()
                    || v6.is_multicast()
                    || is_v6_unique_local(v6)
                    || is_v6_link_local(v6)
            }
        }
    }

    fn is_v4_blocked(&self, v4: Ipv4Addr) -> bool {
        if v4.is_loopback() {
            return !self.allow_loopback_for_tests;
        }
        v4.is_private()
            || v4.is_link_local()
            || v4.is_broadcast()
            || v4.is_unspecified()
            || v4.is_multicast()
            || v4.is_documentation()
    }
}

fn is_v6_unique_local(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xfe00) == 0xfc00
}

fn is_v6_link_local(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xffc0) == 0xfe80
}

pub fn format_reqwest_err(e: &reqwest::Error) -> String {
    let mut parts = vec![e.to_string()];
    let mut src = std::error::Error::source(e);
    while let Some(cause) = src {
        parts.push(cause.to_string());
        src = cause.source();
    }
    parts.join(": ")
}

pub fn build_http_client(timeout_secs: u64) -> Result<reqwest::Client, TransportError> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(timeout_secs))
        .pool_idle_timeout(Some(Duration::from_secs(2)))
        .tcp_keepalive(Some(Duration::from_secs(15)))
        .build()
        .map_err(|e| TransportError::Http(format_reqwest_err(&e)))
}

#[derive(Debug, Clone)]
pub struct HttpExchangeResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Pluggable transport layer enabling Level 2 OHTTP (v1.0) and Level 3 Sphinx
/// mixnet (v1.1) without altering identity or wire formats.
#[async_trait]
pub trait TransportAdapter: Send + Sync {
    async fn post_json(
        &self,
        target_url: &str,
        body: &[u8],
    ) -> Result<HttpExchangeResponse, TransportError>;

    async fn get_bytes(&self, target_url: &str) -> Result<HttpExchangeResponse, TransportError>;
}
