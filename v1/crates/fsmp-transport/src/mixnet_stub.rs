//! Level 3 Sphinx mixnet drop-in interface reserved for FSMP v1.1.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::{HttpExchangeResponse, TransportAdapter, TransportError};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SphinxMixnetConfig {
    pub entry_nodes: Vec<String>,
    pub hop_count: u8,
    pub mean_delay_ms: u64,
    pub cover_interval_ms: u64,
}

pub struct SphinxMixnetTransport {
    pub config: SphinxMixnetConfig,
}

impl SphinxMixnetTransport {
    pub fn new(config: SphinxMixnetConfig) -> Self {
        Self { config }
    }
}

#[async_trait]
impl TransportAdapter for SphinxMixnetTransport {
    async fn post_json(
        &self,
        _target_url: &str,
        _body: &[u8],
    ) -> Result<HttpExchangeResponse, TransportError> {
        Err(TransportError::MixnetNotEnabled(
            "Level 3 Sphinx mixnet is specified for v1.1; use OhttpTransport in v1.0".to_string(),
        ))
    }

    async fn get_bytes(&self, _target_url: &str) -> Result<HttpExchangeResponse, TransportError> {
        Err(TransportError::MixnetNotEnabled(
            "Level 3 Sphinx mixnet is specified for v1.1; use OhttpTransport in v1.0".to_string(),
        ))
    }
}
