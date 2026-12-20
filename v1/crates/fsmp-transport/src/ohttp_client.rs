//! Level 2 Oblivious HTTP transport client (single-hop X-Wing encapsulation).

use async_trait::async_trait;
use fsmp_crypto::{
    open_response, seal_request, OhttpConfig, OhttpInnerRequest, OhttpSealedResponse,
};

use crate::{
    build_http_client, HttpExchangeResponse, SsrfPolicy, TransportAdapter, TransportError,
};

pub struct OhttpTransport {
    relay_url: String,
    config: OhttpConfig,
    policy: SsrfPolicy,
    client: reqwest::Client,
}

impl OhttpTransport {
    pub fn new(
        relay_url: String,
        config: OhttpConfig,
        policy: SsrfPolicy,
    ) -> Result<Self, TransportError> {
        policy.validate_url(&relay_url)?;
        Ok(Self {
            relay_url: relay_url.trim_end_matches('/').to_string(),
            config,
            policy,
            client: build_http_client(15)?,
        })
    }

    pub async fn fetch_config(
        relay_url: &str,
        policy: SsrfPolicy,
    ) -> Result<OhttpConfig, TransportError> {
        let base = relay_url.trim_end_matches('/');
        let cfg_url = format!("{base}/v1/ohttp-config");
        policy.validate_url(&cfg_url)?;
        let client = build_http_client(10)?;
        let resp = client
            .get(&cfg_url)
            .send()
            .await
            .map_err(|e| TransportError::Http(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(TransportError::Http(format!(
                "ohttp config status {}",
                resp.status()
            )));
        }
        resp.json::<OhttpConfig>()
            .await
            .map_err(|e| TransportError::Encoding(e.to_string()))
    }

    async fn exchange(
        &self,
        method: &str,
        target_url: &str,
        body: Vec<u8>,
    ) -> Result<HttpExchangeResponse, TransportError> {
        self.policy.validate_url(target_url)?;
        let inner = OhttpInnerRequest {
            method: method.to_string(),
            target_url: target_url.to_string(),
            headers: vec![("content-type".to_string(), "application/json".to_string())],
            body,
        };
        let (sealed_req, resp_key, req_aad) = seal_request(&self.config, &inner)?;
        let relay_endpoint = format!("{}/v1/relay", self.relay_url);
        let resp = self
            .client
            .post(&relay_endpoint)
            .json(&sealed_req)
            .send()
            .await
            .map_err(|e| TransportError::Http(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(TransportError::Http(format!(
                "ohttp relay HTTP {}",
                resp.status()
            )));
        }
        let sealed_resp: OhttpSealedResponse = resp
            .json()
            .await
            .map_err(|e| TransportError::Encoding(e.to_string()))?;
        let inner_resp = open_response(&resp_key, &req_aad, &sealed_resp)?;
        Ok(HttpExchangeResponse {
            status: inner_resp.status,
            body: inner_resp.body,
        })
    }
}

#[async_trait]
impl TransportAdapter for OhttpTransport {
    async fn post_json(
        &self,
        target_url: &str,
        body: &[u8],
    ) -> Result<HttpExchangeResponse, TransportError> {
        self.exchange("POST", target_url, body.to_vec()).await
    }

    async fn get_bytes(&self, target_url: &str) -> Result<HttpExchangeResponse, TransportError> {
        self.exchange("GET", target_url, Vec::new()).await
    }
}
