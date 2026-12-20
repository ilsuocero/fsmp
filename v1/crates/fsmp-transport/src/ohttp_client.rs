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
            client: build_http_client(30)?,
        })
    }

    pub async fn fetch_config(
        relay_url: &str,
        policy: SsrfPolicy,
    ) -> Result<OhttpConfig, TransportError> {
        let base = relay_url.trim_end_matches('/');
        let cfg_url = format!("{base}/v1/ohttp-config");
        policy.validate_url(&cfg_url)?;
        let client = build_http_client(20)?;
        let mut last_err = String::new();
        for attempt in 0..2 {
            match client.get(&cfg_url).send().await {
                Ok(resp) => {
                    if !resp.status().is_success() {
                        return Err(TransportError::Http(format!(
                            "ohttp config status {}",
                            resp.status()
                        )));
                    }
                    return resp
                        .json::<OhttpConfig>()
                        .await
                        .map_err(|e| TransportError::Encoding(e.to_string()));
                }
                Err(e) => {
                    last_err = e.to_string();
                    if attempt == 0 {
                        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                    }
                }
            }
        }
        Err(TransportError::Http(last_err))
    }

    async fn exchange(
        &self,
        method: &str,
        target_url: &str,
        body: Vec<u8>,
    ) -> Result<HttpExchangeResponse, TransportError> {
        self.policy.validate_url(target_url)?;
        let idempotent = method == "GET" || target_url.ends_with("/v1/lookup");
        let max_attempts = if idempotent { 2 } else { 1 };
        let mut last_err = String::new();
        for attempt in 0..max_attempts {
            let inner = OhttpInnerRequest {
                method: method.to_string(),
                target_url: target_url.to_string(),
                headers: vec![("content-type".to_string(), "application/json".to_string())],
                body: body.clone(),
            };
            let (sealed_req, resp_key, req_aad) = seal_request(&self.config, &inner)?;
            let relay_endpoint = format!("{}/v1/relay", self.relay_url);
            match self
                .client
                .post(&relay_endpoint)
                .json(&sealed_req)
                .send()
                .await
            {
                Ok(resp) => {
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
                    return Ok(HttpExchangeResponse {
                        status: inner_resp.status,
                        body: inner_resp.body,
                    });
                }
                Err(e) => {
                    last_err = e.to_string();
                    if attempt + 1 < max_attempts {
                        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                    }
                }
            }
        }
        Err(TransportError::Http(last_err))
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
