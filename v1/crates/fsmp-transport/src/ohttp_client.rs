//! Level 2 Oblivious HTTP transport client (single-hop X-Wing encapsulation).

use async_trait::async_trait;
use fsmp_crypto::{
    open_response, seal_request, OhttpConfig, OhttpInnerRequest, OhttpSealedResponse,
};

use crate::{
    build_http_client, format_reqwest_err, HttpExchangeResponse, SsrfPolicy, TransportAdapter,
    TransportError,
};

const RETRY_BACKOFFS_MS: [u64; 2] = [300, 800];

fn is_transient_gateway_status(status: reqwest::StatusCode) -> bool {
    matches!(status.as_u16(), 502..=504)
}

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
        let max_attempts = RETRY_BACKOFFS_MS.len() + 1;
        let mut last_err = String::new();
        for attempt in 0..max_attempts {
            match client.get(&cfg_url).send().await {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_success() {
                        return resp
                            .json::<OhttpConfig>()
                            .await
                            .map_err(|e| TransportError::Encoding(format_reqwest_err(&e)));
                    }
                    last_err = format!("ohttp config status {status}");
                    if !is_transient_gateway_status(status) || attempt + 1 >= max_attempts {
                        return Err(TransportError::Http(last_err));
                    }
                }
                Err(e) => {
                    last_err = format_reqwest_err(&e);
                    if attempt + 1 >= max_attempts {
                        return Err(TransportError::Http(last_err));
                    }
                }
            }
            if let Some(&delay_ms) = RETRY_BACKOFFS_MS.get(attempt) {
                tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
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
        let max_attempts = RETRY_BACKOFFS_MS.len() + 1;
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
                    let status = resp.status();
                    if !status.is_success() {
                        last_err = format!("ohttp relay HTTP {status}");
                        if is_transient_gateway_status(status) {
                            if let Some(&delay_ms) = RETRY_BACKOFFS_MS.get(attempt) {
                                tokio::time::sleep(std::time::Duration::from_millis(delay_ms))
                                    .await;
                                continue;
                            }
                        }
                        return Err(TransportError::Http(last_err));
                    }
                    let sealed_resp: OhttpSealedResponse = resp
                        .json()
                        .await
                        .map_err(|e| TransportError::Encoding(format_reqwest_err(&e)))?;
                    let inner_resp = open_response(&resp_key, &req_aad, &sealed_resp)?;
                    return Ok(HttpExchangeResponse {
                        status: inner_resp.status,
                        body: inner_resp.body,
                    });
                }
                Err(e) => {
                    last_err = format_reqwest_err(&e);
                    if let Some(&delay_ms) = RETRY_BACKOFFS_MS.get(attempt) {
                        tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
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

#[cfg(test)]
mod tests {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    use fsmp_crypto::{open_request, seal_response, OhttpInnerResponse, OhttpKeypair};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    async fn read_http_body(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            let n = stream.read(&mut tmp).await.unwrap();
            if n == 0 {
                return Vec::new();
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let hdr = String::from_utf8_lossy(&buf[..header_end]);
        let content_len = hdr
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        while buf.len() < header_end + content_len {
            let n = stream.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        buf[header_end..header_end + content_len].to_vec()
    }

    #[tokio::test]
    async fn post_frames_retries_on_dropped_connection() {
        let kp = OhttpKeypair::generate(1).unwrap();
        let cfg = kp.config();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_srv = Arc::clone(&attempts);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let n = attempts_srv.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 1 {
                    drop(stream);
                    continue;
                }
                let raw_body = read_http_body(&mut stream).await;
                let sealed_req: fsmp_crypto::OhttpSealedRequest =
                    serde_json::from_slice(&raw_body).unwrap();
                let opened = open_request(&kp, &sealed_req).unwrap();
                let inner_resp = OhttpInnerResponse {
                    status: 200,
                    headers: vec![("content-type".to_string(), "application/json".to_string())],
                    body: br#"{"ok":true}"#.to_vec(),
                };
                let sealed_resp = seal_response(&opened, &inner_resp).unwrap();
                let resp_bytes = serde_json::to_vec(&sealed_resp).unwrap();
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_bytes.len()
                );
                stream.write_all(head.as_bytes()).await.unwrap();
                stream.write_all(&resp_bytes).await.unwrap();
                break;
            }
        });

        let transport =
            OhttpTransport::new(format!("http://{addr}"), cfg, SsrfPolicy::for_local_tests())
                .unwrap();
        let resp = transport
            .post_json("http://127.0.0.1:9/v1/frames", b"{}")
            .await
            .unwrap();
        srv.await.unwrap();

        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, br#"{"ok":true}"#);
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }
}
