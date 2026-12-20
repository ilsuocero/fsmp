//! HMAC-keyed zero-logging in-memory IP rate limiter.
//!
//! Uses `FSMP_IP_HMAC_SECRET` when configured, otherwise generates an ephemeral
//! 32-byte CSPRNG key in memory so raw client IPs are never stored or logged.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use fsmp_crypto::{derive_keyed_mac, random_bytes};

pub struct IpRateLimiter {
    hmac_secret: [u8; 32],
    window: Duration,
    max_requests: u32,
    buckets: Mutex<HashMap<[u8; 16], (u32, Instant)>>,
}

impl IpRateLimiter {
    pub fn new(hmac_secret: [u8; 32], window: Duration, max_requests: u32) -> Self {
        Self {
            hmac_secret,
            window,
            max_requests,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    pub fn from_env(window: Duration, max_requests: u32) -> Self {
        let secret = match std::env::var("FSMP_IP_HMAC_SECRET") {
            Ok(h) if !h.trim().is_empty() => hex::decode(h.trim())
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .unwrap_or_else(random_bytes::<32>),
            _ => random_bytes::<32>(),
        };
        Self::new(secret, window, max_requests)
    }

    /// Computes the opaque bucket tag without persisting the raw IP string.
    pub fn bucket_key(&self, client_ip: &str) -> [u8; 16] {
        let mac = derive_keyed_mac(
            &self.hmac_secret,
            b"FSMP-V1-IP-BUCKET",
            client_ip.as_bytes(),
        );
        let mut out = [0u8; 16];
        out.copy_from_slice(&mac[..16]);
        out
    }

    pub fn check_and_record(&self, client_ip: &str) -> bool {
        let key = self.bucket_key(client_ip);
        let now = Instant::now();
        let Ok(mut map) = self.buckets.lock() else {
            return false;
        };
        // Opportunistic sweep to keep memory bounded.
        if map.len() > 10_000 {
            let win = self.window;
            map.retain(|_, (_, started)| now.duration_since(*started) < win);
        }
        let entry = map.entry(key).or_insert((0, now));
        if now.duration_since(entry.1) >= self.window {
            *entry = (1, now);
            return true;
        }
        if entry.0 >= self.max_requests {
            return false;
        }
        entry.0 += 1;
        true
    }
}
