//! HMAC-keyed zero-logging in-memory IP rate limiter.
//!
//! Uses `FSMP_IP_HMAC_SECRET` when configured, otherwise generates an ephemeral
//! 32-byte CSPRNG key in memory so raw client IPs are never stored or logged.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use fsmp_crypto::{derive_keyed_mac, random_bytes};

pub struct IpRateLimiter {
    hmac_secret: [u8; 32],
    window: Duration,
    max_requests: AtomicU32,
    total_allowed: AtomicU64,
    total_rejected: AtomicU64,
    buckets: Mutex<HashMap<[u8; 16], (u32, Instant)>>,
}

impl IpRateLimiter {
    pub fn new(hmac_secret: [u8; 32], window: Duration, max_requests: u32) -> Self {
        Self {
            hmac_secret,
            window,
            max_requests: AtomicU32::new(max_requests),
            total_allowed: AtomicU64::new(0),
            total_rejected: AtomicU64::new(0),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    pub fn max_requests(&self) -> u32 {
        self.max_requests.load(Ordering::Relaxed)
    }

    pub fn set_max_requests(&self, val: u32) {
        self.max_requests
            .store(val.clamp(10, 100_000), Ordering::Relaxed);
    }

    /// Returns `(max_per_window, total_allowed, total_rejected, active_buckets)`.
    pub fn stats(&self) -> (u32, u64, u64, usize) {
        let active = self.buckets.lock().map(|m| m.len()).unwrap_or(0);
        (
            self.max_requests.load(Ordering::Relaxed),
            self.total_allowed.load(Ordering::Relaxed),
            self.total_rejected.load(Ordering::Relaxed),
            active,
        )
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
            self.total_rejected.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        if map.len() > 10_000 {
            let win = self.window;
            map.retain(|_, (_, started)| now.duration_since(*started) < win);
        }
        let max_req = self.max_requests.load(Ordering::Relaxed);
        let entry = map.entry(key).or_insert((0, now));
        if now.duration_since(entry.1) >= self.window {
            *entry = (1, now);
            self.total_allowed.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        if entry.0 >= max_req {
            self.total_rejected.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        entry.0 += 1;
        self.total_allowed.fetch_add(1, Ordering::Relaxed);
        true
    }
}
